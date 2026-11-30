//! The durable transaction-id cache (`http_txn_id`).
//!
//! Synapse: `rest/client/transactions.py` (`HttpTransactionCache`). Every
//! txnId endpoint (room send/redact/membership mutations, sendToDevice) wraps
//! its work in [`fetch_or_execute`].
//!
//! Only completed `(status_code, response_json)` tuples are stored; raised
//! errors (including UIAA `ErrorKind::Unauthorized` bodies) are NOT cached
//! and re-execute. The cache row is INSERTed in the SAME DB transaction as
//! the operation's durable side effects, so a concurrent duplicate blocks on
//! the UNIQUE constraint and then replays the winner's response; a crash
//! rolls back both the cache row and the side effects. Event sends keep
//! `event_txn_id_device_id` as the event_id authority (Synapse shape).

use std::{future::Future, pin::Pin};

use serde_json::Value as JsonValue;
use shitpost_core::Result;
use shitpost_data::repo;
use shitpost_data::sea_orm::{DatabaseTransaction, TransactionTrait};

use super::login;
use crate::Ctx;

/// The durable write a txnId endpoint runs inside the cache's transaction.
///
/// Boxed because the future borrows the transaction — the same shape
/// `async fn(&DatabaseTransaction, T)` takes, without a GAT. The captured
/// work `T` is owned: the future outlives only `'t`.
pub type TxnWork<'t> = Pin<Box<dyn Future<Output = Result<(u16, JsonValue)>> + Send + 't>>;

/// Run `prepare` + `write` unless `requester_key`/`txn_id` already has a
/// completed response in `http_txn_id`, in which case replay it.
///
/// `prepare` runs on a cache miss BEFORE the transaction opens: validation
/// and building are reads and must not queue behind the connection the
/// writes hold (a cache hit skips them wholesale, exactly as Synapse's
/// `fetch_or_execute_request` skips `_do`). `write` receives the transaction
/// it must write its side effects in; the cache INSERT joins that
/// transaction, so the pair commits or rolls back together. A concurrent
/// duplicate hits the UNIQUE constraint on the INSERT, re-reads the row, and
/// replays the winner's response.
///
/// The result is `(status, response_json)` — Synapse's cached tuple. The
/// caller turns it back into an `http::Response`.
pub async fn fetch_or_execute<T, P, W>(
    ctx: &Ctx,
    key: &shitpost_core::types::TxnCacheKey,
    method: &str,
    path: &str,
    prepare: P,
    write: W,
) -> Result<(u16, JsonValue)>
where
    P: Future<Output = Result<T>>,
    W: for<'t> FnOnce(&'t DatabaseTransaction, T) -> TxnWork<'t>,
{
    // `shitpost_core::types::TxnCacheKey` is the shared record; `repo::auth`
    // carries the identical row shape of its own. Both name the same two
    // columns, so the wire and the table cannot drift.
    let row_key = repo::auth::TxnCacheKey {
        requester_key: key.requester_key.clone(),
        txn_id: key.txn_id.clone(),
    };
    if let Some(cached) = repo::auth::get_http_txn_response(&ctx.database, &row_key)
        .await
        .map_err(login::db_err)?
    {
        return Ok((cached.status_code as u16, cached.response_json));
    }

    let prepared = prepare.await?;

    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| shitpost_core::ApiError::internal_error(error.to_string()))?;
    let (status, body) = write(&txn, prepared).await?;
    match repo::auth::insert_http_txn_response(
        &txn,
        &row_key,
        method,
        path,
        i32::from(status),
        &body,
        login::now_ms(),
    )
    .await
    {
        Ok(_) => {}
        Err(error) if is_unique_violation(&error) => {
            // We lost the race: another process's copy of this txnId committed
            // first. Roll our side effects back (the winner's are already
            // durable) and replay the winner's cached response — Synapse's
            // `HttpTransactionCache` hands the second caller the first's
            // `(status, body)` rather than a 500.
            let _ = txn.rollback().await;
            let Some(cached) = repo::auth::get_http_txn_response(&ctx.database, &row_key)
                .await
                .map_err(login::db_err)?
            else {
                return Err(shitpost_core::ApiError::internal_error(
                    "http_txn_id row vanished after a unique violation",
                ));
            };
            return Ok((cached.status_code as u16, cached.response_json));
        }
        Err(error) => return Err(login::db_err(error)),
    }
    txn.commit()
        .await
        .map_err(|error| shitpost_core::ApiError::internal_error(error.to_string()))?;
    Ok((status, body))
}

/// True when `error` is the UNIQUE (`requester_key`, `txn_id`) violation —
/// the concurrent-duplicate signal this cache is built around.
fn is_unique_violation(error: &shitpost_data::sea_orm::DbErr) -> bool {
    matches!(
        error.sql_err(),
        Some(shitpost_data::sea_orm::SqlErr::UniqueConstraintViolation(_))
    )
}

/// The requester half of Synapse's transaction key
/// (`_get_transaction_key`): one cache slot per acting identity, so two
/// devices of the same user do not share idempotency state.
pub fn requester_key(
    user_id: &str,
    device_id: Option<&str>,
    is_guest: bool,
    appservice_id: Option<&str>,
) -> String {
    if let Some(appservice_id) = appservice_id {
        return format!("appservice:{appservice_id}");
    }
    if is_guest {
        return format!("guest:{user_id}");
    }
    match device_id {
        Some(device_id) => format!("user:{user_id}:{device_id}"),
        None => format!("user:{user_id}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_core::types::TxnCacheKey;

    #[test]
    fn requester_keys_separate_devices_guests_and_appservices() {
        assert_eq!(
            requester_key("@alice:test", Some("DEV"), false, None),
            "user:@alice:test:DEV"
        );
        assert_eq!(
            requester_key("@bob:test", None, true, None),
            "guest:@bob:test"
        );
        assert_eq!(
            requester_key("@ghost:test", None, false, Some("irc")),
            "appservice:irc"
        );
        // Two devices of one user never share a slot.
        assert_ne!(
            requester_key("@alice:test", Some("A"), false, None),
            requester_key("@alice:test", Some("B"), false, None)
        );
    }

    #[test]
    fn cache_key_shape_matches_the_design() {
        let key = TxnCacheKey {
            requester_key: "user:@a:t:DEV".to_owned(),
            txn_id: "txn1".to_owned(),
        };
        assert_eq!(key.requester_key, "user:@a:t:DEV");
        assert_eq!(key.txn_id, "txn1");
    }
}
