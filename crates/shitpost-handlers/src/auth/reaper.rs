//! The TTL reaper: `ui_auth_sessions`, `sessions`, `login_tokens`, and
//! `http_txn_id` expiry.
//!
//! Synapse: `handlers/auth.py:_expire_old_sessions` (a 5-minute `looping_call`
//! over `SESSION_EXPIRE_MS`) plus `rest/client/transactions.py`'s
//! `CLEANUP_PERIOD` sweep. RESOLVED.md "background-workers" places the loop in
//! this module and has the **authentication binary's `main()`** start it after
//! `ServiceState` init; [`spawn`] is that entry point.
//!
//! The work itself is pure SQL against rows whose timestamps are past due —
//! nothing here is a correctness-bearing timer. A process may run the reaper,
//! be killed mid-pass, and the next pass finishes the job: every delete is
//! idempotent and [`crate::auth::uia::SESSION_EXPIRE_MS`] also hides expired
//! sessions on the read path, so an abandoned UIAA session cannot complete
//! even if this loop never runs. The `registration_tokens.pending` release
//! that Synapse ties to session deletion (storage `ui_auth.py:353-397`)
//! happens inside `repo::auth::delete_old_ui_auth_sessions`, in the same
//! transaction as the deletes.

use shitpost_data::repo;
use shitpost_data::sea_orm::DatabaseConnection;
use shitpost_data::sea_orm::TransactionTrait;

use super::login;

/// Synapse `HttpTransactionCache` keeps its map 30-60 min (transactions.py
/// `CLEANUP_PERIOD`); RESOLVED.md pins `http_txn_id.created_ts` rows to a
/// 3600s reaper. One hour it is.
const HTTP_TXN_TTL_MS: i64 = 60 * 60 * 1000;

/// Synapse `AuthHandler.SESSION_EXPIRE_MS` (`handlers/auth.py:195`).
const UI_AUTH_SESSION_EXPIRE_MS: i64 = 48 * 60 * 60 * 1000;

/// How often [`spawn`] wakes up. Synapse runs `_expire_old_sessions` every 5
/// minutes (`handlers/auth.py:244-250`).
pub const REAP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// What one [`reap_expired`] pass removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReapStats {
    pub ui_auth_sessions: u64,
    pub login_tokens: u64,
    pub sessions: u64,
    pub http_txn_ids: u64,
}

/// One reaper pass over every TTL'd authentication table.
///
/// Everything expires against `now`: `ui_auth_sessions` rows older than
/// [`UI_AUTH_SESSION_EXPIRE_MS`] (releasing any `registration_tokens.pending`
/// claim their `m.login.registration_token` stage still holds), `login_tokens`
/// and `sessions` rows past their own expiry, and `http_txn_id` rows older
/// than [`HTTP_TXN_TTL_MS`]. The UIAA deletes run in one transaction so the
/// pending release and the row deletes commit together; the rest are single
/// statements.
pub async fn reap_expired(
    database: &DatabaseConnection,
    cluster: Option<&std::sync::Arc<shitpost_cluster::Cluster>>,
) -> Result<ReapStats, shitpost_core::ApiError> {
    let now = login::now_ms();
    let mut stats = ReapStats::default();

    let txn = database
        .begin()
        .await
        .map_err(|error| shitpost_core::ApiError::internal_error(error.to_string()))?;
    let (deleted, claims) =
        repo::auth::delete_old_ui_auth_sessions(&txn, now - UI_AUTH_SESSION_EXPIRE_MS)
            .await
            .map_err(login::db_err)?;
    stats.ui_auth_sessions = deleted;
    txn.commit()
        .await
        .map_err(|error| shitpost_core::ApiError::internal_error(error.to_string()))?;
    if let Some(cluster) = cluster {
        for (token, count) in claims {
            if let Err(error) = cluster
                .release_registration_token(&shitpost_cluster::token::hash(&token), count)
                .await
            {
                tracing::warn!(%error, "release registration token claims");
            }
        }
    }

    stats.login_tokens = repo::auth::delete_expired_login_tokens(database, now)
        .await
        .map_err(login::db_err)?;
    stats.sessions = repo::auth::delete_expired_sessions(database, now)
        .await
        .map_err(login::db_err)?;
    stats.http_txn_ids = repo::auth::delete_old_http_txn_ids(database, now - HTTP_TXN_TTL_MS)
        .await
        .map_err(login::db_err)?;
    Ok(stats)
}

/// Start the reaper loop. The authentication binary calls this once from
/// `main()` after `ServiceState` init (RESOLVED.md "background-workers");
/// every other binary is free to do the same — the pass is idempotent and
/// cheap enough that two processes reaping concurrently is harmless.
pub fn spawn(
    database: DatabaseConnection,
    cluster: Option<std::sync::Arc<shitpost_cluster::Cluster>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(REAP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match reap_expired(&database, cluster.as_ref()).await {
                Ok(stats) => {
                    if stats != ReapStats::default() {
                        tracing::debug!(?stats, "authentication reaper pass");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "authentication reaper pass failed");
                }
            }
        }
    })
}

/// One lazy pass, for endpoints that care about the tables being fresh.
///
/// RESOLVED.md sanctions "lazy passes on the read/write path" for cleanups
/// without a loop; this is the same shape, used from the registration paths
/// that read `registration_tokens.pending` so an abandoned claim is released
/// even before a binary wires [`spawn`] into its `main()`.
pub async fn reap_if_due(ctx: &crate::Ctx) {
    if let Err(error) = reap_expired(&ctx.database, ctx.cluster.as_ref()).await {
        tracing::debug!(%error, "lazy authentication reaper pass failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_and_ttls_match_synapse() {
        assert_eq!(REAP_INTERVAL, std::time::Duration::from_secs(5 * 60));
        assert_eq!(UI_AUTH_SESSION_EXPIRE_MS, 48 * 60 * 60 * 1000);
        assert_eq!(HTTP_TXN_TTL_MS, 60 * 60 * 1000);
    }
}
