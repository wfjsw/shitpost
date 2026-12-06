//! Repository free functions for the `auth` domain.
//!
//! Synapse's cut:
//! `storage/databases/main/registration.py` (access/refresh/login tokens —
//! `_query_for_auth` 766-810, `add_access_token_to_user` 2722-2766,
//! `add_refresh_token_to_user` 2767-2812, `lookup_refresh_token` 2023-2068,
//! `replace_refresh_token` 2069-2120, `user_delete_access_tokens` 2425-2484,
//! `user_delete_access_tokens_for_devices` 2486-2544,
//! `delete_access_token` 2546-2558, `mark_access_token_as_used` 2000-2021,
//! `get_access_token_last_validated` 1610-1627,
//! `update_access_token_last_validated` 1629-1641, `add_login_token_to_user`
//! 2122-2149, `_consume_login_token` 2154-2203,
//! `invalidate_login_tokens_by_session_id` 2227-2245,
//! `_delete_expired_login_tokens` 3012-3024),
//! `storage/databases/main/ui_auth.py` (UIAA session store),
//! `storage/databases/main/session.py` (generic session store),
//! `storage/databases/main/openid.py` (OpenID tokens),
//! `rest/client/transactions.py` (HttpTransactionCache — in-process in
//! Synapse, durable `http_txn_id` here).
//!
//! Every function is free-standing: no `&self`, no cached handle, no
//! process-local counter. Ids that Synapse allocates from in-memory
//! `IdGenerator`s come from the `auth_id_seq` rows instead (an atomic
//! `UPDATE ... RETURNING` bump — see `migrations/0200_auth.sql`). Multi-statement
//! sequences follow Synapse's `runInteraction` bodies statement for
//! statement; pass a `&DatabaseTransaction` (which satisfies
//! `ConnectionTrait`) to get Synapse's all-or-nothing semantics.

#![allow(clippy::too_many_arguments)] // signatures match the design

use std::collections::HashMap;

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, EntityTrait,
    QueryFilter, SqlErr, Statement, Value,
};

use crate::entity::{
    access_tokens, http_txn_id, login_tokens, open_id_tokens, refresh_tokens, sessions,
    ui_auth_sessions, ui_auth_sessions_credentials, ui_auth_sessions_ips,
};

// ---------------------------------------------------------------------------
// Row shapes (docs/design/impl-plan.json shared_types)
// ---------------------------------------------------------------------------

/// The auth authority's answer to "what does this opaque access token mean?".
///
/// `user_id` is the effective user: `COALESCE(puppets_user_id, user_id)` of
/// the `access_tokens` row, joined to `users.name` (Synapse `_query_for_auth`).
#[derive(Clone, Debug, PartialEq)]
pub struct TokenLookupResult {
    pub user_id: String,
    pub device_id: Option<String>,
    pub token_id: Option<i64>,
    pub is_guest: bool,
    pub appservice_id: Option<String>,
    pub valid_until_ms: Option<i64>,
}

/// `lookup_refresh_token` row (Synapse `RefreshTokenLookupResult`, plus the
/// `token` string for symmetry with the design's row shape).
///
/// `has_next_refresh_token_been_refreshed` is "the replacement has itself been
/// replaced"; `has_next_access_token_been_used` is "the access token minted
/// from the replacement has been presented" — together they implement
/// MSC2918 rotation-reuse detection.
#[derive(Clone, Debug, PartialEq)]
pub struct RefreshTokenLookupResult {
    pub token_id: i64,
    pub user_id: String,
    pub device_id: String,
    pub token: String,
    pub next_token_id: Option<i64>,
    pub has_next_refresh_token_been_refreshed: bool,
    pub has_next_access_token_been_used: bool,
    pub expiry_ts: Option<i64>,
    pub ultimate_session_expiry_ts: Option<i64>,
}

/// What `consume_login_token` hands back: the user plus SSO mapping ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginTokenLookupResult {
    pub user_id: String,
    pub auth_provider_id: Option<String>,
    pub auth_provider_session_id: Option<String>,
}

/// Why `consume_login_token` refused. Synapse raises three distinct
/// exceptions that `handlers/auth.py:1473-1492` all map to the same
/// `403 M_FORBIDDEN`; the distinction is only a metrics label, so the
/// design-signature `consume_login_token` returns `None` for all three and
/// [`consume_login_token_status`] exposes the label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumeLoginTokenStatus {
    Consumed(LoginTokenLookupResult),
    NotFound,
    AlreadyUsed,
    Expired,
}

/// A UIAA session (`ui_auth_sessions`). Session store is SQL, never process
/// memory — two processes must see the same session.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UIAuthSessionData {
    pub session_id: String,
    pub creation_time: i64,
    pub serverdict: serde_json::Value,
    pub clientdict: serde_json::Value,
    pub uri: String,
    pub method: String,
    pub description: String,
}

/// Durable HttpTransactionCache key
/// (Synapse `rest/client/transactions.py::_get_transaction_key`, MSC3970).
///
/// `requester_key` is `user:<uid>:<did>` | `guest:<uid>` |
/// `appservice:<as_id>` | `token:<token_id>`. `txn_id` is the `{txnId}` path
/// component, or `'<METHOD> <path>'` when the endpoint has no txnId
/// component.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TxnCacheKey {
    pub requester_key: String,
    pub txn_id: String,
}

/// A completed response cached in `http_txn_id`.
#[derive(Clone, Debug, PartialEq)]
pub struct HttpTxnResponse {
    pub id: i64,
    pub key: TxnCacheKey,
    pub method: String,
    pub path: String,
    pub status_code: i32,
    pub response_json: serde_json::Value,
    pub created_ts: i64,
}

/// One revoked `access_tokens` row, reported so callers can invalidate
/// memcached lookups (Synapse `user_delete_access_tokens` returns the
/// `(token, id, device_id)` tuples for exactly that).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedAccessToken {
    pub token: String,
    pub token_id: i64,
    pub device_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Wall-clock milliseconds. Used only where the design's signature carries no
/// timestamp (Synapse reads its clock at the same points). The `*_at`
/// variants take the timestamp explicitly for callers that have one.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Allocate the next id from an `auth_id_seq` row inside one statement.
///
/// The `UPDATE ... RETURNING` bump takes the row lock, so two processes can
/// never allocate the same id and a rollback hands the id back. This is the
/// durable replacement for Synapse's in-memory `IdGenerator`
/// (`storage/util/id_generators.py:62-75`); see `migrations/0200_auth.sql`.
async fn alloc_id(db: &impl ConnectionTrait, sequence: &str) -> Result<i64, DbErr> {
    if db.get_database_backend() == DatabaseBackend::MySql {
        // MySQL has no UPDATE ... RETURNING; two statements that must run
        // inside one transaction (callers pass a `&DatabaseTransaction`).
        db.execute_raw(stmt(
            db,
            "UPDATE auth_id_seq SET last_id = last_id + 1 WHERE name = ?",
            vec![sequence.into()],
        ))
        .await?;
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT last_id FROM auth_id_seq WHERE name = ?",
                vec![sequence.into()],
            ))
            .await?
            .ok_or_else(|| DbErr::Custom(format!("auth_id_seq row missing: {sequence}")))?;
        return row.try_get_by_index::<i64>(0);
    }
    let row = db
        .query_one_raw(stmt(
            db,
            "UPDATE auth_id_seq SET last_id = last_id + 1 WHERE name = ? RETURNING last_id",
            vec![sequence.into()],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom(format!("auth_id_seq row missing: {sequence}")))?;
    row.try_get_by_index::<i64>(0)
}

/// A 24-character session id drawn from the database's own entropy source.
///
/// Synapse uses `secrets.choice(string.ascii_letters)` (`util/stringutils.py`
/// `random_string`); this crate may not add a randomness dependency, so the
/// bytes come from SQLite `randomblob`, PostgreSQL `gen_random_uuid`, or
/// MySQL `random_bytes`. Callers still retry on unique conflict (Synapse
/// gives up after 5 attempts).
async fn random_session_id(db: &impl ConnectionTrait) -> Result<String, DbErr> {
    let backend = db.get_database_backend();
    let sql = match backend {
        DatabaseBackend::Postgres => {
            "SELECT substr(replace(gen_random_uuid()::text, '-', ''), 1, 24)"
        }
        DatabaseBackend::MySql => "SELECT substr(lower(hex(random_bytes(16))), 1, 24)",
        _ => "SELECT substr(lower(hex(randomblob(16))), 1, 24)",
    };
    let row = db
        .query_one_raw(Statement::from_string(backend, sql.to_owned()))
        .await?
        .ok_or_else(|| DbErr::Custom("random session id query returned no row".to_owned()))?;
    row.try_get_by_index::<String>(0)
}

fn encode_json(value: &serde_json::Value) -> Result<String, DbErr> {
    serde_json::to_string(value).map_err(|error| DbErr::Custom(format!("json encode: {error}")))
}

fn decode_json(text: &str) -> Result<serde_json::Value, DbErr> {
    serde_json::from_str(text).map_err(|error| DbErr::Custom(format!("json decode: {error}")))
}

fn placeholders(count: usize) -> String {
    (0..count).map(|_| "?").collect::<Vec<_>>().join(", ")
}

/// Build a [`Statement`], rewriting `?` placeholders to `$n` on PostgreSQL.
///
/// Every raw query in this module writes `?` and binds positionally, so the
/// SQL text stays backend-neutral (the same helper shape as
/// `repo/directory.rs`).
fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    let backend = db.get_database_backend();
    if backend == DatabaseBackend::Postgres {
        let mut out = String::with_capacity(sql.len() + values.len() * 2);
        for (index, part) in sql.split('?').enumerate() {
            if index > 0 {
                out.push('$');
                out.push_str(&index.to_string());
            }
            out.push_str(part);
        }
        crate::repo::sql_stmt(backend, out, values)
    } else {
        crate::repo::sql_stmt(backend, sql.to_owned(), values)
    }
}

/// True when `err` is a unique-key / primary-key violation (Synapse retries
/// its id generation on exactly these).
fn is_unique_violation(err: &DbErr) -> bool {
    matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_)))
}

// ---------------------------------------------------------------------------
// access_tokens
// ---------------------------------------------------------------------------

/// Insert a new `access_tokens` row and return its id.
///
/// Synapse `add_access_token_to_user` (registration.py:2722): the row starts
/// with `used = false`. Synapse also seeds `last_validated` with the clock;
/// this column is documented as "epoch ms of last successful lookup", so it
/// starts NULL and is written by
/// [`update_access_token_last_validated`](self::update_access_token_last_validated).
pub async fn add_access_token_to_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    token: &str,
    device_id: Option<&str>,
    valid_until_ms: Option<i64>,
    puppets_user_id: Option<&str>,
    refresh_token_id: Option<i64>,
) -> Result<i64, DbErr> {
    let id = alloc_id(db, "access_tokens").await?;
    let model = access_tokens::ActiveModel {
        id: sea_orm::Set(id),
        token: sea_orm::Set(token.to_owned()),
        user_id: sea_orm::Set(user_id.to_owned()),
        device_id: sea_orm::Set(device_id.map(str::to_owned)),
        valid_until_ms: sea_orm::Set(valid_until_ms),
        puppets_user_id: sea_orm::Set(puppets_user_id.map(str::to_owned)),
        last_validated: sea_orm::Set(None),
        refresh_token_id: sea_orm::Set(refresh_token_id),
        used: sea_orm::Set(Some(false)),
    };
    // `exec_without_returning`: the id is allocated here, never DB-generated,
    // so the rowid readback of `ActiveModel::insert` is the wrong value.
    access_tokens::Entity::insert(model)
        .exec_without_returning(db)
        .await?;
    Ok(id)
}

/// Resolve an opaque access token to its meaning — the auth authority.
///
/// Synapse `_query_for_auth` (registration.py:766): `users` INNER JOIN
/// `access_tokens` on `users.name = COALESCE(puppets_user_id,
/// access_tokens.user_id)`. A token whose owning user has no `users` row is
/// invisible (INNER JOIN, as in Synapse). `is_guest` is the users flag
/// (SMALLINT 0/1).
///
/// `appservice_id` is **always** `None` here. Synapse's
/// `Requester.app_service_id` is `Some` only for requests carrying an
/// `as_token` (resolved by `api/auth/base.py:get_appservice_user`, tried
/// before this lookup) and is `None` for a puppet user's ordinary access
/// token — `users.appservice_id` records which AS *owns the account*, not who
/// authenticated the request. The as_token resolution path
/// (`shitpost-handlers/src/auth/login.rs`) fills
/// [`TokenLookupResult::appservice_id`] itself when it matched one.
pub async fn get_user_by_access_token(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<Option<TokenLookupResult>, DbErr> {
    let sql = "
        SELECT
            users.name AS user_id,
            users.is_guest,
            access_tokens.id AS token_id,
            access_tokens.device_id,
            access_tokens.valid_until_ms
        FROM users
        INNER JOIN access_tokens
            ON users.name = COALESCE(access_tokens.puppets_user_id, access_tokens.user_id)
        WHERE access_tokens.token = ?
    ";
    let row = db.query_one_raw(stmt(db, sql, vec![token.into()])).await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(TokenLookupResult {
        user_id: row.try_get_by_index::<String>(0)?,
        is_guest: row.try_get_by_index::<i16>(1)? != 0,
        // See the doc comment: account ownership is not caller identity.
        appservice_id: None,
        token_id: Some(row.try_get_by_index::<i64>(2)?),
        device_id: row.try_get_by_index::<Option<String>>(3)?,
        valid_until_ms: row.try_get_by_index::<Option<i64>>(4)?,
    }))
}

/// Logout of one session: delete the `access_tokens` row.
///
/// Synapse `delete_access_token` (registration.py:2546) deletes only the
/// access token row; the refresh token it was minted from survives until it
/// is rotated or revoked. Returns the number of rows deleted (0 when the
/// token was already gone).
pub async fn delete_access_token(
    db: &impl ConnectionTrait,
    access_token: &str,
) -> Result<u64, DbErr> {
    let result = access_tokens::Entity::delete_many()
        .filter(access_tokens::Column::Token.eq(access_token))
        .exec(db)
        .await?;
    Ok(result.rows_affected)
}

/// Every refresh token string of a user, for a placement move.
pub async fn user_refresh_tokens(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = refresh_tokens::Entity::find()
        .filter(refresh_tokens::Column::UserId.eq(user_id))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|row| row.token).collect())
}

/// Every access token string of a user, for a placement move.
pub async fn user_access_tokens(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = access_tokens::Entity::find()
        .filter(access_tokens::Column::UserId.eq(user_id))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|row| row.token).collect())
}

/// Revoke every access token (and every refresh token) belonging to a user.
///
/// Synapse `user_delete_access_tokens` (registration.py:2425) deletes both
/// tables with the same `user_id` filter. Returns the number of
/// `access_tokens` rows deleted. Callers: logout/all, password change,
/// deactivate.
pub async fn user_delete_access_tokens(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<u64, DbErr> {
    let deleted = user_delete_access_tokens_full(db, user_id, None, None).await?;
    Ok(deleted.len() as u64)
}

/// Revoke access tokens for specific devices (and the refresh tokens of
/// those devices).
///
/// Synapse `user_delete_access_tokens_for_devices` (registration.py:2486):
/// delete the access tokens first, then the refresh tokens. Returns the
/// number of `access_tokens` rows deleted.
pub async fn user_delete_access_tokens_for_devices(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_ids: &[String],
) -> Result<u64, DbErr> {
    let deleted = user_delete_access_tokens_for_devices_returning(db, user_id, device_ids).await?;
    Ok(deleted.len() as u64)
}

/// Synapse `user_delete_access_tokens` in full: revoke tokens for `user_id`,
/// optionally keeping `except_token_id` (the set-password flow), optionally
/// scoped to one `device_id`, and returning the deleted
/// `(token, id, device_id)` tuples so callers can invalidate memcached
/// lookups.
///
/// `access_tokens` rows are deleted first, then the FK-cascade emulation for
/// the deleted `refresh_tokens` rows (Synapse relies on
/// `access_tokens.refresh_token_id -> refresh_tokens(id) ON DELETE CASCADE`),
/// then the `refresh_tokens` rows themselves. Pass a `&DatabaseTransaction`
/// for all-or-nothing semantics.
pub async fn user_delete_access_tokens_full(
    db: &impl ConnectionTrait,
    user_id: &str,
    except_token_id: Option<i64>,
    device_id: Option<&str>,
) -> Result<Vec<DeletedAccessToken>, DbErr> {
    let mut conds = vec!["user_id = ?".to_owned()];
    let mut values: Vec<Value> = vec![user_id.into()];
    if let Some(device_id) = device_id {
        values.push(device_id.into());
        conds.push("device_id = ?".to_owned());
    }
    if let Some(except_token_id) = except_token_id {
        values.push(except_token_id.into());
        conds.push("id != ?".to_owned());
    }
    let where_clause = conds.join(" AND ");

    let rows = db
        .query_all_raw(stmt(
            db,
            &format!("SELECT token, id, device_id FROM access_tokens WHERE {where_clause}"),
            values.clone(),
        ))
        .await?;
    let mut deleted = Vec::with_capacity(rows.len());
    for row in rows {
        deleted.push(DeletedAccessToken {
            token: row.try_get_by_index::<String>(0)?,
            token_id: row.try_get_by_index::<i64>(1)?,
            device_id: row.try_get_by_index::<Option<String>>(2)?,
        });
    }

    // Synapse deletes the same rows from access_tokens and refresh_tokens
    // (the except_token_id carve-out is not applied to refresh_tokens —
    // registration.py:2453-2455).
    db.execute_raw(stmt(
        db,
        &format!("DELETE FROM access_tokens WHERE {where_clause}"),
        values.clone(),
    ))
    .await?;
    // The refresh_tokens side of the same filter (no except_token_id).
    let mut refresh_values = vec![user_id.into()];
    let mut refresh_conds = vec!["user_id = ?".to_owned()];
    if let Some(device_id) = device_id {
        refresh_values.push(device_id.into());
        refresh_conds.push("device_id = ?".to_owned());
    }
    let refresh_where = refresh_conds.join(" AND ");
    db.execute_raw(stmt(
        db,
        &format!(
            "DELETE FROM access_tokens WHERE refresh_token_id IN \
             (SELECT id FROM refresh_tokens WHERE {refresh_where})"
        ),
        refresh_values.clone(),
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        &format!("DELETE FROM refresh_tokens WHERE {refresh_where}"),
        refresh_values,
    ))
    .await?;
    Ok(deleted)
}

/// [`user_delete_access_tokens_for_devices`] returning the deleted rows (for
/// cache invalidation). Batches of 1000 device ids, like Synapse.
pub async fn user_delete_access_tokens_for_devices_returning(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_ids: &[String],
) -> Result<Vec<DeletedAccessToken>, DbErr> {
    let mut deleted = Vec::new();
    if device_ids.is_empty() {
        return Ok(deleted);
    }
    for batch in device_ids.chunks(1000) {
        let list = placeholders(batch.len());
        let mut values: Vec<Value> = batch.iter().map(|id| id.into()).collect();
        values.push(user_id.into());

        let rows = db
            .query_all_raw(stmt(
                db,
                &format!(
                    "SELECT token, id, device_id FROM access_tokens \
                     WHERE device_id IN ({list}) AND user_id = ?"
                ),
                values.clone(),
            ))
            .await?;
        for row in rows {
            deleted.push(DeletedAccessToken {
                token: row.try_get_by_index::<String>(0)?,
                token_id: row.try_get_by_index::<i64>(1)?,
                device_id: row.try_get_by_index::<Option<String>>(2)?,
            });
        }

        // Access tokens first (so their identities can be captured), then the
        // FK-cascade emulation for the refresh rows about to go, then the
        // refresh rows (Synapse registration.py:2514-2536).
        db.execute_raw(stmt(
            db,
            &format!("DELETE FROM access_tokens WHERE device_id IN ({list}) AND user_id = ?"),
            values.clone(),
        ))
        .await?;
        db.execute_raw(stmt(
            db,
            &format!(
                "DELETE FROM access_tokens WHERE refresh_token_id IN \
                 (SELECT id FROM refresh_tokens WHERE device_id IN ({list}) AND user_id = ?)"
            ),
            values.clone(),
        ))
        .await?;
        db.execute_raw(stmt(
            db,
            &format!("DELETE FROM refresh_tokens WHERE device_id IN ({list}) AND user_id = ?"),
            values,
        ))
        .await?;
    }
    Ok(deleted)
}

/// Set `access_tokens.used = true` so a later refresh of the parent token is
/// recognised as reuse.
///
/// Synapse `mark_access_token_as_used` (registration.py:2000). The flag only
/// ever moves false -> true, so repeating the call is a harmless no-op.
/// `DbErr::RecordNotUpdated` when no such token exists (Synapse's
/// `simple_update_one` raises `StoreError` there).
pub async fn mark_access_token_as_used(
    db: &impl ConnectionTrait,
    token_id: i64,
) -> Result<u64, DbErr> {
    let model = access_tokens::ActiveModel {
        id: sea_orm::Set(token_id),
        used: sea_orm::Set(Some(true)),
        ..Default::default()
    };
    let result = access_tokens::Entity::update(model)
        .exec_without_returning(db)
        .await?;
    Ok(result.rows_affected)
}

/// Read `access_tokens.last_validated` for soft-logout / freshness decisions.
///
/// `None` when the token does not exist or has never been validated (Synapse
/// `get_access_token_last_validated`, registration.py:1610, raises on a
/// missing row and maps NULL to 0 — the design's `Option` collapses both).
pub async fn get_access_token_last_validated(
    db: &impl ConnectionTrait,
    token_id: i64,
) -> Result<Option<i64>, DbErr> {
    let row = access_tokens::Entity::find_by_id(token_id).one(db).await?;
    Ok(row.and_then(|row| row.last_validated))
}

/// Bump `access_tokens.last_validated` on a successful token lookup
/// (Synapse `update_access_token_last_validated`, registration.py:1629).
/// `DbErr::RecordNotUpdated` when no such token exists (Synapse's
/// `simple_update_one` raises `StoreError` there).
pub async fn update_access_token_last_validated(
    db: &impl ConnectionTrait,
    token_id: i64,
) -> Result<u64, DbErr> {
    update_access_token_last_validated_at(db, token_id, now_ms()).await
}

/// [`update_access_token_last_validated`] with an explicit clock reading.
pub async fn update_access_token_last_validated_at(
    db: &impl ConnectionTrait,
    token_id: i64,
    now_ms: i64,
) -> Result<u64, DbErr> {
    let model = access_tokens::ActiveModel {
        id: sea_orm::Set(token_id),
        last_validated: sea_orm::Set(Some(now_ms)),
        ..Default::default()
    };
    let result = access_tokens::Entity::update(model)
        .exec_without_returning(db)
        .await?;
    Ok(result.rows_affected)
}

// ---------------------------------------------------------------------------
// refresh_tokens
// ---------------------------------------------------------------------------

/// Insert a `refresh_tokens` row and return its id (Synapse
/// `add_refresh_token_to_user`, registration.py:2767).
pub async fn add_refresh_token_to_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    token: &str,
    expiry_ts: Option<i64>,
    ultimate_session_expiry_ts: Option<i64>,
) -> Result<i64, DbErr> {
    let id = alloc_id(db, "refresh_tokens").await?;
    let model = refresh_tokens::ActiveModel {
        id: sea_orm::Set(id),
        user_id: sea_orm::Set(user_id.to_owned()),
        device_id: sea_orm::Set(device_id.to_owned()),
        token: sea_orm::Set(token.to_owned()),
        next_token_id: sea_orm::Set(None),
        expiry_ts: sea_orm::Set(expiry_ts),
        ultimate_session_expiry_ts: sea_orm::Set(ultimate_session_expiry_ts),
    };
    refresh_tokens::Entity::insert(model)
        .exec_without_returning(db)
        .await?;
    Ok(id)
}

/// Look up a refresh token with the rotation-reuse hints (Synapse
/// `lookup_refresh_token`, registration.py:2023).
///
/// `has_next_refresh_token_been_refreshed` = the replacement has itself been
/// replaced. `has_next_access_token_been_used` = the access token minted from
/// the replacement has been presented (`access_tokens.used`, NULL as false).
pub async fn lookup_refresh_token(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<Option<RefreshTokenLookupResult>, DbErr> {
    let sql = "
        SELECT
            rt.id AS token_id,
            rt.user_id,
            rt.device_id,
            rt.token,
            rt.next_token_id,
            CAST((CASE WHEN nrt.next_token_id IS NOT NULL THEN 1 ELSE 0 END) AS BIGINT) \
                AS has_next_refresh_token_been_refreshed,
            at.used AS has_next_access_token_been_used,
            rt.expiry_ts,
            rt.ultimate_session_expiry_ts
        FROM refresh_tokens rt
        LEFT JOIN refresh_tokens nrt ON rt.next_token_id = nrt.id
        LEFT JOIN access_tokens at ON at.refresh_token_id = nrt.id
        WHERE rt.token = ?
    ";
    let row = db.query_one_raw(stmt(db, sql, vec![token.into()])).await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(RefreshTokenLookupResult {
        token_id: row.try_get_by_index::<i64>(0)?,
        user_id: row.try_get_by_index::<String>(1)?,
        device_id: row.try_get_by_index::<String>(2)?,
        token: row.try_get_by_index::<String>(3)?,
        next_token_id: row.try_get_by_index::<Option<i64>>(4)?,
        has_next_refresh_token_been_refreshed: row.try_get_by_index::<i64>(5)? != 0,
        has_next_access_token_been_used: row.try_get_by_index::<Option<bool>>(6)?.unwrap_or(false),
        expiry_ts: row.try_get_by_index::<Option<i64>>(7)?,
        ultimate_session_expiry_ts: row.try_get_by_index::<Option<i64>>(8)?,
    }))
}

/// Link a consumed refresh token to its replacement (rotation).
///
/// Synapse `replace_refresh_token` (registration.py:2069) in full: set
/// `next_token_id`, delete the previous successor (if any), and delete every
/// predecessor that points at `token_id` — "we only want to keep the last 2
/// refresh tokens". Each deleted refresh row takes its access tokens with it
/// (Synapse's `ON DELETE CASCADE`, which we emulate explicitly because the
/// schema has no foreign keys). Returns 1 when the link was written;
/// `DbErr::RecordNotUpdated` when `token_id` does not exist (Synapse's
/// `simple_update_one_txn` raises `StoreError` in the same case). Pass a
/// `&DatabaseTransaction` for the whole sequence to be atomic.
pub async fn replace_refresh_token(
    db: &impl ConnectionTrait,
    token_id: i64,
    next_token_id: i64,
) -> Result<u64, DbErr> {
    let old_next = refresh_tokens::Entity::find_by_id(token_id)
        .one(db)
        .await?
        .and_then(|row| row.next_token_id);

    let model = refresh_tokens::ActiveModel {
        id: sea_orm::Set(token_id),
        next_token_id: sea_orm::Set(Some(next_token_id)),
        ..Default::default()
    };
    let result = refresh_tokens::Entity::update(model)
        .exec_without_returning(db)
        .await?;
    let linked = result.rows_affected;

    // Delete the previous successor (cascading to its access tokens).
    if let Some(old_next) = old_next {
        delete_refresh_token_cascading(db, old_next).await?;
    }
    // Delete predecessors of `token_id` (cascading to their access tokens).
    let predecessors = db
        .query_all_raw(stmt(
            db,
            "SELECT id FROM refresh_tokens WHERE next_token_id = ?",
            vec![token_id.into()],
        ))
        .await?;
    let ids: Vec<i64> = predecessors
        .into_iter()
        .map(|row| row.try_get_by_index::<i64>(0))
        .collect::<Result<_, _>>()?;
    for id in ids {
        delete_refresh_token_cascading(db, id).await?;
    }
    Ok(linked)
}

/// Delete one `refresh_tokens` row and the `access_tokens` rows that point at
/// it — the `ON DELETE CASCADE` Synapse declares and we cannot.
async fn delete_refresh_token_cascading(
    db: &impl ConnectionTrait,
    refresh_token_id: i64,
) -> Result<(), DbErr> {
    access_tokens::Entity::delete_many()
        .filter(access_tokens::Column::RefreshTokenId.eq(refresh_token_id))
        .exec(db)
        .await?;
    refresh_tokens::Entity::delete_many()
        .filter(refresh_tokens::Column::Id.eq(refresh_token_id))
        .exec(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// ui_auth_sessions
// ---------------------------------------------------------------------------

/// Create a UIAA session with a fresh random `session_id` (Synapse
/// `create_ui_auth_session`, ui_auth.py:54: insert, retrying on unique
/// conflict up to 5 times). `serverdict` starts as the empty object.
pub async fn create_ui_auth_session(
    db: &impl ConnectionTrait,
    clientdict: &serde_json::Value,
    uri: &str,
    method: &str,
    description: &str,
) -> Result<UIAuthSessionData, DbErr> {
    let mut last_error = None;
    let creation_time = now_ms();
    for _ in 0..5 {
        let session_id = random_session_id(db).await?;
        let model = ui_auth_sessions::ActiveModel {
            session_id: sea_orm::Set(session_id.clone()),
            creation_time: sea_orm::Set(creation_time),
            serverdict: sea_orm::Set("{}".to_owned()),
            clientdict: sea_orm::Set(encode_json(clientdict)?),
            uri: sea_orm::Set(uri.to_owned()),
            method: sea_orm::Set(method.to_owned()),
            description: sea_orm::Set(description.to_owned()),
        };
        match ui_auth_sessions::Entity::insert(model)
            .exec_without_returning(db)
            .await
        {
            Ok(_) => {
                return Ok(UIAuthSessionData {
                    session_id,
                    creation_time,
                    serverdict: serde_json::json!({}),
                    clientdict: clientdict.clone(),
                    uri: uri.to_owned(),
                    method: method.to_owned(),
                    description: description.to_owned(),
                });
            }
            Err(error) if is_unique_violation(&error) => last_error = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        DbErr::Custom("couldn't generate a unique ui auth session id".to_owned())
    }))
}

/// Fetch a UIAA session (Synapse `get_ui_auth_session`, ui_auth.py:116).
/// `None` when the session does not exist.
pub async fn get_ui_auth_session(
    db: &impl ConnectionTrait,
    session_id: &str,
) -> Result<Option<UIAuthSessionData>, DbErr> {
    let Some(row) = ui_auth_sessions::Entity::find_by_id(session_id)
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(UIAuthSessionData {
        session_id: row.session_id,
        creation_time: row.creation_time,
        serverdict: decode_json(&row.serverdict)?,
        clientdict: decode_json(&row.clientdict)?,
        uri: row.uri,
        method: row.method,
        description: row.description,
    }))
}

/// Upsert the result of a completed UIAA stage (Synapse
/// `mark_ui_auth_stage_complete`, ui_auth.py:141). Idempotent per
/// `(session_id, stage_type)` so registration can re-complete a stage.
///
/// Synapse fails with `400 Unknown session ID` when the session does not
/// exist (its FK raises); we check explicitly because the schema has no
/// foreign keys.
pub async fn mark_ui_auth_stage_complete(
    db: &impl ConnectionTrait,
    session_id: &str,
    stage_type: &str,
    result: &serde_json::Value,
) -> Result<u64, DbErr> {
    if ui_auth_sessions::Entity::find_by_id(session_id)
        .one(db)
        .await?
        .is_none()
    {
        return Err(DbErr::RecordNotFound(format!(
            "Unknown session ID: {session_id}"
        )));
    }
    let model = ui_auth_sessions_credentials::ActiveModel {
        session_id: sea_orm::Set(session_id.to_owned()),
        stage_type: sea_orm::Set(stage_type.to_owned()),
        result: sea_orm::Set(encode_json(result)?),
    };
    let mut conflict = OnConflict::columns([
        ui_auth_sessions_credentials::Column::SessionId,
        ui_auth_sessions_credentials::Column::StageType,
    ]);
    conflict.update_column(ui_auth_sessions_credentials::Column::Result);
    let rows = ui_auth_sessions_credentials::Entity::insert(model)
        .on_conflict(conflict)
        .exec_without_returning(db)
        .await?;
    Ok(rows)
}

/// Read every completed stage result of a UIAA session (Synapse
/// `get_completed_ui_auth_stages`, ui_auth.py:171).
pub async fn get_completed_ui_auth_stages(
    db: &impl ConnectionTrait,
    session_id: &str,
) -> Result<HashMap<String, serde_json::Value>, DbErr> {
    let rows = ui_auth_sessions_credentials::Entity::find()
        .filter(ui_auth_sessions_credentials::Column::SessionId.eq(session_id))
        .all(db)
        .await?;
    let mut stages = HashMap::with_capacity(rows.len());
    for row in rows {
        stages.insert(row.stage_type, decode_json(&row.result)?);
    }
    Ok(stages)
}

/// Replace the stored `clientdict` of a UIAA session (Synapse
/// `set_ui_auth_clientdict`, ui_auth.py:198). `DbErr::RecordNotUpdated` when
/// the session does not exist (Synapse's `simple_update_one` raises
/// `StoreError` there).
pub async fn set_ui_auth_clientdict(
    db: &impl ConnectionTrait,
    session_id: &str,
    clientdict: &serde_json::Value,
) -> Result<u64, DbErr> {
    let model = ui_auth_sessions::ActiveModel {
        session_id: sea_orm::Set(session_id.to_owned()),
        clientdict: sea_orm::Set(encode_json(clientdict)?),
        ..Default::default()
    };
    let result = ui_auth_sessions::Entity::update(model)
        .exec_without_returning(db)
        .await?;
    Ok(result.rows_affected)
}

/// Replace the stored `serverdict` of a UIAA session wholesale.
/// `DbErr::RecordNotUpdated` when the session does not exist.
///
/// Synapse's `set_ui_auth_session_data` (ui_auth.py:219) merges one key into
/// the dict inside a transaction; the design's signature carries the whole
/// dict, so a caller doing read-modify-write must use
/// [`set_ui_auth_session_data_key`] instead to stay atomic across processes.
pub async fn set_ui_auth_session_data(
    db: &impl ConnectionTrait,
    session_id: &str,
    serverdict: &serde_json::Value,
) -> Result<u64, DbErr> {
    let model = ui_auth_sessions::ActiveModel {
        session_id: sea_orm::Set(session_id.to_owned()),
        serverdict: sea_orm::Set(encode_json(serverdict)?),
        ..Default::default()
    };
    let result = ui_auth_sessions::Entity::update(model)
        .exec_without_returning(db)
        .await?;
    Ok(result.rows_affected)
}

/// Read the stored `serverdict` of a UIAA session. `None` when the session
/// does not exist.
pub async fn get_ui_auth_session_data(
    db: &impl ConnectionTrait,
    session_id: &str,
) -> Result<Option<serde_json::Value>, DbErr> {
    let Some(row) = ui_auth_sessions::Entity::find_by_id(session_id)
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(decode_json(&row.serverdict)?))
}

/// Merge one key into `serverdict` — Synapse `set_ui_auth_session_data`
/// (ui_auth.py:219-262) exactly: read the dict, set the key, write it back.
/// Callers with a `&DatabaseTransaction` get Synapse's atomicity; two
/// processes without one can lose an update, so always pass a transaction.
pub async fn set_ui_auth_session_data_key(
    db: &impl ConnectionTrait,
    session_id: &str,
    key: &str,
    value: &serde_json::Value,
) -> Result<u64, DbErr> {
    let Some(row) = ui_auth_sessions::Entity::find_by_id(session_id)
        .one(db)
        .await?
    else {
        return Err(DbErr::RecordNotFound(format!(
            "Unknown session ID: {session_id}"
        )));
    };
    let mut serverdict = decode_json(&row.serverdict)?;
    let object = serverdict.as_object_mut().ok_or_else(|| {
        DbErr::Custom(format!(
            "ui_auth_sessions.serverdict is not an object: {session_id}"
        ))
    })?;
    object.insert(key.to_owned(), value.clone());
    set_ui_auth_session_data(db, session_id, &serverdict).await
}

/// Read one key of `serverdict` (Synapse `get_ui_auth_session_data` with a
/// default). `None` when the session does not exist or the key is unset.
pub async fn get_ui_auth_session_data_key(
    db: &impl ConnectionTrait,
    session_id: &str,
    key: &str,
) -> Result<Option<serde_json::Value>, DbErr> {
    Ok(get_ui_auth_session_data(db, session_id)
        .await?
        .and_then(|serverdict| serverdict.get(key).cloned()))
}

/// Record `(ip, user_agent)` against a UIAA session (Synapse
/// `add_user_agent_ip_to_ui_auth_session`, ui_auth.py:288 — an upsert with no
/// value column, so a repeat is a no-op). Returns 1 when the row was
/// inserted, 0 when it already existed.
pub async fn add_user_agent_ip_to_ui_auth_session(
    db: &impl ConnectionTrait,
    session_id: &str,
    ip: &str,
    user_agent: &str,
) -> Result<u64, DbErr> {
    let model = ui_auth_sessions_ips::ActiveModel {
        session_id: sea_orm::Set(session_id.to_owned()),
        ip: sea_orm::Set(ip.to_owned()),
        user_agent: sea_orm::Set(user_agent.to_owned()),
    };
    let mut conflict = OnConflict::columns([
        ui_auth_sessions_ips::Column::SessionId,
        ui_auth_sessions_ips::Column::Ip,
        ui_auth_sessions_ips::Column::UserAgent,
    ]);
    conflict.do_nothing();
    let rows = ui_auth_sessions_ips::Entity::insert(model)
        .on_conflict(conflict)
        .exec_without_returning(db)
        .await?;
    Ok(rows)
}

/// The `(ip, user_agent)` pairs recorded for a UIAA session.
///
/// Synapse `get_user_agents_ips_to_ui_auth_session` (ui_auth.py:302) returns
/// `(user_agent, ip)` in an unspecified order; the design's contract is
/// `(ip, user_agent)` pairs, and the rows are ordered by `(ip, user_agent)`
/// for determinism.
pub async fn get_user_agents_ips_to_ui_auth_session(
    db: &impl ConnectionTrait,
    session_id: &str,
) -> Result<Vec<(String, String)>, DbErr> {
    let mut rows = ui_auth_sessions_ips::Entity::find()
        .filter(ui_auth_sessions_ips::Column::SessionId.eq(session_id))
        .all(db)
        .await?;
    rows.sort_by(|left, right| (&left.ip, &left.user_agent).cmp(&(&right.ip, &right.user_agent)));
    Ok(rows
        .into_iter()
        .map(|row| (row.ip, row.user_agent))
        .collect())
}

/// Delete UIAA sessions created at or before `expiration_time` (unix ms),
/// together with their credential and IP rows.
///
/// Synapse `delete_old_ui_auth_sessions` / `_delete_old_ui_auth_sessions_txn`
/// (ui_auth.py:321-397): before the credential rows go, every
/// `m.login.registration_token` stage whose result is still the **token
/// string** (a completed registration rewrites the result to `true`) gives its
/// `pending` claim back via
/// [`crate::repo::accounts::release_registration_token_pending`]. Pass a
/// `&DatabaseTransaction` so the release and the deletes commit together.
/// Returns the number of `ui_auth_sessions` rows deleted.
pub async fn delete_old_ui_auth_sessions(
    db: &impl ConnectionTrait,
    expiration_time: i64,
) -> Result<(u64, std::collections::HashMap<String, u64>), DbErr> {
    let expired: Vec<String> = ui_auth_sessions::Entity::find()
        .filter(ui_auth_sessions::Column::CreationTime.lte(expiration_time))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.session_id)
        .collect();
    if expired.is_empty() {
        return Ok((0, Default::default()));
    }
    // Release pending registration-token claims first (Synapse ui_auth.py:353).
    let token_rows = ui_auth_sessions_credentials::Entity::find()
        .filter(ui_auth_sessions_credentials::Column::SessionId.is_in(expired.iter().cloned()))
        .filter(ui_auth_sessions_credentials::Column::StageType.eq("m.login.registration_token"))
        .all(db)
        .await?;
    let mut per_session: std::collections::HashMap<String, Vec<String>> = HashMap::new();
    for row in token_rows {
        let result = decode_json(&row.result)?;
        if let Some(token) = result.as_str() {
            per_session
                .entry(row.session_id)
                .or_default()
                .push(token.to_owned());
        }
    }

    // Delete each session individually and count only the one that won the
    // row, so overlapping reapers do not release the same claim twice.
    let mut deleted = 0u64;
    let mut claims: HashMap<String, u64> = HashMap::new();
    for id in expired {
        let res = db
            .execute_raw(stmt(
                db,
                "DELETE FROM ui_auth_sessions WHERE session_id = ?",
                vec![id.as_str().into()],
            ))
            .await?;
        if res.rows_affected() == 0 {
            continue;
        }
        deleted += 1;
        db.execute_raw(stmt(
            db,
            "DELETE FROM ui_auth_sessions_ips WHERE session_id = ?",
            vec![id.as_str().into()],
        ))
        .await?;
        db.execute_raw(stmt(
            db,
            "DELETE FROM ui_auth_sessions_credentials WHERE session_id = ?",
            vec![id.as_str().into()],
        ))
        .await?;
        for token in per_session.get(&id).into_iter().flatten() {
            *claims.entry(token.clone()).or_insert(0) += 1;
        }
    }
    for (token, count) in &claims {
        super::accounts::release_registration_token_pending(db, token, *count as i64)
            .await
            .map_err(|error| DbErr::Custom(error.to_string()))?;
    }

    Ok((deleted, claims))
}

// ---------------------------------------------------------------------------
// login_tokens
// ---------------------------------------------------------------------------

/// Mint an `m.login.token` credential (Synapse `add_login_token_to_user`,
/// registration.py:2122).
pub async fn add_login_token_to_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    token: &str,
    expiry_ts: i64,
    auth_provider_id: Option<&str>,
    auth_provider_session_id: Option<&str>,
) -> Result<(), DbErr> {
    let model = login_tokens::ActiveModel {
        token: sea_orm::Set(token.to_owned()),
        user_id: sea_orm::Set(user_id.to_owned()),
        expiry_ts: sea_orm::Set(expiry_ts),
        used_ts: sea_orm::Set(None),
        auth_provider_id: sea_orm::Set(auth_provider_id.map(str::to_owned)),
        auth_provider_session_id: sea_orm::Set(auth_provider_session_id.map(str::to_owned)),
    };
    login_tokens::Entity::insert(model)
        .exec_without_returning(db)
        .await?;
    Ok(())
}

/// Atomically consume a login token.
///
/// Synapse `_consume_login_token` (registration.py:2154), with the one-shot
/// gate moved into SQL (see [`consume_login_token_status`]): missing /
/// already used / expired all return `None` here because
/// `handlers/auth.py:1473` maps all three to the same `403 M_FORBIDDEN`.
/// `None` is "invalid".
pub async fn consume_login_token(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<Option<LoginTokenLookupResult>, DbErr> {
    match consume_login_token_status(db, token, now_ms()).await? {
        ConsumeLoginTokenStatus::Consumed(result) => Ok(Some(result)),
        ConsumeLoginTokenStatus::NotFound
        | ConsumeLoginTokenStatus::AlreadyUsed
        | ConsumeLoginTokenStatus::Expired => Ok(None),
    }
}

/// [`consume_login_token`] with an explicit clock reading.
pub async fn consume_login_token_at(
    db: &impl ConnectionTrait,
    token: &str,
    now_ms: i64,
) -> Result<Option<LoginTokenLookupResult>, DbErr> {
    match consume_login_token_status(db, token, now_ms).await? {
        ConsumeLoginTokenStatus::Consumed(result) => Ok(Some(result)),
        ConsumeLoginTokenStatus::NotFound
        | ConsumeLoginTokenStatus::AlreadyUsed
        | ConsumeLoginTokenStatus::Expired => Ok(None),
    }
}

/// [`consume_login_token`] keeping Synapse's three failure classes apart for
/// metrics (`invalid_login_token_counter` labels in `handlers/auth.py:1476`).
///
/// The one-shot gate is a single conditional `UPDATE ... WHERE used_ts IS
/// NULL`: the database serialises two concurrent consumes and exactly one of
/// them claims the row. (Synapse's `_consume_login_token` reads first and
/// stamps after, so two processes can both observe an unused token and both
/// succeed. Synapse also overwrites `used_ts` on a refused retry; we keep the
/// first consume time.)
pub async fn consume_login_token_status(
    db: &impl ConnectionTrait,
    token: &str,
    now_ms: i64,
) -> Result<ConsumeLoginTokenStatus, DbErr> {
    let Some(row) = login_tokens::Entity::find_by_id(token).one(db).await? else {
        return Ok(ConsumeLoginTokenStatus::NotFound);
    };
    let claimed = login_tokens::Entity::update_many()
        .col_expr(login_tokens::Column::UsedTs, Expr::value(Some(now_ms)))
        .filter(login_tokens::Column::Token.eq(token))
        .filter(login_tokens::Column::UsedTs.is_null())
        .exec(db)
        .await?
        .rows_affected;
    if claimed == 0 {
        // A concurrent (or earlier) consume got there first.
        return Ok(ConsumeLoginTokenStatus::AlreadyUsed);
    }
    if now_ms > row.expiry_ts {
        // Expired tokens are still stamped used and then refused — Synapse
        // stamps before classifying (registration.py:2168-2200).
        return Ok(ConsumeLoginTokenStatus::Expired);
    }
    Ok(ConsumeLoginTokenStatus::Consumed(LoginTokenLookupResult {
        user_id: row.user_id,
        auth_provider_id: row.auth_provider_id,
        auth_provider_session_id: row.auth_provider_session_id,
    }))
}

/// Invalidate sibling login tokens issued for the same IdP session (Synapse
/// `invalidate_login_tokens_by_session_id`, registration.py:2227: stamp
/// `used_ts` on every matching row, already-used rows included).
pub async fn invalidate_login_tokens_by_session_id(
    db: &impl ConnectionTrait,
    auth_provider_id: &str,
    auth_provider_session_id: &str,
) -> Result<u64, DbErr> {
    invalidate_login_tokens_by_session_id_at(
        db,
        auth_provider_id,
        auth_provider_session_id,
        now_ms(),
    )
    .await
}

/// [`invalidate_login_tokens_by_session_id`] with an explicit clock reading.
pub async fn invalidate_login_tokens_by_session_id_at(
    db: &impl ConnectionTrait,
    auth_provider_id: &str,
    auth_provider_session_id: &str,
    now_ms: i64,
) -> Result<u64, DbErr> {
    let result = login_tokens::Entity::update_many()
        .col_expr(login_tokens::Column::UsedTs, Expr::value(Some(now_ms)))
        .filter(login_tokens::Column::AuthProviderId.eq(auth_provider_id))
        .filter(login_tokens::Column::AuthProviderSessionId.eq(auth_provider_session_id))
        .exec(db)
        .await?;
    Ok(result.rows_affected)
}

/// Remove login tokens whose expiry has passed.
///
/// Synapse `_delete_expired_login_tokens` (registration.py:3012) keeps the
/// rows for an extra 5 minutes so post-expiry use can be measured; the caller
/// supplies the cutoff (`now - 5 * 60 * 1000` to match Synapse).
pub async fn delete_expired_login_tokens(
    db: &impl ConnectionTrait,
    expired_before_ts: i64,
) -> Result<u64, DbErr> {
    let result = login_tokens::Entity::delete_many()
        .filter(login_tokens::Column::ExpiryTs.lte(expired_before_ts))
        .exec(db)
        .await?;
    Ok(result.rows_affected)
}

// ---------------------------------------------------------------------------
// open_id_tokens
// ---------------------------------------------------------------------------

/// Mint an OpenID token (Synapse `insert_open_id_token`, openid.py:28).
pub async fn insert_open_id_token(
    db: &impl ConnectionTrait,
    token: &str,
    ts_valid_until_ms: i64,
    user_id: &str,
) -> Result<(), DbErr> {
    let model = open_id_tokens::ActiveModel {
        token: sea_orm::Set(token.to_owned()),
        ts_valid_until_ms: sea_orm::Set(ts_valid_until_ms),
        user_id: sea_orm::Set(user_id.to_owned()),
    };
    open_id_tokens::Entity::insert(model)
        .exec_without_returning(db)
        .await?;
    Ok(())
}

/// The user an OpenID token authenticates, if it exists and has not expired
/// (Synapse `get_user_id_for_open_id_token`, openid.py:41:
/// `WHERE token = ? AND ? <= ts_valid_until_ms`).
pub async fn get_user_id_for_open_id_token(
    db: &impl ConnectionTrait,
    token: &str,
    ts_now_ms: i64,
) -> Result<Option<String>, DbErr> {
    let Some(row) = open_id_tokens::Entity::find_by_id(token).one(db).await? else {
        return Ok(None);
    };
    if ts_now_ms <= row.ts_valid_until_ms {
        Ok(Some(row.user_id))
    } else {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

/// Insert a row into the generic sessions store with a caller-chosen id and
/// an absolute expiry. SSO continuations use this so a login flow can span
/// processes (Synapse `session.py:61` is the id-generating variant; see
/// [`create_session_generated`]).
pub async fn create_session(
    db: &impl ConnectionTrait,
    session_type: &str,
    session_id: &str,
    value: &serde_json::Value,
    expiry_time_ms: i64,
) -> Result<(), DbErr> {
    let model = sessions::ActiveModel {
        session_type: sea_orm::Set(session_type.to_owned()),
        session_id: sea_orm::Set(session_id.to_owned()),
        value: sea_orm::Set(encode_json(value)?),
        expiry_time_ms: sea_orm::Set(expiry_time_ms),
    };
    sessions::Entity::insert(model)
        .exec_without_returning(db)
        .await?;
    Ok(())
}

/// Synapse `SessionStore.create_session` (session.py:61) in full: generate a
/// random session id and store `value` until `now + expiry_ms`, returning the
/// id. Retries on unique conflict, up to 5 attempts.
pub async fn create_session_generated(
    db: &impl ConnectionTrait,
    session_type: &str,
    value: &serde_json::Value,
    expiry_ms: i64,
) -> Result<String, DbErr> {
    let mut last_error = None;
    for _ in 0..5 {
        let session_id = random_session_id(db).await?;
        let expiry_time_ms = now_ms().saturating_add(expiry_ms);
        match create_session(db, session_type, &session_id, value, expiry_time_ms).await {
            Ok(()) => return Ok(session_id),
            Err(error) if is_unique_violation(&error) => last_error = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last_error
        .unwrap_or_else(|| DbErr::Custom("couldn't generate a unique session id".to_owned())))
}

/// Fetch a session value if present and not expired (Synapse
/// `SessionStore.get_session`, session.py:103 — rows past `expiry_time_ms`
/// are invisible even before the reaper deletes them).
pub async fn get_session(
    db: &impl ConnectionTrait,
    session_type: &str,
    session_id: &str,
) -> Result<Option<serde_json::Value>, DbErr> {
    get_session_at(db, session_type, session_id, now_ms()).await
}

/// [`get_session`] with an explicit clock reading.
pub async fn get_session_at(
    db: &impl ConnectionTrait,
    session_type: &str,
    session_id: &str,
    now_ms: i64,
) -> Result<Option<serde_json::Value>, DbErr> {
    let Some(row) = sessions::Entity::find_by_id((session_type.to_owned(), session_id.to_owned()))
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    if row.expiry_time_ms > now_ms {
        Ok(Some(decode_json(&row.value)?))
    } else {
        Ok(None)
    }
}

/// Delete expired session rows (Synapse `_delete_expired_sessions`,
/// session.py:141: `DELETE ... WHERE expiry_time_ms <= ?`).
pub async fn delete_expired_sessions(db: &impl ConnectionTrait, now_ms: i64) -> Result<u64, DbErr> {
    let result = sessions::Entity::delete_many()
        .filter(sessions::Column::ExpiryTimeMs.lte(now_ms))
        .exec(db)
        .await?;
    Ok(result.rows_affected)
}

// ---------------------------------------------------------------------------
// http_txn_id (durable HttpTransactionCache)
// ---------------------------------------------------------------------------

/// Look up the completed response for a `(requester_key, txn_id)` pair.
///
/// Synapse `HttpTransactionCache.fetch_or_execute_request`
/// (rest/client/transactions.py:80) replays the stored `(status_code, body)`
/// for an in-flight-or-done key. Errors are never stored, so a miss means
/// "execute".
pub async fn get_http_txn_response(
    db: &impl ConnectionTrait,
    key: &TxnCacheKey,
) -> Result<Option<HttpTxnResponse>, DbErr> {
    let Some(row) = http_txn_id::Entity::find()
        .filter(http_txn_id::Column::RequesterKey.eq(&key.requester_key))
        .filter(http_txn_id::Column::TxnId.eq(&key.txn_id))
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(HttpTxnResponse {
        id: row.id,
        key: TxnCacheKey {
            requester_key: row.requester_key,
            txn_id: row.txn_id,
        },
        method: row.method,
        path: row.path,
        status_code: row.status_code,
        response_json: decode_json(&row.response_json)?,
        created_ts: row.created_ts,
    }))
}

/// Cache a completed response for a `(requester_key, txn_id)` pair.
///
/// MUST run inside the same `DatabaseTransaction` as the operation's durable
/// side effects (impl-plan `http-txn-id`): a concurrent duplicate then blocks
/// on `UNIQUE (requester_key, txn_id)` and, after the winner commits, finds
/// the row to replay; a crash rolls back both the cache row and the side
/// effects. On conflict this returns the database's constraint error — the
/// caller re-reads with [`get_http_txn_response`] and replays.
pub async fn insert_http_txn_response(
    txn: &DatabaseTransaction,
    key: &TxnCacheKey,
    method: &str,
    path: &str,
    status_code: i32,
    response_json: &serde_json::Value,
    created_ts: i64,
) -> Result<i64, DbErr> {
    let id = alloc_id(txn, "http_txn_id").await?;
    let model = http_txn_id::ActiveModel {
        id: sea_orm::Set(id),
        requester_key: sea_orm::Set(key.requester_key.clone()),
        txn_id: sea_orm::Set(key.txn_id.clone()),
        method: sea_orm::Set(method.to_owned()),
        path: sea_orm::Set(path.to_owned()),
        status_code: sea_orm::Set(status_code),
        response_json: sea_orm::Set(encode_json(response_json)?),
        created_ts: sea_orm::Set(created_ts),
    };
    http_txn_id::Entity::insert(model)
        .exec_without_returning(txn)
        .await?;
    Ok(id)
}

/// Reap `http_txn_id` rows cached at or before `created_before_ts` (unix ms).
/// Synapse keeps its in-memory map 30-60 minutes (transactions.py
/// `CLEANUP_PERIOD`); the authentication binary calls this with `now - 3600s`.
pub async fn delete_old_http_txn_ids(
    db: &impl ConnectionTrait,
    created_before_ts: i64,
) -> Result<u64, DbErr> {
    let result = http_txn_id::Entity::delete_many()
        .filter(http_txn_id::Column::CreatedTs.lte(created_before_ts))
        .exec(db)
        .await?;
    Ok(result.rows_affected)
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage for every write/read pair against SQLite
    //! in-memory, running the real `0200_auth.sql` DDL.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    /// Strip `--` line comments and split on `;`.
    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => stripped.push_str(&line[..idx]),
                None => stripped.push_str(line),
            }
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// In-memory SQLite, one connection, with `0200_auth.sql` applied plus a
    /// minimal `users` fixture — the auth join reads `users.is_guest` and
    /// `users.appservice_id`, and `users` belongs to the accounts domain
    /// (its real migration is not this module's concern).
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        db.execute_unprepared(
            "CREATE TABLE users (
                name TEXT NOT NULL PRIMARY KEY,
                is_guest SMALLINT NOT NULL DEFAULT 0,
                appservice_id TEXT
            )",
        )
        .await
        .expect("users fixture");
        for statement in split_sql(include_str!("../migrations/0200_auth.sql")) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        db
    }

    async fn add_user(
        db: &DatabaseConnection,
        name: &str,
        is_guest: i16,
        appservice: Option<&str>,
    ) {
        let values: Vec<Value> = vec![
            name.into(),
            is_guest.into(),
            appservice.map(|s| s.to_owned()).into(),
        ];
        db.execute_raw(stmt(
            db,
            "INSERT INTO users (name, is_guest, appservice_id) VALUES (?, ?, ?)",
            values,
        ))
        .await
        .expect("users row");
    }

    #[tokio::test]
    async fn access_token_round_trip() {
        let db = test_db().await;
        add_user(&db, "@alice:test", 0, None).await;

        let id = add_access_token_to_user(
            &db,
            "@alice:test",
            "tok-1",
            Some("DEV"),
            Some(12345),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(id, 1, "ids come from auth_id_seq starting at 1");

        let lookup = get_user_by_access_token(&db, "tok-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lookup.user_id, "@alice:test");
        assert_eq!(lookup.device_id.as_deref(), Some("DEV"));
        assert_eq!(lookup.token_id, Some(id));
        assert!(!lookup.is_guest);
        assert_eq!(lookup.appservice_id, None);
        assert_eq!(lookup.valid_until_ms, Some(12345));

        // last_validated starts NULL and is bumped by the update.
        assert_eq!(
            get_access_token_last_validated(&db, id).await.unwrap(),
            None
        );
        assert_eq!(
            update_access_token_last_validated_at(&db, id, 777)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            get_access_token_last_validated(&db, id).await.unwrap(),
            Some(777)
        );

        assert_eq!(mark_access_token_as_used(&db, id).await.unwrap(), 1);
        let row = access_tokens::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.used, Some(true));

        assert_eq!(delete_access_token(&db, "tok-1").await.unwrap(), 1);
        assert_eq!(get_user_by_access_token(&db, "tok-1").await.unwrap(), None);
        assert_eq!(delete_access_token(&db, "tok-1").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn access_token_puppet_and_users_join() {
        let db = test_db().await;
        add_user(&db, "@as:test", 0, Some("as-1")).await;
        add_user(&db, "@alice:test", 1, None).await;

        add_access_token_to_user(
            &db,
            "@as:test",
            "tok-puppet",
            None,
            None,
            Some("@alice:test"),
            None,
        )
        .await
        .unwrap();

        // COALESCE(puppets_user_id, user_id): the effective user is the puppet.
        let lookup = get_user_by_access_token(&db, "tok-puppet")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lookup.user_id, "@alice:test");
        assert!(lookup.is_guest, "the flag comes from the effective user");

        // INNER JOIN: a token whose owner has no users row is invisible.
        add_access_token_to_user(&db, "@ghost:test", "tok-ghost", None, None, None, None)
            .await
            .unwrap();
        assert_eq!(
            get_user_by_access_token(&db, "tok-ghost").await.unwrap(),
            None
        );

        // An access token is never an as_token: `appservice_id` is `None`
        // even when `users.appservice_id` names the account's owning AS
        // (Synapse `Requester.app_service_id` is None for this caller).
        add_access_token_to_user(&db, "@as:test", "tok-as", None, None, None, None)
            .await
            .unwrap();
        let lookup = get_user_by_access_token(&db, "tok-as")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lookup.appservice_id, None);
    }

    #[tokio::test]
    async fn id_allocation_is_monotonic() {
        let db = test_db().await;
        add_user(&db, "@alice:test", 0, None).await;
        let a = add_access_token_to_user(&db, "@alice:test", "t-a", None, None, None, None)
            .await
            .unwrap();
        let b = add_access_token_to_user(&db, "@alice:test", "t-b", None, None, None, None)
            .await
            .unwrap();
        assert!(b > a, "ids must not collide or go backwards");
        let r1 = add_refresh_token_to_user(&db, "@alice:test", "D", "r-a", None, None)
            .await
            .unwrap();
        let r2 = add_refresh_token_to_user(&db, "@alice:test", "D", "r-b", None, None)
            .await
            .unwrap();
        assert!(r2 > r1);
    }

    #[tokio::test]
    async fn user_delete_access_tokens_round_trip() {
        let db = test_db().await;
        add_user(&db, "@alice:test", 0, None).await;
        add_access_token_to_user(&db, "@alice:test", "t1", Some("D1"), None, None, None)
            .await
            .unwrap();
        add_access_token_to_user(&db, "@alice:test", "t2", Some("D2"), None, None, None)
            .await
            .unwrap();
        add_refresh_token_to_user(&db, "@alice:test", "D1", "r1", None, None)
            .await
            .unwrap();
        add_refresh_token_to_user(&db, "@other:test", "D1", "r-other", None, None)
            .await
            .unwrap();

        let deleted = user_delete_access_tokens_full(&db, "@alice:test", None, None)
            .await
            .unwrap();
        assert_eq!(deleted.len(), 2);
        assert!(deleted.iter().any(|row| row.token == "t1"));
        assert!(deleted.iter().any(|row| row.token == "t2"));
        assert_eq!(get_user_by_access_token(&db, "t1").await.unwrap(), None);
        assert_eq!(get_user_by_access_token(&db, "t2").await.unwrap(), None);
        assert!(lookup_refresh_token(&db, "r1").await.unwrap().is_none());
        assert!(
            lookup_refresh_token(&db, "r-other")
                .await
                .unwrap()
                .is_some(),
            "other users' refresh tokens survive"
        );

        // except_token_id keeps exactly one session alive (set-password flow).
        add_access_token_to_user(&db, "@alice:test", "keep", Some("D"), None, None, None)
            .await
            .unwrap();
        add_access_token_to_user(&db, "@alice:test", "drop", Some("D"), None, None, None)
            .await
            .unwrap();
        let keep_id = get_user_by_access_token(&db, "keep")
            .await
            .unwrap()
            .unwrap()
            .token_id
            .unwrap();
        let deleted = user_delete_access_tokens_full(&db, "@alice:test", Some(keep_id), None)
            .await
            .unwrap();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].token, "drop");
        assert!(
            get_user_by_access_token(&db, "keep")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn user_delete_access_tokens_for_devices_round_trip() {
        let db = test_db().await;
        add_user(&db, "@alice:test", 0, None).await;
        add_access_token_to_user(&db, "@alice:test", "t-d1", Some("D1"), None, None, None)
            .await
            .unwrap();
        let refresh_id = add_refresh_token_to_user(&db, "@alice:test", "D1", "r-d1", None, None)
            .await
            .unwrap();
        // An access token minted from the device's refresh token but with no
        // device of its own: the FK cascade still takes it.
        add_access_token_to_user(
            &db,
            "@alice:test",
            "t-linked",
            None,
            None,
            None,
            Some(refresh_id),
        )
        .await
        .unwrap();
        add_access_token_to_user(&db, "@alice:test", "t-d2", Some("D2"), None, None, None)
            .await
            .unwrap();

        let deleted =
            user_delete_access_tokens_for_devices_returning(&db, "@alice:test", &["D1".to_owned()])
                .await
                .unwrap();
        let tokens: Vec<&str> = deleted.iter().map(|row| row.token.as_str()).collect();
        assert_eq!(tokens, vec!["t-d1"]);
        assert_eq!(get_user_by_access_token(&db, "t-d1").await.unwrap(), None);
        assert_eq!(
            get_user_by_access_token(&db, "t-linked").await.unwrap(),
            None,
            "cascade emulation deletes the access token linked to the deleted refresh token"
        );
        assert!(
            get_user_by_access_token(&db, "t-d2")
                .await
                .unwrap()
                .is_some()
        );
        assert!(lookup_refresh_token(&db, "r-d1").await.unwrap().is_none());

        assert_eq!(
            user_delete_access_tokens_for_devices(&db, "@alice:test", &[])
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn refresh_token_round_trip_and_rotation() {
        let db = test_db().await;
        add_user(&db, "@alice:test", 0, None).await;

        let first_id =
            add_refresh_token_to_user(&db, "@alice:test", "D", "r1", Some(1000), Some(5000))
                .await
                .unwrap();
        let fresh = lookup_refresh_token(&db, "r1").await.unwrap().unwrap();
        assert_eq!(fresh.token_id, first_id);
        assert_eq!(fresh.user_id, "@alice:test");
        assert_eq!(fresh.device_id, "D");
        assert_eq!(fresh.token, "r1");
        assert_eq!(fresh.next_token_id, None);
        assert!(!fresh.has_next_refresh_token_been_refreshed);
        assert!(!fresh.has_next_access_token_been_used);
        assert_eq!(fresh.expiry_ts, Some(1000));
        assert_eq!(fresh.ultimate_session_expiry_ts, Some(5000));

        // Rotation: r1 -> r2, with the access token minted alongside r2.
        let second_id = add_refresh_token_to_user(&db, "@alice:test", "D", "r2", None, Some(5000))
            .await
            .unwrap();
        assert_eq!(
            replace_refresh_token(&db, first_id, second_id)
                .await
                .unwrap(),
            1
        );

        let rotated = lookup_refresh_token(&db, "r1").await.unwrap().unwrap();
        assert_eq!(rotated.next_token_id, Some(second_id));
        assert!(!rotated.has_next_refresh_token_been_refreshed);
        assert!(!rotated.has_next_access_token_been_used);

        add_access_token_to_user(
            &db,
            "@alice:test",
            "at2",
            Some("D"),
            None,
            None,
            Some(second_id),
        )
        .await
        .unwrap();
        let at2_id = get_user_by_access_token(&db, "at2")
            .await
            .unwrap()
            .unwrap()
            .token_id
            .unwrap();
        mark_access_token_as_used(&db, at2_id).await.unwrap();
        let rotated = lookup_refresh_token(&db, "r1").await.unwrap().unwrap();
        assert!(
            rotated.has_next_access_token_been_used,
            "the access token minted from the replacement was presented"
        );

        // Rotating again: r2 -> r3. Synapse keeps only the last two rows, so
        // the predecessor of the rotated token (r1) is deleted here; r2
        // survives as the predecessor of the latest (registration.py:2105).
        let third_id = add_refresh_token_to_user(&db, "@alice:test", "D", "r3", None, None)
            .await
            .unwrap();
        assert_eq!(
            replace_refresh_token(&db, second_id, third_id)
                .await
                .unwrap(),
            1
        );
        assert!(
            lookup_refresh_token(&db, "r1").await.unwrap().is_none(),
            "only the last two refresh tokens survive a rotation"
        );
        let rotated = lookup_refresh_token(&db, "r2").await.unwrap().unwrap();
        assert_eq!(rotated.next_token_id, Some(third_id));
        assert!(!rotated.has_next_refresh_token_been_refreshed);
        assert!(
            get_user_by_access_token(&db, "at2")
                .await
                .unwrap()
                .is_some(),
            "at2 hangs off r2, which survives"
        );

        // Interrupted refresh: the client re-uses r2 after losing the
        // response. The old successor (r3) goes away with the access token
        // minted from it, and r2 points at the new token instead.
        add_access_token_to_user(
            &db,
            "@alice:test",
            "at3",
            Some("D"),
            None,
            None,
            Some(third_id),
        )
        .await
        .unwrap();
        let fourth_id = add_refresh_token_to_user(&db, "@alice:test", "D", "r4", None, None)
            .await
            .unwrap();
        assert_eq!(
            replace_refresh_token(&db, second_id, fourth_id)
                .await
                .unwrap(),
            1
        );
        assert!(
            lookup_refresh_token(&db, "r3").await.unwrap().is_none(),
            "the replaced successor is deleted"
        );
        assert_eq!(
            get_user_by_access_token(&db, "at3").await.unwrap(),
            None,
            "the deleted successor takes its access token with it (FK cascade)"
        );
        let rotated = lookup_refresh_token(&db, "r2").await.unwrap().unwrap();
        assert_eq!(rotated.next_token_id, Some(fourth_id));

        // Unknown token: Synapse's `simple_update_one_txn` raises, and so
        // does this (`DbErr::RecordNotUpdated`).
        let error = replace_refresh_token(&db, 999_999, fourth_id)
            .await
            .unwrap_err();
        assert!(matches!(error, DbErr::RecordNotUpdated), "got: {error}");

        // The rotation-reuse guard `has_next_refresh_token_been_refreshed`
        // reads "the replacement has itself been replaced". Synapse's
        // replace_refresh_token keeps chains to length 2, so that shape is
        // only reachable through an interleaved race; pin the SELECT
        // semantics with a hand-built chain.
        for (id, token, next) in [
            (900_i64, "chain-a", Some(901_i64)),
            (901, "chain-b", Some(902)),
            (902, "chain-c", None),
        ] {
            let next_sql = match next {
                Some(next) => next.to_string(),
                None => "NULL".to_owned(),
            };
            db.execute_unprepared(&format!(
                "INSERT INTO refresh_tokens (id, user_id, device_id, token, next_token_id) \
                 VALUES ({id}, '@alice:test', 'D', '{token}', {next_sql})"
            ))
            .await
            .unwrap();
        }
        let chained = lookup_refresh_token(&db, "chain-a").await.unwrap().unwrap();
        assert!(chained.has_next_refresh_token_been_refreshed);
        let chained = lookup_refresh_token(&db, "chain-b").await.unwrap().unwrap();
        assert!(!chained.has_next_refresh_token_been_refreshed);
    }

    #[tokio::test]
    async fn ui_auth_session_round_trip() {
        let db = test_db().await;
        let clientdict = serde_json::json!({"type": "m.login.password"});

        let created = create_ui_auth_session(
            &db,
            &clientdict,
            "/_matrix/client/v3/account/password",
            "POST",
            "change password",
        )
        .await
        .unwrap();
        assert_eq!(created.session_id.len(), 24);
        assert_eq!(created.serverdict, serde_json::json!({}));
        assert_eq!(created.clientdict, clientdict);
        assert_eq!(created.method, "POST");

        // Distinct sessions get distinct ids (retry on unique conflict).
        let second = create_ui_auth_session(&db, &clientdict, "/x", "POST", "d")
            .await
            .unwrap();
        assert_ne!(created.session_id, second.session_id);

        let fetched = get_ui_auth_session(&db, &created.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched, created);
        assert_eq!(get_ui_auth_session(&db, "nope").await.unwrap(), None);

        set_ui_auth_clientdict(&db, &created.session_id, &serde_json::json!({"a": 1}))
            .await
            .unwrap();
        let fetched = get_ui_auth_session(&db, &created.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.clientdict, serde_json::json!({"a": 1}));

        set_ui_auth_session_data(&db, &created.session_id, &serde_json::json!({"k": "v"}))
            .await
            .unwrap();
        assert_eq!(
            get_ui_auth_session_data(&db, &created.session_id)
                .await
                .unwrap(),
            Some(serde_json::json!({"k": "v"}))
        );
        assert_eq!(
            get_ui_auth_session_data_key(&db, &created.session_id, "k")
                .await
                .unwrap(),
            Some(serde_json::json!("v"))
        );
        set_ui_auth_session_data_key(&db, &created.session_id, "k2", &serde_json::json!(2))
            .await
            .unwrap();
        assert_eq!(
            get_ui_auth_session_data(&db, &created.session_id)
                .await
                .unwrap(),
            Some(serde_json::json!({"k": "v", "k2": 2}))
        );

        // Stage completion is an idempotent upsert.
        mark_ui_auth_stage_complete(
            &db,
            &created.session_id,
            "m.login.password",
            &serde_json::json!(true),
        )
        .await
        .unwrap();
        mark_ui_auth_stage_complete(
            &db,
            &created.session_id,
            "m.login.password",
            &serde_json::json!(true),
        )
        .await
        .unwrap();
        let stages = get_completed_ui_auth_stages(&db, &created.session_id)
            .await
            .unwrap();
        assert_eq!(stages.len(), 1);
        assert_eq!(stages["m.login.password"], serde_json::json!(true));

        // Unknown session: Synapse's FK raises; we say RecordNotFound.
        let error =
            mark_ui_auth_stage_complete(&db, "missing", "m.login.terms", &serde_json::json!(true))
                .await
                .unwrap_err();
        assert!(matches!(error, DbErr::RecordNotFound(_)));

        // IP/user-agent tracking is a no-op upsert.
        assert_eq!(
            add_user_agent_ip_to_ui_auth_session(&db, &created.session_id, "1.2.3.4", "agent")
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            add_user_agent_ip_to_ui_auth_session(&db, &created.session_id, "1.2.3.4", "agent")
                .await
                .unwrap(),
            0
        );
        add_user_agent_ip_to_ui_auth_session(&db, &created.session_id, "5.6.7.8", "other")
            .await
            .unwrap();
        assert_eq!(
            get_user_agents_ips_to_ui_auth_session(&db, &created.session_id)
                .await
                .unwrap(),
            vec![
                ("1.2.3.4".to_owned(), "agent".to_owned()),
                ("5.6.7.8".to_owned(), "other".to_owned())
            ]
        );

        // Reaper removes the session and both child tables
        // (Synapse: `creation_time <= expiration_time`). A session created
        // after the cutoff survives.
        let cutoff = created.creation_time + 60_000;
        db.execute_unprepared(&format!(
            "INSERT INTO ui_auth_sessions \
             (session_id, creation_time, serverdict, clientdict, uri, method, description) \
             VALUES ('future-sess', {}, '{{}}', '{{}}', '/x', 'POST', 'd')",
            cutoff + 1
        ))
        .await
        .unwrap();
        assert_eq!(delete_old_ui_auth_sessions(&db, cutoff).await.unwrap().0, 2);
        assert!(
            get_ui_auth_session(&db, "future-sess")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            get_ui_auth_session(&db, &created.session_id).await.unwrap(),
            None
        );
        assert_eq!(
            get_completed_ui_auth_stages(&db, &created.session_id)
                .await
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            get_user_agents_ips_to_ui_auth_session(&db, &created.session_id)
                .await
                .unwrap()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn login_token_round_trip() {
        let db = test_db().await;
        add_login_token_to_user(
            &db,
            "@alice:test",
            "lt-1",
            10_000,
            Some("sso"),
            Some("idp-session"),
        )
        .await
        .unwrap();

        let consumed = consume_login_token_at(&db, "lt-1", 5_000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(consumed.user_id, "@alice:test");
        assert_eq!(consumed.auth_provider_id.as_deref(), Some("sso"));
        assert_eq!(
            consumed.auth_provider_session_id.as_deref(),
            Some("idp-session")
        );

        // One-shot: a second consume is refused.
        assert_eq!(
            consume_login_token_at(&db, "lt-1", 5_001).await.unwrap(),
            None
        );
        assert_eq!(
            consume_login_token_status(&db, "lt-1", 5_002)
                .await
                .unwrap(),
            ConsumeLoginTokenStatus::AlreadyUsed
        );

        // `ts == expiry_ts` is still valid (Synapse: expired only when
        // `ts > expiry_ts`); past that the token is stamped used then
        // refused (Synapse's statement order).
        add_login_token_to_user(&db, "@alice:test", "lt-2", 1_000, None, None)
            .await
            .unwrap();
        assert_eq!(
            consume_login_token_at(&db, "lt-2", 1_000)
                .await
                .unwrap()
                .unwrap()
                .user_id,
            "@alice:test"
        );

        add_login_token_to_user(&db, "@alice:test", "lt-2b", 1_000, None, None)
            .await
            .unwrap();
        assert_eq!(
            consume_login_token_status(&db, "lt-2b", 1_001)
                .await
                .unwrap(),
            ConsumeLoginTokenStatus::Expired
        );
        let stamped = login_tokens::Entity::find_by_id("lt-2b")
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stamped.used_ts,
            Some(1_001),
            "Synapse stamps used_ts before classifying"
        );

        assert_eq!(
            consume_login_token_status(&db, "missing", 0).await.unwrap(),
            ConsumeLoginTokenStatus::NotFound
        );

        // Sibling invalidation by IdP session.
        add_login_token_to_user(
            &db,
            "@alice:test",
            "lt-3",
            10_000,
            Some("sso"),
            Some("idp-2"),
        )
        .await
        .unwrap();
        add_login_token_to_user(
            &db,
            "@alice:test",
            "lt-4",
            10_000,
            Some("sso"),
            Some("idp-2"),
        )
        .await
        .unwrap();
        assert_eq!(
            invalidate_login_tokens_by_session_id_at(&db, "sso", "idp-2", 6_000)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            consume_login_token_at(&db, "lt-3", 6_001).await.unwrap(),
            None
        );
        assert_eq!(
            consume_login_token_at(&db, "lt-4", 6_001).await.unwrap(),
            None
        );

        // Expiry reaper.
        add_login_token_to_user(&db, "@alice:test", "lt-5", 500, None, None)
            .await
            .unwrap();
        assert_eq!(delete_expired_login_tokens(&db, 600).await.unwrap(), 1);
        assert_eq!(
            consume_login_token_status(&db, "lt-5", 601).await.unwrap(),
            ConsumeLoginTokenStatus::NotFound
        );
    }

    #[tokio::test]
    async fn open_id_token_round_trip() {
        let db = test_db().await;
        insert_open_id_token(&db, "oid-1", 1_000, "@alice:test")
            .await
            .unwrap();
        assert_eq!(
            get_user_id_for_open_id_token(&db, "oid-1", 1_000)
                .await
                .unwrap(),
            Some("@alice:test".to_owned())
        );
        assert_eq!(
            get_user_id_for_open_id_token(&db, "oid-1", 1_001)
                .await
                .unwrap(),
            None,
            "ts_now > ts_valid_until_ms is expired (Synapse: ? <= ts_valid_until_ms)"
        );
        assert_eq!(
            get_user_id_for_open_id_token(&db, "nope", 0).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn session_round_trip() {
        let db = test_db().await;
        create_session(&db, "sso", "sid-1", &serde_json::json!({"a": 1}), 1_000)
            .await
            .unwrap();
        assert_eq!(
            get_session_at(&db, "sso", "sid-1", 999).await.unwrap(),
            Some(serde_json::json!({"a": 1}))
        );
        assert_eq!(
            get_session_at(&db, "sso", "sid-1", 1_000).await.unwrap(),
            None,
            "expiry_time_ms > now is required (Synapse get_session)"
        );
        assert_eq!(get_session_at(&db, "sso", "nope", 0).await.unwrap(), None);

        let generated = create_session_generated(&db, "sso", &serde_json::json!({"b": 2}), 2_000)
            .await
            .unwrap();
        assert_eq!(generated.len(), 24);
        assert!(
            get_session_at(&db, "sso", &generated, now_ms())
                .await
                .unwrap()
                .is_some()
        );

        assert_eq!(delete_expired_sessions(&db, 1_500).await.unwrap(), 1);
        assert!(
            get_session_at(&db, "sso", &generated, 1_500)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn http_txn_id_round_trip() {
        let db = test_db().await;
        let key = TxnCacheKey {
            requester_key: "user:@alice:test:DEV".to_owned(),
            txn_id: "txn.1".to_owned(),
        };
        assert_eq!(get_http_txn_response(&db, &key).await.unwrap(), None);

        let body = serde_json::json!({"event_id": "$abc"});
        let txn = db.begin().await.unwrap();
        let id = insert_http_txn_response(
            &txn,
            &key,
            "PUT",
            "/rooms/!r/send/m.room.message/txn.1",
            200,
            &body,
            42,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        assert!(id > 0);

        let cached = get_http_txn_response(&db, &key).await.unwrap().unwrap();
        assert_eq!(cached.key, key);
        assert_eq!(cached.method, "PUT");
        assert_eq!(cached.path, "/rooms/!r/send/m.room.message/txn.1");
        assert_eq!(cached.status_code, 200);
        assert_eq!(cached.response_json, body);
        assert_eq!(cached.created_ts, 42);

        // A duplicate insert collides on UNIQUE (requester_key, txn_id).
        let txn = db.begin().await.unwrap();
        let error = insert_http_txn_response(&txn, &key, "PUT", "/other", 200, &body, 43)
            .await
            .unwrap_err();
        txn.rollback().await.unwrap();
        assert!(is_unique_violation(&error), "got: {error}");

        // The winner's row is what a conflicting writer would replay.
        let cached = get_http_txn_response(&db, &key).await.unwrap().unwrap();
        assert_eq!(cached.status_code, 200);

        assert_eq!(delete_old_http_txn_ids(&db, 42).await.unwrap(), 1);
        assert_eq!(get_http_txn_response(&db, &key).await.unwrap(), None);
    }

    #[tokio::test]
    async fn delete_old_ui_auth_sessions_releases_registration_token_pending() {
        // Synapse `_delete_old_ui_auth_sessions_txn` (ui_auth.py:353-397): an
        // abandoned session's `m.login.registration_token` stage result is the
        // token string and its `pending` claim is given back; a completed
        // registration rewrites the result to `true` and is NOT released.
        let db = test_db().await;
        db.execute_unprepared(
            "CREATE TABLE registration_tokens (
                token TEXT NOT NULL,
                uses_allowed INTEGER,
                pending INTEGER NOT NULL,
                completed INTEGER NOT NULL,
                expiry_time BIGINT,
                UNIQUE (token)
            )",
        )
        .await
        .expect("registration_tokens fixture");
        use crate::repo::accounts;

        // tok: claimed and abandoned -> the reaper gives the use back.
        accounts::create_registration_token(&db, "tok", 8, Some(1), None)
            .await
            .unwrap();
        let abandoned = create_ui_auth_session(&db, &serde_json::json!({}), "/r", "POST", "reg")
            .await
            .unwrap();
        mark_ui_auth_stage_complete(
            &db,
            &abandoned.session_id,
            "m.login.registration_token",
            &serde_json::json!("tok"),
        )
        .await
        .unwrap();
        accounts::set_registration_token_pending(&db, "tok")
            .await
            .unwrap();
        assert!(
            !accounts::registration_token_is_valid(&db, "tok")
                .await
                .unwrap(),
            "the claim burns the single use"
        );
        assert_eq!(
            delete_old_ui_auth_sessions(&db, abandoned.creation_time)
                .await
                .unwrap()
                .0,
            1
        );
        assert!(
            accounts::registration_token_is_valid(&db, "tok")
                .await
                .unwrap(),
            "the abandoned claim was released"
        );

        // tok2: claimed and completed -> the result becomes `true` and the
        // reaper must NOT release it.
        accounts::create_registration_token(&db, "tok2", 8, Some(1), None)
            .await
            .unwrap();
        let completed = create_ui_auth_session(&db, &serde_json::json!({}), "/r", "POST", "reg")
            .await
            .unwrap();
        mark_ui_auth_stage_complete(
            &db,
            &completed.session_id,
            "m.login.registration_token",
            &serde_json::json!("tok2"),
        )
        .await
        .unwrap();
        accounts::set_registration_token_pending(&db, "tok2")
            .await
            .unwrap();
        accounts::use_registration_token(&db, "tok2").await.unwrap();
        mark_ui_auth_stage_complete(
            &db,
            &completed.session_id,
            "m.login.registration_token",
            &serde_json::json!(true),
        )
        .await
        .unwrap();
        assert_eq!(
            delete_old_ui_auth_sessions(&db, completed.creation_time)
                .await
                .unwrap()
                .0,
            1
        );
        assert!(
            !accounts::registration_token_is_valid(&db, "tok2")
                .await
                .unwrap(),
            "completed=1 keeps the token spent"
        );
    }
}
