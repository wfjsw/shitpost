//! Repository free functions for the `accounts` domain.
//!
//! Tables: `users`, `profiles`, `user_threepids`, `user_threepid_id_server`,
//! `threepid_validation_session`, `threepid_validation_token`,
//! `account_validity`, `user_external_ids`, `user_ips`,
//! `registration_tokens`, `erased_users`, `users_pending_deactivation`,
//! `user_id_seq` (migration `0100_accounts.sql`).
//!
//! Synapse sources ported here (see also each entity module):
//! * `storage/databases/main/registration.py` — users, threepids, account
//!   validity, external ids, registration tokens, login tokens, user id
//!   sequence, pending deactivation
//! * `storage/databases/main/profile.py` — profiles + custom profile fields
//! * `storage/databases/main/client_ips.py` — `user_ips`
//! * `storage/databases/main/user_erasure_store.py` — `erased_users`
//!
//! Shape: free functions, no `&self`, no cached handles. They take
//! `&impl ConnectionTrait`, so a caller may pass a `&DatabaseConnection`
//! or its own `&DatabaseTransaction` — **pass the transaction whenever the
//! call is part of a larger atomic unit** (registration, deactivation,
//! 3pid claim). Multi-statement sequences in this module document that
//! requirement at the function; the stateless contract forbids hiding a
//! Linearizer behind them. Where Synapse used a transaction to make a
//! read-modify-write safe, the port uses one atomic SQL statement instead.
//!
//! Timestamps are Unix milliseconds everywhere (see `entity::Ts`), including
//! `users.creation_ts` where Synapse stores seconds.
//!
//! Functions marked `Beyond the design list` exist because the operation
//! handlers need them and `docs/design/schema-accounts.json` omitted them.

#![allow(clippy::too_many_arguments)] // signatures match the design

use super::sql_stmt;
use crate::entity::{
    Ts, account_validity, erased_users, profiles, registration_tokens, threepid_validation_session,
    threepid_validation_token, user_external_ids, user_id_seq, user_ips, user_threepid_id_server,
    user_threepids, users, users_pending_deactivation,
};
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    DatabaseTransaction, DbBackend, ExprTrait, IntoActiveModel, QueryOrder, Set, Statement,
};
use serde_json::{Map, Value};
use shitpost_core::types::{
    LoginTokenLookupResult, ProfileInfo, ThreepidResult, ThreepidValidationSession, UserInfo,
    UserIpResult,
};
use shitpost_core::{ApiError, Result};
use std::collections::BTreeMap;

// The `http` crate every ruma error type is parameterised over, reached
// through ruma's macro-support re-export (this crate has no direct `http`
// dependency).
use ruma::exports::http::StatusCode;

/// Trial window for [`is_trial_user`] when the caller does not pin one.
///
/// Synapse reads `mau_trial_days` from config (default `0` = feature off,
/// `30` in the documented sample). `Config` has no such knob yet, so the
/// default here is the sample-config window and callers that need the
/// Synapse default pass `0` to [`is_trial_user_within`].
pub const TRIAL_USER_PERIOD_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Renewal window for [`get_users_expiring_soon`] when the caller does not
/// pin one. Synapse reads `account_validity.renew_at` (documented default
/// `1w`).
pub const ACCOUNT_VALIDITY_RENEW_AT_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Retention for [`prune_old_user_ips`] when the caller does not pin one.
/// Synapse's `user_ips_max_age` default is `28d`.
pub const USER_IPS_MAX_AGE_MS: i64 = 28 * 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn db_err(err: DbErr) -> ApiError {
    ApiError::internal_error(err.to_string())
}

/// True when `err` is a unique/primary-key violation on any backend
/// (PostgreSQL "duplicate key", MySQL "Duplicate entry", SQLite "UNIQUE
/// constraint failed").
fn is_unique_violation(err: &DbErr) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("unique") || msg.contains("duplicate")
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn user_in_use() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorKind::UserInUse,
        "User ID already taken.",
    )
}

fn threepid_auth_failed(message: &str) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorKind::ThreepidAuthFailed,
        message,
    )
}

/// Mirror of the auth-owned `login_tokens` row shape (0200_auth.sql).
///
/// The table belongs to the auth domain (`entity/login_tokens.rs`); the three
/// functions below are nonetheless mandated members of *this* repo list
/// (`docs/design/schema-accounts.json`) and port Synapse's
/// `RegistrationStore` login-token methods. The row shape is mirrored here so
/// this module does not bind to the auth entity's field names while that
/// entity is still a scaffold; switch to `crate::entity::login_tokens` once it
/// carries the full column set (token, user_id, expiry_ts, used_ts,
/// auth_provider_id, auth_provider_session_id).
mod login_tokens_table {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "login_tokens")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub token: String,
        pub user_id: String,
        pub expiry_ts: i64,
        pub used_ts: Option<i64>,
        pub auth_provider_id: Option<String>,
        pub auth_provider_session_id: Option<String>,
    }

    #[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

fn to_user_info(model: &users::Model) -> UserInfo {
    UserInfo {
        user_id: model.name.clone(),
        is_guest: model.is_guest == 1,
        appservice_id: model.appservice_id.clone(),
        shadow_banned: model.shadow_banned.unwrap_or(false),
        suspended: model.suspended,
        locked: model.locked,
        deactivated: model.deactivated == 1,
    }
}

fn registration_token_json(model: &registration_tokens::Model) -> Value {
    serde_json::json!({
        "token": model.token,
        "uses_allowed": model.uses_allowed,
        "pending": model.pending,
        "completed": model.completed,
        "expiry_time": model.expiry_time,
    })
}

fn parse_profile_fields(text: Option<&str>) -> Map<String, Value> {
    text.and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

/// Insert a new account, and the empty `profiles` row when `create_profile`.
/// Synapse `_register_user` (registration.py:284). Opens its statements
/// against `db`; pass a `&DatabaseTransaction` to make the user + profile
/// rows one atomic unit (the registering handler does).
///
/// `creation_ts` is Unix ms (Synapse writes seconds). `upgrade_ts` stays
/// NULL on a fresh registration (Synapse only writes it on guest upgrade).
///
/// `was_guest` is Synapse's guest-to-user upgrade: the row for `user_id` must
/// already exist with `is_guest = 1`, and this call rewrites it in place —
/// `password_hash`, `upgrade_ts = now`, `is_guest` per `make_guest` — without
/// touching the profile the guest already has (Synapse `_register_user`,
/// registration.py:303-323).
pub async fn register_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    password_hash: Option<&str>,
    create_profile: bool,
    make_guest: bool,
    user_type: Option<&str>,
    appservice_id: Option<&str>,
    was_guest: bool,
) -> Result<UserInfo> {
    let now = now_ms();
    if was_guest {
        // Upgrade path: the guest row is the one rewritten, never inserted.
        let res = users::Entity::update_many()
            .col_expr(
                users::Column::PasswordHash,
                Expr::value(password_hash.map(str::to_owned)),
            )
            .col_expr(users::Column::UpgradeTs, Expr::value(Some(now)))
            .col_expr(users::Column::IsGuest, Expr::value(i16::from(make_guest)))
            .col_expr(
                users::Column::AppserviceId,
                Expr::value(appservice_id.map(str::to_owned)),
            )
            .col_expr(
                users::Column::UserType,
                Expr::value(user_type.map(str::to_owned)),
            )
            .filter(users::Column::Name.eq(user_id))
            .filter(users::Column::IsGuest.eq(1))
            .exec(db)
            .await
            .map_err(db_err)?;
        if res.rows_affected == 0 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ruma::api::error::ErrorKind::Unknown,
                "Cannot register taken user ID without valid guest credentials for that user.",
            ));
        }
        return Ok(UserInfo {
            user_id: user_id.to_owned(),
            is_guest: make_guest,
            appservice_id: appservice_id.map(str::to_owned),
            shadow_banned: false,
            suspended: false,
            locked: false,
            deactivated: false,
        });
    }
    let model = users::Model {
        name: user_id.to_owned(),
        password_hash: password_hash.map(str::to_owned),
        creation_ts: Some(now),
        admin: 0,
        upgrade_ts: None,
        is_guest: i16::from(make_guest),
        appservice_id: appservice_id.map(str::to_owned),
        consent_version: None,
        consent_server_notice_sent: None,
        consent_ts: None,
        user_type: user_type.map(str::to_owned),
        deactivated: 0,
        shadow_banned: None,
        approved: None,
        locked: false,
        suspended: false,
    };
    if let Err(err) = model.into_active_model().insert(db).await {
        if is_unique_violation(&err) {
            return Err(user_in_use());
        }
        return Err(db_err(err));
    }
    if create_profile {
        create_profile_row(db, user_id).await?;
    }
    Ok(UserInfo {
        user_id: user_id.to_owned(),
        is_guest: make_guest,
        appservice_id: appservice_id.map(str::to_owned),
        shadow_banned: false,
        suspended: false,
        locked: false,
        deactivated: false,
    })
}

/// Fetch a `users` row. Synapse `get_user_by_id` (registration.py:381) minus
/// the consent/admin fields the shared [`UserInfo`] does not carry.
pub async fn get_user_by_id(db: &impl ConnectionTrait, user_id: &str) -> Result<Option<UserInfo>> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.as_ref().map(to_user_info))
}

/// Escape the LIKE metacharacters (`%`, `_`, `\`) so a search term matches
/// literally under `ESCAPE '\'`.
fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// One page of the admin user list, filtered by a case-insensitive MXID
/// substring. Ordered by MXID so consecutive pages walk a stable order.
/// Returns the page and the unpaged total.
///
/// The admin UI paginates 50 at a time (`webui/app.js`); the handlers add the
/// admin/suspended/locked flags from the model and the user's groups from
/// [`super::identity`].
///
/// Raw statements rather than the entity query builder, so `ESCAPE '\'`
/// survives: PostgreSQL rewrites the `?` placeholders through
/// [`super::sql_stmt`].
#[derive(Debug, Clone)]
pub struct AdminUserRow {
    pub name: String,
    pub admin: i16,
    pub locked: bool,
    pub suspended: bool,
    pub deactivated: i16,
    pub creation_ts: Option<Ts>,
}

pub async fn admin_user_page(
    db: &impl ConnectionTrait,
    query: &str,
    offset: u64,
    limit: u64,
) -> Result<(Vec<AdminUserRow>, u64)> {
    let backend = db.get_database_backend();
    let pattern = format!("%{}%", escape_like(&query.to_lowercase()));
    const WHERE: &str = "FROM users WHERE lower(name) LIKE ? ESCAPE '\\'";

    let count = db
        .query_one_raw(sql_stmt(
            backend,
            format!("SELECT COUNT(*) AS total {WHERE}"),
            [pattern.clone().into()],
        ))
        .await
        .map_err(db_err)?;
    let total = count
        .ok_or_else(|| ApiError::internal_error("COUNT(*) returned no row"))?
        .try_get::<i64>("", "total")
        .map_err(|error| ApiError::internal_error(format!("column `total`: {error}")))?
        as u64;

    let rows = db
        .query_all_raw(sql_stmt(
            backend,
            format!(
                "SELECT name, admin, locked, suspended, deactivated, creation_ts {WHERE} \
                 ORDER BY name LIMIT ? OFFSET ?"
            ),
            [
                pattern.into(),
                (limit as i64).into(),
                (offset as i64).into(),
            ],
        ))
        .await
        .map_err(db_err)?;
    let rows = rows
        .into_iter()
        .map(|row| -> Result<AdminUserRow> {
            Ok(AdminUserRow {
                name: get(&row, "name")?,
                admin: get(&row, "admin")?,
                locked: get(&row, "locked")?,
                suspended: get(&row, "suspended")?,
                deactivated: get(&row, "deactivated")?,
                creation_ts: get(&row, "creation_ts")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((rows, total))
}

fn get<T: sea_orm::TryGetable>(row: &sea_orm::QueryResult, column: &str) -> Result<T> {
    row.try_get("", column)
        .map_err(|error| ApiError::internal_error(format!("column `{column}`: {error}")))
}

/// Case-insensitive MXID lookup. Synapse
/// `get_users_by_id_case_insensitive` (registration.py:860): maps
/// `name -> password_hash` for every row whose MXID differs only in case.
/// A NULL `password_hash` maps to `""` (the falsy equivalent of Synapse's
/// `None`).
pub async fn get_users_by_id_case_insensitive(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<BTreeMap<String, String>> {
    let backend = db.get_database_backend();
    // `lower()` on the MXID; placeholders are backend-specific.
    let sql = match backend {
        DbBackend::Postgres => {
            "SELECT name, password_hash FROM users WHERE lower(name) = lower($1)"
        }
        _ => "SELECT name, password_hash FROM users WHERE lower(name) = lower(?)",
    };
    let stmt = crate::repo::sql_stmt(
        backend,
        sql,
        [sea_orm::Value::String(Some(user_id.to_owned()))],
    );
    let rows = db.query_all_raw(stmt).await.map_err(db_err)?;
    let mut out = BTreeMap::new();
    for row in rows {
        let name: String = row.try_get_by_index(0).map_err(db_err)?;
        let hash: Option<String> = row.try_get_by_index(1).map_err(db_err)?;
        out.insert(name, hash.unwrap_or_default());
    }
    Ok(out)
}

/// Direct password-hash read (login path convenience).
/// Beyond the design list — `get_users_by_id_case_insensitive` also returns
/// hashes but only for case-variant matches.
pub async fn get_user_password_hash(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<String>> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.and_then(|m| m.password_hash))
}

/// Set or clear the password hash. Synapse `user_set_password_hash`
/// (registration.py:2558); deactivateAccount clears it with `None`.
/// Beyond the design list (changePassword + deactivateAccount need it).
pub async fn set_user_password_hash(
    db: &impl ConnectionTrait,
    user_id: &str,
    password_hash: Option<&str>,
) -> Result<()> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    let mut am: users::ActiveModel = row.into_active_model();
    am.password_hash = Set(password_hash.map(str::to_owned));
    am.update(db).await.map_err(db_err)?;
    Ok(())
}

/// Gate admin servlets. Synapse `is_server_admin` (registration.py:676):
/// missing user is not an admin.
pub async fn is_server_admin(db: &impl ConnectionTrait, user_id: &str) -> Result<bool> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| m.admin == 1).unwrap_or(false))
}

/// Admin user PUT. Synapse `set_server_admin` (registration.py:695).
pub async fn set_server_admin(db: &impl ConnectionTrait, user_id: &str, admin: bool) -> Result<()> {
    set_users_column(db, user_id, |am| {
        am.admin = Set(i16::from(admin));
    })
    .await
}

/// Login / whoami / access-token validation. Synapse
/// `get_user_deactivated_status` (registration.py:1351) — errors when the
/// user row does not exist (Synapse's `allow_none=False`).
pub async fn get_user_deactivated_status(db: &impl ConnectionTrait, user_id: &str) -> Result<bool> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    Ok(row.deactivated == 1)
}

/// `users.user_type` (Synapse `UserTypes`: `support`, `bot`, or NULL for a
/// real user). `Ok(None)` when the column is NULL or the user row does not
/// exist — callers that care about existence use [`get_user_by_id`] /
/// [`get_user_deactivated_status`]. Synapse `is_support_user`
/// (registration.py:827) is this value compared against `UserTypes.SUPPORT`.
pub async fn get_user_type(db: &impl ConnectionTrait, user_id: &str) -> Result<Option<String>> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.and_then(|m| m.user_type))
}

/// Set the `deactivated` flag. Synapse `set_user_deactivated_status`
/// (registration.py:2295). Beyond the design list (deactivateAccount).
pub async fn set_user_deactivated_status(
    db: &impl ConnectionTrait,
    user_id: &str,
    deactivated: bool,
) -> Result<()> {
    set_users_column(db, user_id, |am| {
        am.deactivated = Set(i16::from(deactivated));
    })
    .await
}

/// Login gate / admin lock. Synapse `get_user_locked_status`
/// (registration.py:1372) — errors when the user row does not exist.
pub async fn get_user_locked_status(db: &impl ConnectionTrait, user_id: &str) -> Result<bool> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    Ok(row.locked)
}

/// Login / send gate; admin suspend. Synapse `get_user_suspended_status`
/// (registration.py:1393): a missing user is not suspended.
pub async fn get_user_suspended_status(db: &impl ConnectionTrait, user_id: &str) -> Result<bool> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| m.suspended).unwrap_or(false))
}

/// Admin user PUT `locked` field. Synapse `set_user_locked_status`.
///
/// Delegates to [`crate::repo::moderation::set_user_locked_status`] — the
/// moderation domain owns the `users` flag writes (impl-plan: "moderation is
/// a free function on users"), and one implementation means one error
/// contract: missing or deactivated is `ApiError::not_found`, never `Ok(())`.
pub async fn set_user_locked_status(
    db: &impl ConnectionTrait,
    user_id: &str,
    locked: bool,
) -> Result<()> {
    crate::repo::moderation::set_user_locked_status(db, user_id, locked).await
}

/// Admin suspend endpoint. Synapse `set_user_suspended_status`
/// (registration.py:2333). See [`set_user_locked_status`] for the owner.
pub async fn set_user_suspended_status(
    db: &impl ConnectionTrait,
    user_id: &str,
    suspended: bool,
) -> Result<()> {
    crate::repo::moderation::set_user_suspended_status(db, user_id, suspended).await
}

/// Admin shadow-ban. Synapse `set_shadow_banned` (registration.py:716).
/// See [`set_user_locked_status`] for the owner.
pub async fn set_shadow_banned(
    db: &impl ConnectionTrait,
    user_id: &str,
    shadow_banned: bool,
) -> Result<()> {
    crate::repo::moderation::set_shadow_banned(db, user_id, shadow_banned).await
}

/// Admin user-type mutation; feeds is_real_user / is_support_user. Synapse
/// `set_user_type` (registration.py:746).
pub async fn set_user_type(
    db: &impl ConnectionTrait,
    user_id: &str,
    user_type: Option<&str>,
) -> Result<()> {
    set_users_column(db, user_id, |am| {
        am.user_type = Set(user_type.map(str::to_owned));
    })
    .await
}

async fn set_users_column(
    db: &impl ConnectionTrait,
    user_id: &str,
    edit: impl FnOnce(&mut users::ActiveModel),
) -> Result<()> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    let mut am: users::ActiveModel = row.into_active_model();
    edit(&mut am);
    am.update(db).await.map_err(db_err)?;
    Ok(())
}

/// Registration rate-limit / trial gating. Synapse `is_trial_user`
/// (registration.py:446) with [`TRIAL_USER_PERIOD_MS`] in place of
/// `mau_trial_days`. `creation_ts` is compared in milliseconds.
pub async fn is_trial_user(db: &impl ConnectionTrait, user_id: &str) -> Result<bool> {
    is_trial_user_within(db, user_id, TRIAL_USER_PERIOD_MS).await
}

/// [`is_trial_user`] with an explicit trial window.
/// Beyond the design list.
pub async fn is_trial_user_within(
    db: &impl ConnectionTrait,
    user_id: &str,
    trial_duration_ms: i64,
) -> Result<bool> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(false);
    };
    let Some(created) = row.creation_ts else {
        return Ok(false);
    };
    Ok(now_ms().saturating_sub(created) < trial_duration_ms)
}

/// Login / registration / peeking predicates. Synapse `is_guest`
/// (registration.py:2249): a missing user is not a guest.
pub async fn is_guest(db: &impl ConnectionTrait, user_id: &str) -> Result<bool> {
    let row = users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| m.is_guest == 1).unwrap_or(false))
}

/// Allocate the next numeric localpart from `user_id_seq`.
///
/// Durable form of Synapse's `IdGenerator.get_next_id_txn`
/// (registration.py:1163 + storage/util/sequence.py). The bump and the
/// readback are **one statement** — `UPDATE … RETURNING last_allocated` — so
/// the row lock covers both halves and two concurrent registrations can never
/// observe the same id (the shape `repo::auth::alloc_id` uses for
/// `auth_id_seq`). MySQL has no `UPDATE … RETURNING`, so there the two
/// statements run back to back — hence the `&DatabaseTransaction` parameter,
/// which the type now enforces: this must run inside the registering
/// transaction (Synapse's `get_next_id_txn` takes the same txn), never on a
/// bare autocommit connection where a crash between the two statements could
/// burn or duplicate an id.
pub async fn generate_user_id(db: &DatabaseTransaction) -> Result<String> {
    let backend = db.get_database_backend();
    if backend == DbBackend::MySql {
        let res = user_id_seq::Entity::update_many()
            .col_expr(
                user_id_seq::Column::LastAllocated,
                Expr::col(user_id_seq::Column::LastAllocated).add(1),
            )
            .filter(user_id_seq::Column::Id.eq(0))
            .exec(db)
            .await
            .map_err(db_err)?;
        if res.rows_affected == 0 {
            return Err(ApiError::internal_error("user_id_seq is not seeded"));
        }
        let row = user_id_seq::Entity::find_by_id(0)
            .one(db)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ApiError::internal_error("user_id_seq is not seeded"))?;
        return Ok(row.last_allocated.to_string());
    }
    let sql = "UPDATE user_id_seq SET last_allocated = last_allocated + 1 \
               WHERE id = 0 RETURNING last_allocated";
    let row = db
        .query_one_raw(Statement::from_string(backend, sql.to_owned()))
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::internal_error("user_id_seq is not seeded"))?;
    let last_allocated: i64 = row.try_get_by_index(0).map_err(db_err)?;
    Ok(last_allocated.to_string())
}

// ---------------------------------------------------------------------------
// threepids
// ---------------------------------------------------------------------------

/// Lookup used by register, login via 3pid, and 3pid uniqueness checks.
/// Synapse `get_user_id_by_threepid` (registration.py:1174).
pub async fn get_user_id_by_threepid(
    db: &impl ConnectionTrait,
    medium: &str,
    address: &str,
) -> Result<Option<String>> {
    let row = user_threepids::Entity::find_by_id((medium.to_owned(), address.to_owned()))
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| m.user_id))
}

/// POST /account/3pid, /account/3pid/add, register with 3pids. Synapse
/// `user_add_threepid` (registration.py:1211): UPSERT on `(medium, address)`,
/// so re-adding a 3pid moves it to the given user.
pub async fn user_add_threepid(
    db: &impl ConnectionTrait,
    user_id: &str,
    medium: &str,
    address: &str,
    validated_at: i64,
    added_at: i64,
) -> Result<()> {
    let am = user_threepids::ActiveModel {
        user_id: Set(user_id.to_owned()),
        medium: Set(medium.to_owned()),
        address: Set(address.to_owned()),
        validated_at: Set(validated_at),
        added_at: Set(added_at),
    };
    user_threepids::Entity::insert(am)
        .on_conflict(
            OnConflict::columns([
                user_threepids::Column::Medium,
                user_threepids::Column::Address,
            ])
            .update_columns([
                user_threepids::Column::UserId,
                user_threepids::Column::ValidatedAt,
                user_threepids::Column::AddedAt,
            ])
            .to_owned(),
        )
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// GET /account/3pid and admin user GET. Synapse `user_get_threepids`
/// (registration.py:1225). Ordered by (medium, address) for a stable
/// response (Synapse leaves the order to the planner).
pub async fn user_get_threepids(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<ThreepidResult>> {
    let rows = user_threepids::Entity::find()
        .filter(user_threepids::Column::UserId.eq(user_id))
        .order_by_asc(user_threepids::Column::Medium)
        .order_by_asc(user_threepids::Column::Address)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|m| ThreepidResult {
            medium: m.medium,
            address: m.address,
            validated_at: m.validated_at,
            added_at: m.added_at,
        })
        .collect())
}

/// POST /account/3pid/delete. Synapse `user_delete_threepid`
/// (registration.py:1245): delete every matching row.
pub async fn user_delete_threepid(
    db: &impl ConnectionTrait,
    user_id: &str,
    medium: &str,
    address: &str,
) -> Result<()> {
    user_threepids::Entity::delete_many()
        .filter(user_threepids::Column::UserId.eq(user_id))
        .filter(user_threepids::Column::Medium.eq(medium))
        .filter(user_threepids::Column::Address.eq(address))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// POST /account/3pid/bind. Synapse `add_user_bound_threepid`
/// (registration.py:1254): upsert no-op if the bind is already recorded.
pub async fn add_user_bound_threepid(
    db: &impl ConnectionTrait,
    user_id: &str,
    medium: &str,
    address: &str,
    id_server: &str,
) -> Result<()> {
    let am = user_threepid_id_server::ActiveModel {
        user_id: Set(user_id.to_owned()),
        medium: Set(medium.to_owned()),
        address: Set(address.to_owned()),
        id_server: Set(id_server.to_owned()),
    };
    user_threepid_id_server::Entity::insert(am)
        .on_conflict_do_nothing_on([
            user_threepid_id_server::Column::UserId,
            user_threepid_id_server::Column::Medium,
            user_threepid_id_server::Column::Address,
            user_threepid_id_server::Column::IdServer,
        ])
        .exec_without_returning(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// GET /account/3pid (bound ids) and unbind. Synapse
/// `user_get_bound_threepids` (registration.py:1282). Ordered by
/// (medium, address) for a stable response.
pub async fn user_get_bound_threepids(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<(String, String)>> {
    let rows = user_threepid_id_server::Entity::find()
        .filter(user_threepid_id_server::Column::UserId.eq(user_id))
        .order_by_asc(user_threepid_id_server::Column::Medium)
        .order_by_asc(user_threepid_id_server::Column::Address)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows.into_iter().map(|m| (m.medium, m.address)).collect())
}

/// POST /account/3pid/unbind. Synapse `remove_user_bound_threepid`
/// (registration.py:1305).
pub async fn remove_user_bound_threepid(
    db: &impl ConnectionTrait,
    user_id: &str,
    medium: &str,
    address: &str,
    id_server: &str,
) -> Result<()> {
    user_threepid_id_server::Entity::delete_many()
        .filter(user_threepid_id_server::Column::UserId.eq(user_id))
        .filter(user_threepid_id_server::Column::Medium.eq(medium))
        .filter(user_threepid_id_server::Column::Address.eq(address))
        .filter(user_threepid_id_server::Column::IdServer.eq(id_server))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Which identity servers the user has any 3pid published on. The design
/// drops Synapse's per-3pid filter (`get_id_servers_user_bound` at
/// registration.py:1329 takes medium/address too) and asks per user:
/// `SELECT DISTINCT id_server WHERE user_id = ?`.
pub async fn get_id_servers_user_bound(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>> {
    let rows = user_threepid_id_server::Entity::find()
        .filter(user_threepid_id_server::Column::UserId.eq(user_id))
        .all(db)
        .await
        .map_err(db_err)?;
    let mut out: Vec<String> = rows.into_iter().map(|m| m.id_server).collect();
    out.sort();
    out.dedup();
    Ok(out)
}

// ---------------------------------------------------------------------------
// threepid validation sessions
// ---------------------------------------------------------------------------

/// requestToken + validation endpoints. Synapse
/// `get_threepid_validation_session` (registration.py:1413) cut down to the
/// design's `(session_id, client_secret)` lookup (no medium/address/validated
/// filter).
pub async fn get_threepid_validation_session(
    db: &impl ConnectionTrait,
    session_id: Option<&str>,
    client_secret: &str,
) -> Result<Option<ThreepidValidationSession>> {
    let mut query = threepid_validation_session::Entity::find()
        .filter(threepid_validation_session::Column::ClientSecret.eq(client_secret));
    if let Some(session_id) = session_id {
        query = query.filter(threepid_validation_session::Column::SessionId.eq(session_id));
    }
    let row = query
        .order_by_asc(threepid_validation_session::Column::SessionId)
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| ThreepidValidationSession {
        session_id: m.session_id,
        medium: m.medium,
        address: m.address,
        client_secret: m.client_secret,
        last_send_attempt: m.last_send_attempt,
        validated_at: m.validated_at,
    }))
}

/// Create or refresh a validation session and issue a new token for it.
/// Synapse `start_or_continue_validation_session` (registration.py:2953):
/// upsert on `session_id` updating `last_send_attempt` only, then insert the
/// token row. Pass a `&DatabaseTransaction` for one atomic unit.
/// Beyond the design list (requestTokenTo* needs it).
pub async fn start_or_continue_validation_session(
    db: &impl ConnectionTrait,
    medium: &str,
    address: &str,
    session_id: &str,
    client_secret: &str,
    send_attempt: i64,
    next_link: Option<&str>,
    token: &str,
    token_expires: i64,
) -> Result<()> {
    let session = threepid_validation_session::ActiveModel {
        session_id: Set(session_id.to_owned()),
        medium: Set(medium.to_owned()),
        address: Set(address.to_owned()),
        client_secret: Set(client_secret.to_owned()),
        last_send_attempt: Set(send_attempt),
        validated_at: Set(None),
    };
    threepid_validation_session::Entity::insert(session)
        .on_conflict(
            OnConflict::column(threepid_validation_session::Column::SessionId)
                .update_column(threepid_validation_session::Column::LastSendAttempt)
                .to_owned(),
        )
        .exec(db)
        .await
        .map_err(db_err)?;
    let token_row = threepid_validation_token::ActiveModel {
        token: Set(token.to_owned()),
        session_id: Set(session_id.to_owned()),
        next_link: Set(next_link.map(str::to_owned)),
        expires: Set(token_expires),
    };
    threepid_validation_token::Entity::insert(token_row)
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Validate a session with a mailed/SMS'd token and return the `next_link`
/// redirect (Synapse `validate_threepid_session`, registration.py:2863).
///
/// Failure modes carry Synapse's message text as
/// `400 M_THREEPID_AUTH_FAILED`. Check order matches Synapse: session lookup,
/// token lookup, client_secret compare, "already validated" short-circuit,
/// expiry.
/// Beyond the design list (submitToken needs it).
pub async fn validate_threepid_session(
    db: &impl ConnectionTrait,
    session_id: &str,
    client_secret: &str,
    token: &str,
    current_ts: i64,
) -> Result<Option<String>> {
    let session = threepid_validation_session::Entity::find_by_id(session_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| threepid_auth_failed("Unknown session_id"))?;

    let token_row = threepid_validation_token::Entity::find_by_id(token.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .filter(|t| t.session_id == session_id)
        .ok_or_else(|| threepid_auth_failed("Validation token not found or has expired"))?;

    if session.client_secret != client_secret {
        return Err(threepid_auth_failed(
            "This client_secret does not match the provided session_id",
        ));
    }

    // Already validated: nothing to re-check.
    if session.validated_at.is_some() {
        return Ok(token_row.next_link);
    }

    if token_row.expires <= current_ts {
        return Err(threepid_auth_failed(
            "This token has expired. Please request a new one",
        ));
    }

    let mut am: threepid_validation_session::ActiveModel = session.into_active_model();
    am.validated_at = Set(Some(now_ms()));
    am.update(db).await.map_err(db_err)?;
    Ok(token_row.next_link)
}

/// Drop a validation session (and its tokens) after the 3pid is claimed.
/// Synapse `delete_threepid_session` (registration.py:1484): both deletes in
/// one transaction — pass a `&DatabaseTransaction` to keep them atomic.
pub async fn delete_threepid_session(db: &impl ConnectionTrait, session_id: &str) -> Result<()> {
    threepid_validation_token::Entity::delete_many()
        .filter(threepid_validation_token::Column::SessionId.eq(session_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    threepid_validation_session::Entity::delete_many()
        .filter(threepid_validation_session::Column::SessionId.eq(session_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Delete expired validation tokens. Synapse
/// `cull_expired_threepid_validation_tokens` (registration.py:1510):
/// `expires < now` (strict). Safe to call concurrently — a plain row delete.
pub async fn cull_expired_threepid_validation_tokens(db: &impl ConnectionTrait) -> Result<u64> {
    let res = threepid_validation_token::Entity::delete_many()
        .filter(threepid_validation_token::Column::Expires.lt(now_ms()))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(res.rows_affected)
}

// ---------------------------------------------------------------------------
// account validity
// ---------------------------------------------------------------------------

/// Set / extend account expiry. Synapse `set_account_validity_for_user`
/// (registration.py:512) updates `expiration_ts_ms`/`email_sent` and clears
/// `renewal_token`/`token_used_ts_ms`; this port inserts the row when it is
/// missing (Synapse's `_set_expiration_date_when_missing` backfill) and
/// otherwise matches the update, clearing the renewal token exactly as
/// Synapse does.
pub async fn set_account_validity_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    expiration_ts: i64,
    email_sent: bool,
) -> Result<()> {
    let am = account_validity::ActiveModel {
        user_id: Set(user_id.to_owned()),
        expiration_ts_ms: Set(expiration_ts),
        email_sent: Set(email_sent),
        renewal_token: Set(None),
        token_used_ts_ms: Set(None),
    };
    account_validity::Entity::insert(am)
        .on_conflict(
            OnConflict::column(account_validity::Column::UserId)
                .update_columns([
                    account_validity::Column::ExpirationTsMs,
                    account_validity::Column::EmailSent,
                    account_validity::Column::RenewalToken,
                    account_validity::Column::TokenUsedTsMs,
                ])
                .to_owned(),
        )
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Account-validity check on login and authenticated requests. Synapse
/// `get_expiration_ts_for_user` (registration.py:481).
pub async fn get_expiration_ts_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<i64>> {
    let row = account_validity::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| m.expiration_ts_ms))
}

/// CS-visible expiry predicate. Synapse `is_account_expired`
/// (registration.py:498): no row means never expires.
pub async fn is_account_expired(
    db: &impl ConnectionTrait,
    user_id: &str,
    current_ts: i64,
) -> Result<bool> {
    Ok(match get_expiration_ts_for_user(db, user_id).await? {
        Some(ts) => current_ts >= ts,
        None => false,
    })
}

/// Issue the one-shot renewal token and clear any previous use timestamp.
/// Synapse `set_renewal_token_for_user` (registration.py:556). Returns the
/// token. A collision on the unique `renewal_token` index (another user
/// already holds the token) is a storage-level conflict and errors.
pub async fn set_renewal_token_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    renewal_token: &str,
) -> Result<String> {
    let row = account_validity::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    let mut am: account_validity::ActiveModel = row.into_active_model();
    am.renewal_token = Set(Some(renewal_token.to_owned()));
    am.token_used_ts_ms = Set(None);
    am.update(db).await.map_err(|err| {
        if is_unique_violation(&err) {
            ApiError::internal_error("renewal token is already in use")
        } else {
            db_err(err)
        }
    })?;
    Ok(renewal_token.to_owned())
}

/// Resolve a renewal token to `(user_id, expiry_ts_ms)`. Synapse
/// `get_user_from_renewal_token` (registration.py:576) also returns
/// `token_used_ts_ms`; the design drops it.
pub async fn get_user_from_renewal_token(
    db: &impl ConnectionTrait,
    renewal_token: &str,
) -> Result<Option<(String, i64)>> {
    let row = account_validity::Entity::find()
        .filter(account_validity::Column::RenewalToken.eq(renewal_token))
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| (m.user_id, m.expiration_ts_ms)))
}

/// Re-fetch the renewal token for the account-validity mail. Synapse
/// `get_renewal_token_for_user` (registration.py:603) errors when the row is
/// missing; a NULL token errors here too (the design's return type is
/// `String`).
pub async fn get_renewal_token_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<String> {
    let row = account_validity::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    row.renewal_token
        .ok_or_else(|| ApiError::not_found("No renewal token"))
}

/// Account-validity reminder mailer. Synapse `get_users_expiring_soon`
/// (registration.py:619): `email_sent = FALSE AND expiration_ts_ms <= now +
/// renew_at`, with `renew_at` from config. Uses [`now_ms`] and
/// [`ACCOUNT_VALIDITY_RENEW_AT_MS`].
pub async fn get_users_expiring_soon(db: &impl ConnectionTrait) -> Result<Vec<(String, i64)>> {
    get_users_expiring_soon_within(db, now_ms(), ACCOUNT_VALIDITY_RENEW_AT_MS).await
}

/// [`get_users_expiring_soon`] with an explicit clock and renewal window.
/// Beyond the design list.
pub async fn get_users_expiring_soon_within(
    db: &impl ConnectionTrait,
    now: i64,
    renew_at_ms: i64,
) -> Result<Vec<(String, i64)>> {
    let rows = account_validity::Entity::find()
        .filter(account_validity::Column::EmailSent.eq(false))
        .filter(
            account_validity::Column::ExpirationTsMs
                .lte(now.saturating_add(renew_at_ms))
                .and(account_validity::Column::ExpirationTsMs.is_not_null()),
        )
        .order_by_asc(account_validity::Column::ExpirationTsMs)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|m| (m.user_id, m.expiration_ts_ms))
        .collect())
}

/// Mark the expiry warning as sent. Synapse `set_renewal_mail_status`
/// (registration.py:646).
pub async fn set_renewal_mail_status(
    db: &impl ConnectionTrait,
    user_id: &str,
    email_sent: bool,
) -> Result<()> {
    let res = account_validity::Entity::update_many()
        .set(account_validity::ActiveModel {
            email_sent: Set(email_sent),
            ..Default::default()
        })
        .filter(account_validity::Column::UserId.eq(user_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    if res.rows_affected == 0 {
        return Err(ApiError::not_found("No row found"));
    }
    Ok(())
}

/// Clear expiry (admin / account purge). Synapse
/// `delete_account_validity_for_user` (registration.py:662).
pub async fn delete_account_validity_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<()> {
    account_validity::Entity::delete_many()
        .filter(account_validity::Column::UserId.eq(user_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// external ids (SSO)
// ---------------------------------------------------------------------------

/// SSO login / register: persist the IdP subject mapping. Synapse
/// `record_user_external_id` (registration.py:875): INSERT ... ON CONFLICT DO
/// NOTHING, then check the surviving row — success only when the subject maps
/// to this same user. Anything else is a mapping reuse and errors with
/// `403 M_FORBIDDEN`.
pub async fn record_user_external_id(
    db: &impl ConnectionTrait,
    auth_provider: &str,
    external_id: &str,
    user_id: &str,
) -> Result<()> {
    let am = user_external_ids::ActiveModel {
        auth_provider: Set(auth_provider.to_owned()),
        external_id: Set(external_id.to_owned()),
        user_id: Set(user_id.to_owned()),
    };
    user_external_ids::Entity::insert(am)
        .on_conflict_do_nothing_on([
            user_external_ids::Column::AuthProvider,
            user_external_ids::Column::ExternalId,
        ])
        .exec_without_returning(db)
        .await
        .map_err(db_err)?;
    let existing = get_user_by_external_id(db, auth_provider, external_id).await?;
    if existing.as_deref() == Some(user_id) {
        Ok(())
    } else {
        Err(ApiError::forbidden("External ID is already in use"))
    }
}

/// Drop an IdP subject mapping. Synapse `remove_user_external_id`
/// (registration.py:955); the design's signature keys on the subject alone.
pub async fn remove_user_external_id(
    db: &impl ConnectionTrait,
    auth_provider: &str,
    external_id: &str,
) -> Result<()> {
    user_external_ids::Entity::delete_many()
        .filter(user_external_ids::Column::AuthProvider.eq(auth_provider))
        .filter(user_external_ids::Column::ExternalId.eq(external_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Atomically move an external id to a different user (upsert on
/// `(auth_provider, external_id)` setting `user_id`). Synapse's
/// `replace_user_external_id` (registration.py:978) replaces *all* mappings of
/// one user in a transaction; the design's single-subject move is one atomic
/// statement and needs no transaction of its own.
pub async fn replace_user_external_id(
    db: &impl ConnectionTrait,
    auth_provider: &str,
    external_id: &str,
    user_id: &str,
) -> Result<()> {
    let am = user_external_ids::ActiveModel {
        auth_provider: Set(auth_provider.to_owned()),
        external_id: Set(external_id.to_owned()),
        user_id: Set(user_id.to_owned()),
    };
    user_external_ids::Entity::insert(am)
        .on_conflict(
            OnConflict::columns([
                user_external_ids::Column::AuthProvider,
                user_external_ids::Column::ExternalId,
            ])
            .update_column(user_external_ids::Column::UserId)
            .to_owned(),
        )
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// SSO login: resolve IdP subject to a local MXID. Synapse
/// `get_user_by_external_id` (registration.py:1027).
pub async fn get_user_by_external_id(
    db: &impl ConnectionTrait,
    auth_provider: &str,
    external_id: &str,
) -> Result<Option<String>> {
    let row =
        user_external_ids::Entity::find_by_id((auth_provider.to_owned(), external_id.to_owned()))
            .one(db)
            .await
            .map_err(db_err)?;
    Ok(row.map(|m| m.user_id))
}

/// Admin user GET external_ids. Synapse `get_external_ids_by_user`
/// (registration.py:1047). Ordered by (auth_provider, external_id) for a
/// stable response.
pub async fn get_external_ids_by_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<(String, String)>> {
    let rows = user_external_ids::Entity::find()
        .filter(user_external_ids::Column::UserId.eq(user_id))
        .order_by_asc(user_external_ids::Column::AuthProvider)
        .order_by_asc(user_external_ids::Column::ExternalId)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|m| (m.auth_provider, m.external_id))
        .collect())
}

// ---------------------------------------------------------------------------
// profiles
// ---------------------------------------------------------------------------

/// GET /profile/{user_id} — displayname + avatar_url. Synapse
/// `get_profileinfo` (profile.py:155): a missing row reads as unset values.
pub async fn get_profileinfo(db: &impl ConnectionTrait, user_id: &str) -> Result<ProfileInfo> {
    let row = profiles::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(match row {
        Some(m) => ProfileInfo {
            user_id: user_id.to_owned(),
            display_name: m.displayname,
            avatar_url: m.avatar_url,
        },
        None => ProfileInfo {
            user_id: user_id.to_owned(),
            display_name: None,
            avatar_url: None,
        },
    })
}

/// GET /profile/{user_id}/displayname. Synapse `get_profile_displayname`
/// (profile.py:179): errors when the profile row does not exist
/// (`allow_none=False`); an unset displayname is `Ok(None)`.
pub async fn get_profile_displayname(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<String>> {
    let row = profiles::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    Ok(row.displayname)
}

/// GET /profile/{user_id}/avatar_url. Synapse `get_profile_avatar_url`
/// (profile.py:196); same missing-row behaviour.
pub async fn get_profile_avatar_url(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<String>> {
    let row = profiles::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    Ok(row.avatar_url)
}

/// GET /profile/{user_id}/{field} for a custom key. Synapse `get_profile_field`
/// (profile.py:213) raises 404 when the field (or row) is absent; the
/// design's `Option` absorbs that as `Ok(None)`.
///
/// The stored value keeps its JSON type — `Some(Value::Null)` is a stored JSON
/// null and is distinct from `Ok(None)` (absent) — so a bool / array / object /
/// number / null round-trips exactly as it was sent (Synapse
/// `tests/rest/client/test_profile.py::test_non_string`). The reserved names
/// are the caller's dispatch: [`get_profile_displayname`] /
/// [`get_profile_avatar_url`], as in Synapse's storage cut.
pub async fn get_profile_field(
    db: &impl ConnectionTrait,
    user_id: &str,
    field: &str,
) -> Result<Option<Value>> {
    let row = profiles::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(parse_profile_fields(row.fields.as_deref())
        .get(field)
        .cloned())
}

/// Full custom-field map for GET /profile. Synapse `get_profile_fields`
/// (profile.py:272): missing row is an error in Synapse; here it is an empty
/// map (symmetric with [`get_profileinfo`]).
pub async fn get_profile_fields(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Map<String, Value>> {
    let row = profiles::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(parse_profile_fields(
        row.as_ref().and_then(|m| m.fields.as_deref()),
    ))
}

/// Insert the empty profiles row at registration. Synapse `create_profile`
/// (profile.py:294): upsert no-op when the row already exists.
async fn create_profile_row(db: &impl ConnectionTrait, user_id: &str) -> Result<()> {
    let am = profiles::ActiveModel {
        user_id: Set(user_id.to_owned()),
        displayname: Set(None),
        avatar_url: Set(None),
        fields: Set(None),
    };
    profiles::Entity::insert(am)
        .on_conflict_do_nothing_on([profiles::Column::UserId])
        .exec_without_returning(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Insert the empty profiles row at registration. Synapse `create_profile`
/// (profile.py:294).
pub async fn create_profile(db: &impl ConnectionTrait, user_id: &str) -> Result<()> {
    create_profile_row(db, user_id).await
}

/// PUT /profile/{user_id}/displayname. Synapse `set_profile_displayname`
/// (profile.py:375): only the `displayname` column is written (its
/// `simple_upsert_txn` values are one column wide), so a concurrent avatar or
/// custom-field write on the same profile cannot be clobbered by a stale
/// snapshot of the other columns. `None` stores NULL (the `""` clear).
pub async fn set_profile_displayname(
    db: &impl ConnectionTrait,
    user_id: &str,
    new_displayname: Option<&str>,
) -> Result<()> {
    upsert_profile_column(db, user_id, profiles::Column::Displayname, new_displayname).await
}

/// PUT /profile/{user_id}/avatar_url. Synapse `set_profile_avatar_url`
/// (profile.py:408): one-column upsert, `None` clears.
pub async fn set_profile_avatar_url(
    db: &impl ConnectionTrait,
    user_id: &str,
    new_avatar_url: Option<&str>,
) -> Result<()> {
    upsert_profile_column(db, user_id, profiles::Column::AvatarUrl, new_avatar_url).await
}

/// One-column upsert onto `profiles`. The INSERT arm carries the full row
/// shape (a row that did not exist has nothing to preserve; the untouched
/// columns default to NULL) but `ON CONFLICT` updates only `column` — the
/// lost-update fix: two processes writing different columns of the same
/// profile both land, exactly as Synapse's `simple_upsert_txn` writes only the
/// `values` it was handed.
async fn upsert_profile_column(
    db: &impl ConnectionTrait,
    user_id: &str,
    column: profiles::Column,
    value: Option<&str>,
) -> Result<()> {
    let value = value.map(str::to_owned);
    let mut am = profiles::ActiveModel {
        user_id: Set(user_id.to_owned()),
        displayname: Set(None),
        avatar_url: Set(None),
        fields: Set(None),
    };
    match column {
        profiles::Column::Displayname => am.displayname = Set(value),
        profiles::Column::AvatarUrl => am.avatar_url = Set(value),
        _ => {
            return Err(ApiError::internal_error(
                "upsert_profile_column: not a scalar profile column",
            ));
        }
    }
    profiles::Entity::insert(am)
        .on_conflict(
            OnConflict::column(profiles::Column::UserId)
                .update_column(column)
                .to_owned(),
        )
        .exec_without_returning(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// PUT /profile/{user_id}/{field} for a custom key. Synapse `set_profile_field`
/// (profile.py:441): the raw JSON value is merged into the `fields` object by
/// a **single SQL statement** (Postgres `|| jsonb`, SQLite / MySQL `JSON_SET`),
/// so two concurrent custom-field writes on the same profile both land —
/// there is no read-modify-write to lose an update under READ COMMITTED.
/// The value is persisted as JSON, keeping its type (numbers stay numbers,
/// `null` stays a JSON null).
pub async fn set_profile_field(
    db: &impl ConnectionTrait,
    user_id: &str,
    field: &str,
    value: &Value,
) -> Result<()> {
    let mut one = Map::new();
    one.insert(field.to_owned(), value.clone());
    // The `|| jsonb` merge (Postgres) takes a one-key object; the JSON_SET
    // merges (SQLite / MySQL) take the bare value for the path.
    let entry = Value::Object(one).to_string();
    let bare = value.to_string();
    // The grammar (`is_namedspaced_grammar`) forbids quotes in `field`, so the
    // path literal is safe — Synapse builds the same `$."name"` path.
    let path = format!("$.\"{field}\"");
    let (sql, params) = match db.get_database_backend() {
        DbBackend::Postgres => (
            // `fields` is TEXT in this schema (Synapse stores JSONB), so the
            // jsonb operators are applied through explicit casts.
            "INSERT INTO profiles (user_id, fields) VALUES (?, ?) \
             ON CONFLICT (user_id) DO UPDATE \
             SET fields = (COALESCE(profiles.fields, '{}')::jsonb || EXCLUDED.fields::jsonb)::text",
            vec![sea_orm::Value::from(user_id), sea_orm::Value::from(entry)],
        ),
        DbBackend::MySql => (
            "INSERT INTO profiles (user_id, fields) VALUES (?, JSON_SET('{}', ?, CAST(? AS JSON))) \
             ON DUPLICATE KEY UPDATE \
             fields = JSON_SET(COALESCE(fields, '{}'), ?, CAST(? AS JSON))",
            vec![
                sea_orm::Value::from(user_id),
                sea_orm::Value::from(path.clone()),
                sea_orm::Value::from(bare.clone()),
                sea_orm::Value::from(path),
                sea_orm::Value::from(bare),
            ],
        ),
        DbBackend::Sqlite => (
            // Synapse's SQLite statement verbatim (profile.py:478). `JSON(?)`
            // keeps a JSON null distinct from SQL NULL.
            "INSERT INTO profiles (user_id, fields) VALUES (?, JSON_SET('{}', ?, JSON(?))) \
             ON CONFLICT (user_id) DO UPDATE \
             SET fields = JSON_SET(COALESCE(profiles.fields, '{}'), ?, JSON(?))",
            vec![
                sea_orm::Value::from(user_id),
                sea_orm::Value::from(path.clone()),
                sea_orm::Value::from(bare.clone()),
                sea_orm::Value::from(path),
                sea_orm::Value::from(bare),
            ],
        ),
        other => {
            return Err(db_err(DbErr::Custom(format!(
                "unsupported database backend: {other:?}"
            ))));
        }
    };
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        params,
    ))
    .await
    .map_err(db_err)?;
    Ok(())
}

/// DELETE /profile/{user_id}/{field} for a custom key. Synapse
/// `delete_profile_field` (profile.py:506): a single-statement JSON key
/// removal (`jsonb -` / `JSON_REMOVE`); a missing row or key is a no-op and a
/// NULL `fields` column stays NULL.
pub async fn delete_profile_field(
    db: &impl ConnectionTrait,
    user_id: &str,
    field: &str,
) -> Result<()> {
    let path = format!("$.\"{field}\"");
    let (sql, params) = match db.get_database_backend() {
        DbBackend::Postgres => (
            "UPDATE profiles SET fields = (fields::jsonb - ?)::text WHERE user_id = ?",
            vec![sea_orm::Value::from(field), sea_orm::Value::from(user_id)],
        ),
        DbBackend::MySql | DbBackend::Sqlite => (
            "UPDATE profiles SET fields = JSON_REMOVE(fields, ?) WHERE user_id = ?",
            vec![sea_orm::Value::from(path), sea_orm::Value::from(user_id)],
        ),
        other => {
            return Err(db_err(DbErr::Custom(format!(
                "unsupported database backend: {other:?}"
            ))));
        }
    };
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        params,
    ))
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Account erasure / deactivation cleanup. Synapse `delete_profile`
/// (profile.py:539).
pub async fn delete_profile(db: &impl ConnectionTrait, user_id: &str) -> Result<()> {
    profiles::Entity::delete_many()
        .filter(profiles::Column::UserId.eq(user_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// user_ips
// ---------------------------------------------------------------------------

/// Admin whois: last-seen IPs and user agents. Synapse
/// `get_user_ip_and_agents` (client_ips.py:756) minus `since_ts`, newest
/// first (`ORDER BY last_seen DESC`).
pub async fn get_user_ip_and_agents(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<UserIpResult>> {
    let rows = user_ips::Entity::find()
        .filter(user_ips::Column::UserId.eq(user_id))
        .order_by_desc(user_ips::Column::LastSeen)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|m| UserIpResult {
            user_id: m.user_id,
            access_token: m.access_token,
            device_id: m.device_id,
            ip: m.ip,
            user_agent: m.user_agent,
            last_seen: m.last_seen,
        })
        .collect())
}

/// whoami / admin last_seen. Synapse `get_last_seen_for_user_id`
/// (client_ips.py:807): `MAX(last_seen)`.
pub async fn get_last_seen_for_user_id(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<i64>> {
    let row = user_ips::Entity::find()
        .filter(user_ips::Column::UserId.eq(user_id))
        .order_by_desc(user_ips::Column::LastSeen)
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| m.last_seen))
}

/// Record/update last_seen for `(user_id, access_token, ip)`. Synapse's
/// `insert_client_ip` batches through `simple_upsert_many_txn`
/// (client_ips.py:669) keyed exactly on that unique index; the durable
/// process-local rate limiter around it is deliberately not copied — every
/// request upserts.
pub async fn insert_user_ip(
    db: &impl ConnectionTrait,
    user_id: &str,
    access_token: &str,
    device_id: Option<&str>,
    ip: &str,
    user_agent: &str,
    last_seen: i64,
) -> Result<()> {
    let am = user_ips::ActiveModel {
        user_id: Set(user_id.to_owned()),
        access_token: Set(access_token.to_owned()),
        device_id: Set(device_id.map(str::to_owned)),
        ip: Set(ip.to_owned()),
        user_agent: Set(user_agent.to_owned()),
        last_seen: Set(last_seen),
    };
    user_ips::Entity::insert(am)
        .on_conflict(
            OnConflict::columns([
                user_ips::Column::UserId,
                user_ips::Column::AccessToken,
                user_ips::Column::Ip,
            ])
            .update_columns([
                user_ips::Column::DeviceId,
                user_ips::Column::UserAgent,
                user_ips::Column::LastSeen,
            ])
            .to_owned(),
        )
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Drop `user_ips` rows older than the retention setting (background job).
/// Synapse `_prune_old_user_ips` (client_ips.py:460) deletes in 5000-row
/// batches against `user_ips_max_age` (default 28d); one call here deletes
/// everything past [`USER_IPS_MAX_AGE_MS`] and reports how many rows went.
/// Beyond the design list: [`prune_old_user_ips_before`] for an explicit
/// cutoff.
pub async fn prune_old_user_ips(db: &impl ConnectionTrait) -> Result<u64> {
    prune_old_user_ips_before(db, now_ms() - USER_IPS_MAX_AGE_MS).await
}

/// [`prune_old_user_ips`] with an explicit `last_seen` cutoff (inclusive).
/// Beyond the design list.
pub async fn prune_old_user_ips_before(db: &impl ConnectionTrait, cutoff_ts: i64) -> Result<u64> {
    let res = user_ips::Entity::delete_many()
        .filter(user_ips::Column::LastSeen.lte(cutoff_ts))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(res.rows_affected)
}

// ---------------------------------------------------------------------------
// registration tokens
// ---------------------------------------------------------------------------

/// GET /register/m.login.registration_token/validity and the registration
/// gate. Synapse `registration_token_is_valid` (registration.py:1646):
/// missing row, `expiry_time < now`, or `pending + completed >= uses_allowed`
/// is invalid.
pub async fn registration_token_is_valid(db: &impl ConnectionTrait, token: &str) -> Result<bool> {
    let row = registration_tokens::Entity::find_by_id(token.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(false);
    };
    let now = now_ms();
    if let Some(expiry) = row.expiry_time
        && expiry < now
    {
        return Ok(false);
    }
    if let Some(allowed) = row.uses_allowed
        && i64::from(row.pending) + i64::from(row.completed) >= i64::from(allowed)
    {
        return Ok(false);
    }
    Ok(true)
}

/// Raw JSON view of one registration token (the admin list shape), used to
/// seed the cluster directory for pre-cluster rows.
pub async fn get_registration_token_json(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<Option<Value>> {
    let row = registration_tokens::Entity::find_by_id(token.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.as_ref().map(|row| {
        serde_json::json!({
            "created_by": null,
            "expiry": row.expiry_time,
            "uses_allowed": row.uses_allowed,
            "pending": row.pending,
            "completed": row.completed,
        })
    }))
}

/// Increment `pending` at the start of a registration using the token.
///
/// Synapse's read-then-write (registration.py:1679) is replaced by one
/// guarded atomic increment — `pending = pending + 1` only while
/// `uses_allowed IS NULL OR pending + completed < uses_allowed` — so two
/// concurrent registrations cannot overspend `uses_allowed`. Errors when the
/// token does not exist or the allowance is exhausted.
pub async fn set_registration_token_pending(db: &impl ConnectionTrait, token: &str) -> Result<()> {
    let res = registration_tokens::Entity::update_many()
        .col_expr(
            registration_tokens::Column::Pending,
            Expr::col(registration_tokens::Column::Pending).add(1),
        )
        .filter(registration_tokens::Column::Token.eq(token))
        .filter(
            Expr::col(registration_tokens::Column::UsesAllowed)
                .is_null()
                .or(Expr::col(registration_tokens::Column::Pending)
                    .add(Expr::col(registration_tokens::Column::Completed))
                    .lt(Expr::col(registration_tokens::Column::UsesAllowed))),
        )
        .exec(db)
        .await
        .map_err(db_err)?;
    if res.rows_affected > 0 {
        return Ok(());
    }
    let row = registration_tokens::Entity::find_by_id(token.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    match row {
        None => Err(ApiError::not_found("No row found")),
        Some(_) => Err(ApiError::forbidden("Registration token has been used up")),
    }
}

/// Move `pending -> completed` when registration finishes. Synapse
/// `use_registration_token` (registration.py:1704) as one atomic statement
/// (`completed = completed + 1, pending = pending - 1`).
pub async fn use_registration_token(db: &impl ConnectionTrait, token: &str) -> Result<()> {
    let res = registration_tokens::Entity::update_many()
        .col_expr(
            registration_tokens::Column::Completed,
            Expr::col(registration_tokens::Column::Completed).add(1),
        )
        .col_expr(
            registration_tokens::Column::Pending,
            Expr::col(registration_tokens::Column::Pending).sub(1),
        )
        .filter(registration_tokens::Column::Token.eq(token))
        .exec(db)
        .await
        .map_err(db_err)?;
    if res.rows_affected == 0 {
        return Err(ApiError::not_found("No row found"));
    }
    Ok(())
}

/// Give back `count` `pending` claims on `token` (Synapse
/// `_delete_old_ui_auth_sessions_txn`, ui_auth.py:353-397: an abandoned UIAA
/// session whose `m.login.registration_token` stage result is still the token
/// string — a completed registration rewrites the result to `true` and is not
/// released).
///
/// Lives in the accounts domain because `registration_tokens` is this
/// module's table; the UIAA reaper (`repo::auth::delete_old_ui_auth_sessions`)
/// calls it before the session rows go away. `pending` may go negative exactly
/// as Synapse's `pending - counts` does.
pub async fn release_registration_token_pending(
    db: &impl ConnectionTrait,
    token: &str,
    count: i64,
) -> Result<()> {
    if count <= 0 {
        return Ok(());
    }
    registration_tokens::Entity::update_many()
        .col_expr(
            registration_tokens::Column::Pending,
            Expr::col(registration_tokens::Column::Pending).sub(count),
        )
        .filter(registration_tokens::Column::Token.eq(token))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Admin list of registration tokens. Synapse `get_registration_tokens`
/// (registration.py:1743) without its `valid` filter (the design's signature
/// drops it; [`get_registration_tokens_filtered`] keeps it).
pub async fn get_registration_tokens(db: &impl ConnectionTrait) -> Result<Vec<Value>> {
    get_registration_tokens_filtered(db, None).await
}

/// [`get_registration_tokens`] with Synapse's `valid` filter:
/// `Some(true)` = still usable, `Some(false)` = exhausted or expired.
/// Beyond the design list.
pub async fn get_registration_tokens_filtered(
    db: &impl ConnectionTrait,
    valid: Option<bool>,
) -> Result<Vec<Value>> {
    let now = now_ms();
    let mut query = registration_tokens::Entity::find();
    match valid {
        Some(true) => {
            query = query.filter(
                Expr::col(registration_tokens::Column::UsesAllowed)
                    .is_null()
                    .or(Expr::col(registration_tokens::Column::UsesAllowed)
                        .gt(Expr::col(registration_tokens::Column::Pending)
                            .add(Expr::col(registration_tokens::Column::Completed)))),
            );
            query = query.filter(
                Expr::col(registration_tokens::Column::ExpiryTime)
                    .is_null()
                    .or(Expr::col(registration_tokens::Column::ExpiryTime).gt(now)),
            );
        }
        Some(false) => {
            query = query.filter(
                Expr::col(registration_tokens::Column::UsesAllowed)
                    .is_not_null()
                    .and(
                        Expr::col(registration_tokens::Column::UsesAllowed).lte(
                            Expr::col(registration_tokens::Column::Pending)
                                .add(Expr::col(registration_tokens::Column::Completed)),
                        ),
                    )
                    .or(Expr::col(registration_tokens::Column::ExpiryTime)
                        .is_not_null()
                        .and(Expr::col(registration_tokens::Column::ExpiryTime).lte(now))),
            );
        }
        None => {}
    }
    let rows = query
        .order_by_asc(registration_tokens::Column::Token)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows.iter().map(registration_token_json).collect())
}

/// Admin fetch of a single registration token. Synapse
/// `get_one_registration_token` (registration.py:1804).
pub async fn get_one_registration_token(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<Option<Value>> {
    let row = registration_tokens::Entity::find_by_id(token.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.as_ref().map(|row| {
        serde_json::json!({
            "created_by": null,
            "expiry": row.expiry_time,
            "uses_allowed": row.uses_allowed,
            "pending": row.pending,
            "completed": row.completed,
        })
    }))
}

/// Admin create. Synapse `create_registration_token` (registration.py:1869):
/// inserts with `pending = 0, completed = 0` and returns `false` when the
/// token already exists.
///
/// `length` is the generation length Synapse's admin servlet uses when the
/// request body carries no token (`generate_registration_token`,
/// registration.py:1830). Token generation needs a CSPRNG dependency this
/// crate does not have, so `token` must be a caller-supplied secret here and
/// `length` is only used to reject empty/over-long tokens (Synapse clamps
/// `0 < length <= 64`).
pub async fn create_registration_token(
    db: &impl ConnectionTrait,
    token: &str,
    length: i32,
    uses_allowed: Option<i32>,
    expiry_time: Option<i64>,
) -> Result<bool> {
    if token.is_empty() {
        return Err(ApiError::invalid_param(
            "token must be supplied (generation is the caller's job)",
        ));
    }
    if length <= 0 || length > 64 {
        return Err(ApiError::invalid_param(
            "length must be greater than zero and not greater than 64",
        ));
    }
    let am = registration_tokens::ActiveModel {
        token: Set(token.to_owned()),
        uses_allowed: Set(uses_allowed),
        pending: Set(0),
        completed: Set(0),
        expiry_time: Set(expiry_time),
    };
    match registration_tokens::Entity::insert(am).exec(db).await {
        Ok(_) => Ok(true),
        Err(err) if is_unique_violation(&err) => Ok(false),
        Err(err) => Err(db_err(err)),
    }
}

/// Admin update. Synapse `update_registration_token` (registration.py:1918)
/// takes a free-form `updatevalues` map; the design's signature fixes the
/// fields to `uses_allowed` / `expiry_time` (and repeats `length`, which is
/// ignored here — see [`create_registration_token`]). Returns the updated
/// row in the admin JSON shape; errors when the token does not exist.
pub async fn update_registration_token(
    db: &impl ConnectionTrait,
    token: &str,
    length: i32,
    uses_allowed: Option<i32>,
    expiry_time: Option<i64>,
) -> Result<Value> {
    let _ = length;
    let row = registration_tokens::Entity::find_by_id(token.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("No row found"))?;
    let mut am: registration_tokens::ActiveModel = row.into_active_model();
    am.uses_allowed = Set(uses_allowed);
    am.expiry_time = Set(expiry_time);
    let updated = am.update(db).await.map_err(db_err)?;
    Ok(registration_token_json(&updated))
}

/// Admin delete. Synapse `delete_registration_token` (registration.py:1978):
/// `false` when the token does not exist.
pub async fn delete_registration_token(db: &impl ConnectionTrait, token: &str) -> Result<bool> {
    let res = registration_tokens::Entity::delete_many()
        .filter(registration_tokens::Column::Token.eq(token))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(res.rows_affected > 0)
}

// ---------------------------------------------------------------------------
// login tokens (auth-owned table; accounts-repo ports of Synapse's methods)
// ---------------------------------------------------------------------------

/// POST /login/get_token (MSC3882). Issues a short-lived login token and
/// returns it. Synapse `add_login_token_to_user` (registration.py:2122).
pub async fn add_login_token_to_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    token: &str,
    expiry_ts: i64,
    auth_provider_id: Option<&str>,
    auth_provider_session_id: Option<&str>,
) -> Result<String> {
    let am = login_tokens_table::ActiveModel {
        token: Set(token.to_owned()),
        user_id: Set(user_id.to_owned()),
        expiry_ts: Set(expiry_ts),
        used_ts: Set(None),
        auth_provider_id: Set(auth_provider_id.map(str::to_owned)),
        auth_provider_session_id: Set(auth_provider_session_id.map(str::to_owned)),
    };
    login_tokens_table::Entity::insert(am)
        .exec(db)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ApiError::forbidden("Invalid login token")
            } else {
                db_err(err)
            }
        })?;
    Ok(token.to_owned())
}

/// POST /login with `m.login.token`: atomically claim the token and return
/// the lookup. Synapse `_consume_login_token` (registration.py:2163) raises
/// `NotFoundError` / `LoginTokenReused` / `LoginTokenExpired`, which
/// `handlers/auth.py:1474` collapses to `403 "Invalid login token"` — this
/// port returns that CS error directly.
///
/// The claim is one guarded statement (`used_ts = ? WHERE used_ts IS NULL`),
/// so two processes cannot both consume the same token. As in Synapse, an
/// expired token is still marked used on its first attempt. Divergence:
/// Synapse refreshes `used_ts` on reuse attempts; this port leaves the
/// original timestamp.
pub async fn consume_login_token(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<LoginTokenLookupResult> {
    let now = now_ms();
    let res = login_tokens_table::Entity::update_many()
        .set(login_tokens_table::ActiveModel {
            used_ts: Set(Some(now)),
            ..Default::default()
        })
        .filter(login_tokens_table::Column::Token.eq(token))
        .filter(login_tokens_table::Column::UsedTs.is_null())
        .exec(db)
        .await
        .map_err(db_err)?;
    if res.rows_affected == 0 {
        // Missing, already used, or concurrently claimed.
        return Err(ApiError::forbidden("Invalid login token"));
    }
    let row = login_tokens_table::Entity::find_by_id(token.to_owned())
        .one(db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::forbidden("Invalid login token"))?;
    if now > row.expiry_ts {
        return Err(ApiError::forbidden("Invalid login token"));
    }
    Ok(LoginTokenLookupResult {
        user_id: row.user_id,
        auth_provider_id: row.auth_provider_id,
        auth_provider_session_id: row.auth_provider_session_id,
    })
}

/// SSO logout / session completion: invalidate login tokens issued for an
/// IdP session. Synapse `invalidate_login_tokens_by_session_id`
/// (registration.py:2218) takes `(auth_provider_id, auth_provider_session_id)`
/// and stamps `used_ts` on every matching row; the design's signature takes
/// the session id alone and counts the **unused** rows it invalidated.
pub async fn invalidate_login_tokens_by_session_id(
    db: &impl ConnectionTrait,
    session_id: &str,
) -> Result<u64> {
    let res = login_tokens_table::Entity::update_many()
        .set(login_tokens_table::ActiveModel {
            used_ts: Set(Some(now_ms())),
            ..Default::default()
        })
        .filter(login_tokens_table::Column::AuthProviderSessionId.eq(session_id))
        .filter(login_tokens_table::Column::UsedTs.is_null())
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(res.rows_affected)
}

// ---------------------------------------------------------------------------
// pending deactivation + erasure
// ---------------------------------------------------------------------------

/// Peek the pending-deactivation work list. Synapse
/// `get_user_pending_deactivation` (registration.py:1584) selects any row and
/// does NOT delete it (`del_user_pending_deactivation` does that when the
/// user-parter loop finishes). The table has no ordering column; rows come
/// back ordered by `user_id` so two processes observe the same queue.
pub async fn get_user_pending_deactivation(db: &impl ConnectionTrait) -> Result<Option<String>> {
    let row = users_pending_deactivation::Entity::find()
        .order_by_asc(users_pending_deactivation::Column::UserId)
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.map(|m| m.user_id))
}

/// Enqueue during deactivateAccount. Synapse `add_user_pending_deactivation`
/// (registration.py:2580): plain insert — the table has no unique index and
/// may hold duplicates (Synapse's own comment on `del_*`).
pub async fn add_user_pending_deactivation(db: &impl ConnectionTrait, user_id: &str) -> Result<()> {
    let am = users_pending_deactivation::ActiveModel {
        user_id: Set(user_id.to_owned()),
    };
    users_pending_deactivation::Entity::insert(am)
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Remove once the parter loop finishes. Synapse
/// `del_user_pending_deactivation` (registration.py:1597) deletes **all**
/// rows for the user (its comment records that duplicates exist).
pub async fn del_user_pending_deactivation(db: &impl ConnectionTrait, user_id: &str) -> Result<()> {
    users_pending_deactivation::Entity::delete_many()
        .filter(users_pending_deactivation::Column::UserId.eq(user_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// deactivateAccount with `erase=true`. Synapse `mark_user_erased`
/// (user_erasure_store.py:73): no-op when the marker already exists.
pub async fn mark_user_erased(db: &impl ConnectionTrait, user_id: &str) -> Result<()> {
    let am = erased_users::ActiveModel {
        user_id: Set(user_id.to_owned()),
    };
    erased_users::Entity::insert(am)
        .on_conflict_do_nothing_on([erased_users::Column::UserId])
        .exec_without_returning(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Read the `erased_users` marker before any profile/3pid re-surface. Synapse
/// `is_user_erased` (user_erasure_store.py:30).
pub async fn is_user_erased(db: &impl ConnectionTrait, user_id: &str) -> Result<bool> {
    let row = erased_users::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.is_some())
}

/// Bulk form of [`is_user_erased`] (Synapse `is_user_erased_batch`,
/// user_erasure_store.py:48). Beyond the design list.
pub async fn is_user_erased_batch(
    db: &impl ConnectionTrait,
    user_ids: &[String],
) -> Result<BTreeMap<String, bool>> {
    let rows = erased_users::Entity::find()
        .filter(erased_users::Column::UserId.is_in(user_ids.iter().cloned()))
        .all(db)
        .await
        .map_err(db_err)?;
    let erased: std::collections::BTreeSet<String> = rows.into_iter().map(|m| m.user_id).collect();
    Ok(user_ids
        .iter()
        .map(|id| (id.clone(), erased.contains(id)))
        .collect())
}

// ---------------------------------------------------------------------------
// per_user_experimental_features (Synapse experimental_features.py)
// ---------------------------------------------------------------------------

/// The feature names enabled for this user — Synapse
/// `ExperimentalFeaturesStore.list_enabled_features`
/// (experimental_features.py:47-68). Used by `/versions` to overlay
/// per-user `unstable_features`.
pub async fn list_enabled_features(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<std::collections::BTreeSet<String>> {
    use crate::entity::per_user_experimental_features as features;
    let rows = features::Entity::find()
        .filter(features::Column::UserId.eq(user_id))
        .filter(features::Column::Enabled.eq(true))
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows.into_iter().map(|row| row.feature).collect())
}

/// Enable or disable experimental features for one user — Synapse
/// `ExperimentalFeaturesStore.set_features_for_user`
/// (experimental_features.py:70-104). Idempotent upsert on
/// `(user_id, feature)`; the caller's transaction rides along when this is
/// part of a larger atomic unit.
pub async fn set_features_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    features: &[(String, bool)],
) -> Result<()> {
    use crate::entity::per_user_experimental_features as feature_rows;
    for (feature, enabled) in features {
        feature_rows::Entity::insert(feature_rows::ActiveModel {
            user_id: Set(user_id.to_owned()),
            feature: Set(feature.clone()),
            enabled: Set(*enabled),
        })
        .on_conflict(
            OnConflict::columns([feature_rows::Column::UserId, feature_rows::Column::Feature])
                .update_column(feature_rows::Column::Enabled)
                .to_owned(),
        )
        .exec_without_returning(db)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// Is `feature` enabled for this user? Synapse
/// `ExperimentalFeaturesStore.is_feature_enabled` (experimental_features.py:
/// 106-138): a missing row reads as `false` (NULL and false are the same).
/// The global-config check stays with the caller — this is the per-user half.
pub async fn is_feature_enabled(
    db: &impl ConnectionTrait,
    user_id: &str,
    feature: &str,
) -> Result<bool> {
    use crate::entity::per_user_experimental_features as features;
    let row = features::Entity::find_by_id((user_id.to_owned(), feature.to_owned()))
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.is_some_and(|row| row.enabled))
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

/// One user's console row (flags + creation time) for the admin detail view.
pub async fn admin_user_row(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<AdminUserRow>> {
    let row = db
        .query_one_raw(sql_stmt(
            db.get_database_backend(),
            "SELECT name, admin, locked, suspended, deactivated, creation_ts \
             FROM users WHERE name = ?",
            [user_id.into()],
        ))
        .await
        .map_err(db_err)?;
    row.map(|row| {
        Ok(AdminUserRow {
            name: get(&row, "name")?,
            admin: get(&row, "admin")?,
            locked: get(&row, "locked")?,
            suspended: get(&row, "suspended")?,
            deactivated: get(&row, "deactivated")?,
            creation_ts: get(&row, "creation_ts")?,
        })
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    /// The auth-owned `login_tokens` DDL (0200_auth.sql) so the three
    /// login-token ports above have a table to talk to. Everything else comes
    /// from this domain's migration.
    const LOGIN_TOKENS_DDL: &str = "
        CREATE TABLE login_tokens (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            expiry_ts BIGINT NOT NULL,
            used_ts BIGINT,
            auth_provider_id TEXT,
            auth_provider_session_id TEXT
        );
    ";

    async fn apply_sql(db: &DatabaseConnection, sql: &str) {
        let stripped: String = sql
            .lines()
            .map(|line| match line.find("--") {
                Some(idx) => &line[..idx],
                None => line,
            })
            .collect::<Vec<_>>()
            .join("\n");
        for statement in stripped.split(';') {
            let statement = statement.trim();
            if statement.is_empty() {
                continue;
            }
            db.execute_unprepared(statement)
                .await
                .unwrap_or_else(|err| panic!("statement failed: {err}: {statement}"));
        }
    }

    /// In-memory SQLite through the real migration DDL. One connection: each
    /// pooled `sqlite::memory:` connection would get its own empty database.
    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:".to_owned());
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect");
        apply_sql(&db, include_str!("../migrations/0100_accounts.sql")).await;
        apply_sql(
            &db,
            include_str!("../migrations/0150_accounts_experimental.sql"),
        )
        .await;
        apply_sql(&db, LOGIN_TOKENS_DDL).await;
        db
    }

    fn assert_errcode(err: &ApiError, expected: &str) {
        assert_eq!(err.errcode().as_str(), expected, "wrong errcode: {err}");
    }

    #[tokio::test]
    async fn register_and_get_user_roundtrip() {
        let db = test_db().await;
        let info = register_user(
            &db,
            "@alice:example.com",
            Some("hash"),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(info.user_id, "@alice:example.com");
        assert!(!info.is_guest && !info.deactivated && !info.locked);

        let fetched = get_user_by_id(&db, "@alice:example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched, info);

        // create_profile=true must have made the empty profile row.
        assert_eq!(
            get_profile_displayname(&db, "@alice:example.com")
                .await
                .unwrap(),
            None
        );

        // Duplicate registration is M_USER_IN_USE.
        let err = register_user(
            &db,
            "@alice:example.com",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert_errcode(&err, "M_USER_IN_USE");

        // Case-variant MXIDs do NOT collide at the DB level — Synapse's
        // unique is case-sensitive and the register HANDLER guards collisions
        // via get_users_by_id_case_insensitive (registration.py:205).
        register_user(
            &db,
            "@Alice:example.com",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let both = get_users_by_id_case_insensitive(&db, "@aLiCe:example.com")
            .await
            .unwrap();
        assert_eq!(both.len(), 2);

        // Guest registration, no profile.
        let guest = register_user(
            &db,
            "@guest:example.com",
            None,
            false,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(guest.is_guest);
        assert!(
            get_profile_displayname(&db, "@guest:example.com")
                .await
                .is_err()
        );

        assert!(
            get_user_by_id(&db, "@nobody:example.com")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn case_insensitive_lookup_and_password_hash() {
        let db = test_db().await;
        register_user(
            &db,
            "@Bob:example.com",
            Some("h1"),
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        register_user(
            &db,
            "@carol:example.com",
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        let found = get_users_by_id_case_insensitive(&db, "@BOB:EXAMPLE.COM")
            .await
            .unwrap();
        assert_eq!(
            found.get("@Bob:example.com").map(String::as_str),
            Some("h1")
        );

        // NULL password_hash maps to "" (Synapse's falsy None).
        let found = get_users_by_id_case_insensitive(&db, "@carol:example.com")
            .await
            .unwrap();
        assert_eq!(
            found.get("@carol:example.com").map(String::as_str),
            Some("")
        );

        assert!(
            get_users_by_id_case_insensitive(&db, "@dave:example.com")
                .await
                .unwrap()
                .is_empty()
        );

        assert_eq!(
            get_user_password_hash(&db, "@Bob:example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("h1")
        );
        set_user_password_hash(&db, "@Bob:example.com", Some("h2"))
            .await
            .unwrap();
        assert_eq!(
            get_user_password_hash(&db, "@Bob:example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("h2")
        );
        set_user_password_hash(&db, "@Bob:example.com", None)
            .await
            .unwrap();
        assert_eq!(
            get_user_password_hash(&db, "@Bob:example.com")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn admin_lock_suspend_shadowban_type_and_deactivation() {
        let db = test_db().await;
        register_user(&db, "@u:example.com", None, false, false, None, None, false)
            .await
            .unwrap();

        assert!(!is_server_admin(&db, "@u:example.com").await.unwrap());
        set_server_admin(&db, "@u:example.com", true).await.unwrap();
        assert!(is_server_admin(&db, "@u:example.com").await.unwrap());

        assert!(!get_user_locked_status(&db, "@u:example.com").await.unwrap());
        set_user_locked_status(&db, "@u:example.com", true)
            .await
            .unwrap();
        assert!(get_user_locked_status(&db, "@u:example.com").await.unwrap());

        assert!(
            !get_user_suspended_status(&db, "@u:example.com")
                .await
                .unwrap()
        );
        set_user_suspended_status(&db, "@u:example.com", true)
            .await
            .unwrap();
        assert!(
            get_user_suspended_status(&db, "@u:example.com")
                .await
                .unwrap()
        );

        set_shadow_banned(&db, "@u:example.com", true)
            .await
            .unwrap();
        assert!(
            get_user_by_id(&db, "@u:example.com")
                .await
                .unwrap()
                .unwrap()
                .shadow_banned
        );

        set_user_type(&db, "@u:example.com", Some("bot"))
            .await
            .unwrap();
        set_user_type(&db, "@u:example.com", None).await.unwrap();

        assert!(
            !get_user_deactivated_status(&db, "@u:example.com")
                .await
                .unwrap()
        );
        set_user_deactivated_status(&db, "@u:example.com", true)
            .await
            .unwrap();
        assert!(
            get_user_deactivated_status(&db, "@u:example.com")
                .await
                .unwrap()
        );
        assert!(
            get_user_by_id(&db, "@u:example.com")
                .await
                .unwrap()
                .unwrap()
                .deactivated
        );

        // Missing-user behaviour matches Synapse's allow_none settings.
        assert!(!is_server_admin(&db, "@ghost:example.com").await.unwrap());
        assert!(!is_guest(&db, "@ghost:example.com").await.unwrap());
        assert!(
            !get_user_suspended_status(&db, "@ghost:example.com")
                .await
                .unwrap()
        );
        assert!(
            get_user_deactivated_status(&db, "@ghost:example.com")
                .await
                .is_err()
        );
        assert!(
            get_user_locked_status(&db, "@ghost:example.com")
                .await
                .is_err()
        );
        assert!(
            set_server_admin(&db, "@ghost:example.com", true)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn guest_and_trial_predicates() {
        let db = test_db().await;
        register_user(&db, "@g:example.com", None, false, true, None, None, false)
            .await
            .unwrap();
        assert!(is_guest(&db, "@g:example.com").await.unwrap());

        // Fresh creation_ts is inside the default trial window.
        assert!(is_trial_user(&db, "@g:example.com").await.unwrap());
        assert!(
            !is_trial_user_within(&db, "@g:example.com", 0)
                .await
                .unwrap()
        );
        assert!(
            is_trial_user_within(&db, "@g:example.com", 60_000)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn generate_user_id_is_monotonic() {
        let db = test_db().await;
        // Ids are allocated inside the registering transaction (Synapse's
        // `get_next_id_txn`), never from a bare autocommit connection.
        for expected in ["1", "2", "3"] {
            let txn = db.begin().await.unwrap();
            assert_eq!(generate_user_id(&txn).await.unwrap(), expected);
            txn.commit().await.unwrap();
        }
        // A rolled-back registration hands the id back instead of burning it.
        let txn = db.begin().await.unwrap();
        assert_eq!(generate_user_id(&txn).await.unwrap(), "4");
        txn.rollback().await.unwrap();
        let txn = db.begin().await.unwrap();
        assert_eq!(generate_user_id(&txn).await.unwrap(), "4");
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn threepid_roundtrip() {
        let db = test_db().await;
        register_user(&db, "@a:example.com", None, false, false, None, None, false)
            .await
            .unwrap();
        register_user(&db, "@b:example.com", None, false, false, None, None, false)
            .await
            .unwrap();

        user_add_threepid(&db, "@a:example.com", "email", "x@example.com", 10, 5)
            .await
            .unwrap();
        assert_eq!(
            get_user_id_by_threepid(&db, "email", "x@example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("@a:example.com")
        );

        let list = user_get_threepids(&db, "@a:example.com").await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].medium, "email");
        assert_eq!(list[0].validated_at, 10);
        assert_eq!(list[0].added_at, 5);

        // The (medium, address) unique means re-adding moves the mapping —
        // Synapse's upsert semantics.
        user_add_threepid(&db, "@b:example.com", "email", "x@example.com", 20, 15)
            .await
            .unwrap();
        assert_eq!(
            get_user_id_by_threepid(&db, "email", "x@example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("@b:example.com")
        );
        assert!(
            user_get_threepids(&db, "@a:example.com")
                .await
                .unwrap()
                .is_empty()
        );

        user_delete_threepid(&db, "@b:example.com", "email", "x@example.com")
            .await
            .unwrap();
        assert!(
            get_user_id_by_threepid(&db, "email", "x@example.com")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn bound_threepid_roundtrip() {
        let db = test_db().await;
        register_user(&db, "@a:example.com", None, false, false, None, None, false)
            .await
            .unwrap();

        add_user_bound_threepid(
            &db,
            "@a:example.com",
            "email",
            "x@example.com",
            "id.example.com",
        )
        .await
        .unwrap();
        // Idempotent: Synapse's upsert-no-op.
        add_user_bound_threepid(
            &db,
            "@a:example.com",
            "email",
            "x@example.com",
            "id.example.com",
        )
        .await
        .unwrap();
        add_user_bound_threepid(&db, "@a:example.com", "msisdn", "123", "id2.example.com")
            .await
            .unwrap();

        let bound = user_get_bound_threepids(&db, "@a:example.com")
            .await
            .unwrap();
        assert_eq!(
            bound,
            vec![
                ("email".to_owned(), "x@example.com".to_owned()),
                ("msisdn".to_owned(), "123".to_owned()),
            ]
        );
        assert_eq!(
            get_id_servers_user_bound(&db, "@a:example.com")
                .await
                .unwrap(),
            vec!["id.example.com".to_owned(), "id2.example.com".to_owned()]
        );

        remove_user_bound_threepid(
            &db,
            "@a:example.com",
            "email",
            "x@example.com",
            "id.example.com",
        )
        .await
        .unwrap();
        assert_eq!(
            user_get_bound_threepids(&db, "@a:example.com")
                .await
                .unwrap(),
            vec![("msisdn".to_owned(), "123".to_owned())]
        );
    }

    #[tokio::test]
    async fn validation_session_roundtrip() {
        let db = test_db().await;
        let now = 1_700_000_000_000_i64;

        start_or_continue_validation_session(
            &db,
            "email",
            "x@example.com",
            "sid1",
            "secret1",
            1,
            None,
            "tok1",
            now + 10_000,
        )
        .await
        .unwrap();
        // Continue the session: new token, bumped send attempt, same secret.
        start_or_continue_validation_session(
            &db,
            "email",
            "x@example.com",
            "sid1",
            "secret1",
            2,
            Some("https://example.com/next"),
            "tok2",
            now + 10_000,
        )
        .await
        .unwrap();

        let session = get_threepid_validation_session(&db, Some("sid1"), "secret1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.last_send_attempt, 2);
        assert_eq!(session.validated_at, None);

        // Lookup by client_secret alone.
        assert!(
            get_threepid_validation_session(&db, None, "secret1")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            get_threepid_validation_session(&db, Some("sid1"), "wrong")
                .await
                .unwrap()
                .is_none()
        );

        // Wrong secret / unknown token / expired token.
        let err = validate_threepid_session(&db, "sid1", "wrong", "tok1", now)
            .await
            .unwrap_err();
        assert_errcode(&err, "M_THREEPID_AUTH_FAILED");
        let err = validate_threepid_session(&db, "sid1", "secret1", "tokX", now)
            .await
            .unwrap_err();
        assert_errcode(&err, "M_THREEPID_AUTH_FAILED");
        let err = validate_threepid_session(&db, "sid1", "secret1", "tok1", now + 60_000)
            .await
            .unwrap_err();
        assert_errcode(&err, "M_THREEPID_AUTH_FAILED");

        // Unknown session.
        let err = validate_threepid_session(&db, "nope", "secret1", "tok1", now)
            .await
            .unwrap_err();
        assert_errcode(&err, "M_THREEPID_AUTH_FAILED");

        // Success returns next_link; the session becomes validated.
        assert_eq!(
            validate_threepid_session(&db, "sid1", "secret1", "tok2", now)
                .await
                .unwrap()
                .as_deref(),
            Some("https://example.com/next")
        );
        let session = get_threepid_validation_session(&db, Some("sid1"), "secret1")
            .await
            .unwrap()
            .unwrap();
        assert!(session.validated_at.is_some());

        // Already validated: short-circuit, even for an expired token.
        assert_eq!(
            validate_threepid_session(&db, "sid1", "secret1", "tok2", i64::MAX)
                .await
                .unwrap()
                .as_deref(),
            Some("https://example.com/next")
        );

        // Cull removes only expired tokens (the cull clock is real time).
        let real_now = now_ms();
        start_or_continue_validation_session(
            &db,
            "email",
            "y@example.com",
            "sid2",
            "secret2",
            1,
            None,
            "dead",
            real_now - 1,
        )
        .await
        .unwrap();
        start_or_continue_validation_session(
            &db,
            "email",
            "z@example.com",
            "sid3",
            "secret3",
            1,
            None,
            "live",
            real_now + 60_000,
        )
        .await
        .unwrap();
        // "dead" plus sid1's two fixed-clock tokens from 2023.
        let culled = cull_expired_threepid_validation_tokens(&db).await.unwrap();
        assert_eq!(culled, 3);
        assert!(
            get_threepid_validation_session(&db, Some("sid3"), "secret3")
                .await
                .unwrap()
                .is_some()
        );

        // delete_threepid_session drops the session and its tokens.
        delete_threepid_session(&db, "sid1").await.unwrap();
        assert!(
            get_threepid_validation_session(&db, Some("sid1"), "secret1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            validate_threepid_session(&db, "sid1", "secret1", "tok2", now)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn account_validity_roundtrip() {
        let db = test_db().await;
        let now = 1_700_000_000_000_i64;

        set_account_validity_for_user(&db, "@a:example.com", now + 1000, false)
            .await
            .unwrap();
        assert_eq!(
            get_expiration_ts_for_user(&db, "@a:example.com")
                .await
                .unwrap(),
            Some(now + 1000)
        );
        assert!(
            !is_account_expired(&db, "@a:example.com", now)
                .await
                .unwrap()
        );
        assert!(
            is_account_expired(&db, "@a:example.com", now + 1000)
                .await
                .unwrap()
        );
        // No row never expires.
        assert!(
            !is_account_expired(&db, "@b:example.com", i64::MAX)
                .await
                .unwrap()
        );

        let token = set_renewal_token_for_user(&db, "@a:example.com", "renew-1")
            .await
            .unwrap();
        assert_eq!(token, "renew-1");
        assert_eq!(
            get_renewal_token_for_user(&db, "@a:example.com")
                .await
                .unwrap(),
            "renew-1"
        );
        assert_eq!(
            get_user_from_renewal_token(&db, "renew-1").await.unwrap(),
            Some(("@a:example.com".to_owned(), now + 1000))
        );

        set_renewal_mail_status(&db, "@a:example.com", true)
            .await
            .unwrap();
        // A mailed-for user is no longer "expiring soon".
        set_account_validity_for_user(&db, "@a:example.com", now + 1000, true)
            .await
            .unwrap();

        set_account_validity_for_user(&db, "@b:example.com", now + 500, false)
            .await
            .unwrap();
        assert_eq!(
            get_users_expiring_soon_within(&db, now, 1000)
                .await
                .unwrap(),
            vec![("@b:example.com".to_owned(), now + 500)]
        );
        assert_eq!(
            get_users_expiring_soon_within(&db, now, 10).await.unwrap(),
            Vec::<(String, i64)>::new()
        );

        // Extending clears the renewal token (Synapse's update semantics).
        set_account_validity_for_user(&db, "@a:example.com", now + 5000, false)
            .await
            .unwrap();
        assert!(
            get_renewal_token_for_user(&db, "@a:example.com")
                .await
                .is_err()
        );
        assert_eq!(
            get_expiration_ts_for_user(&db, "@a:example.com")
                .await
                .unwrap(),
            Some(now + 5000)
        );

        delete_account_validity_for_user(&db, "@a:example.com")
            .await
            .unwrap();
        assert_eq!(
            get_expiration_ts_for_user(&db, "@a:example.com")
                .await
                .unwrap(),
            None
        );
        assert!(
            set_renewal_token_for_user(&db, "@a:example.com", "renew-2")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn external_id_roundtrip() {
        let db = test_db().await;
        register_user(&db, "@a:example.com", None, false, false, None, None, false)
            .await
            .unwrap();
        register_user(&db, "@b:example.com", None, false, false, None, None, false)
            .await
            .unwrap();

        record_user_external_id(&db, "oidc", "sub-1", "@a:example.com")
            .await
            .unwrap();
        // Re-recording the same mapping is a no-op (Synapse's upsert).
        record_user_external_id(&db, "oidc", "sub-1", "@a:example.com")
            .await
            .unwrap();
        assert_eq!(
            get_user_by_external_id(&db, "oidc", "sub-1")
                .await
                .unwrap()
                .as_deref(),
            Some("@a:example.com")
        );

        // Mapping the same subject to a different user is a reuse error.
        let err = record_user_external_id(&db, "oidc", "sub-1", "@b:example.com")
            .await
            .unwrap_err();
        assert_errcode(&err, "M_FORBIDDEN");

        // replace_user_external_id atomically moves the mapping.
        replace_user_external_id(&db, "oidc", "sub-1", "@b:example.com")
            .await
            .unwrap();
        assert_eq!(
            get_user_by_external_id(&db, "oidc", "sub-1")
                .await
                .unwrap()
                .as_deref(),
            Some("@b:example.com")
        );
        assert!(
            get_external_ids_by_user(&db, "@a:example.com")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            get_external_ids_by_user(&db, "@b:example.com")
                .await
                .unwrap(),
            vec![("oidc".to_owned(), "sub-1".to_owned())]
        );

        remove_user_external_id(&db, "oidc", "sub-1").await.unwrap();
        assert!(
            get_user_by_external_id(&db, "oidc", "sub-1")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn profile_roundtrip() {
        let db = test_db().await;

        create_profile(&db, "@a:example.com").await.unwrap();
        // Idempotent.
        create_profile(&db, "@a:example.com").await.unwrap();

        let info = get_profileinfo(&db, "@a:example.com").await.unwrap();
        assert_eq!(info.user_id, "@a:example.com");
        assert_eq!(info.display_name, None);
        assert_eq!(info.avatar_url, None);
        // Missing profile row reads as unset values for get_profileinfo.
        let info = get_profileinfo(&db, "@nobody:example.com").await.unwrap();
        assert_eq!(info.display_name, None);

        set_profile_displayname(&db, "@a:example.com", Some("Alice"))
            .await
            .unwrap();
        set_profile_avatar_url(&db, "@a:example.com", Some("mxc://s/x"))
            .await
            .unwrap();
        set_profile_field(
            &db,
            "@a:example.com",
            "custom.field",
            &Value::String("hello".to_owned()),
        )
        .await
        .unwrap();

        let info = get_profileinfo(&db, "@a:example.com").await.unwrap();
        assert_eq!(info.display_name.as_deref(), Some("Alice"));
        assert_eq!(info.avatar_url.as_deref(), Some("mxc://s/x"));
        assert_eq!(
            get_profile_displayname(&db, "@a:example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("Alice")
        );
        assert_eq!(
            get_profile_avatar_url(&db, "@a:example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("mxc://s/x")
        );
        assert_eq!(
            get_profile_field(&db, "@a:example.com", "custom.field")
                .await
                .unwrap(),
            Some(Value::String("hello".to_owned()))
        );
        assert_eq!(
            get_profile_field(&db, "@a:example.com", "absent")
                .await
                .unwrap(),
            None
        );

        let fields = get_profile_fields(&db, "@a:example.com").await.unwrap();
        assert_eq!(fields.get("custom.field").unwrap(), "hello");
        // displayname/avatar_url live in columns, not the fields object.
        assert_eq!(fields.len(), 1);

        // A second custom field merges in (the SQL merge keeps the sibling).
        set_profile_field(
            &db,
            "@a:example.com",
            "other",
            &Value::String("v".to_owned()),
        )
        .await
        .unwrap();
        assert_eq!(
            get_profile_field(&db, "@a:example.com", "custom.field")
                .await
                .unwrap(),
            Some(Value::String("hello".to_owned()))
        );

        delete_profile_field(&db, "@a:example.com", "custom.field")
            .await
            .unwrap();
        assert_eq!(
            get_profile_field(&db, "@a:example.com", "custom.field")
                .await
                .unwrap(),
            None
        );
        // Clearing displayname writes only that column: the avatar survives.
        set_profile_displayname(&db, "@a:example.com", None)
            .await
            .unwrap();
        assert_eq!(
            get_profile_displayname(&db, "@a:example.com")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            get_profile_avatar_url(&db, "@a:example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("mxc://s/x")
        );

        delete_profile(&db, "@a:example.com").await.unwrap();
        assert!(
            get_profile_displayname(&db, "@a:example.com")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn profile_custom_fields_keep_their_json_type() {
        let db = test_db().await;
        create_profile(&db, "@a:example.com").await.unwrap();

        // Synapse `tests/rest/client/test_profile.py::test_non_string`: the
        // stored value round-trips its JSON type, including null (which is
        // distinct from "absent").
        let cases = [
            ("bool_field", Value::Bool(true)),
            ("array_field", serde_json::json!(["test"])),
            ("object_field", serde_json::json!({"test": "test"})),
            ("numeric_field", serde_json::json!(1)),
            ("null_field", Value::Null),
        ];
        for (name, value) in cases {
            set_profile_field(&db, "@a:example.com", name, &value)
                .await
                .unwrap();
            assert_eq!(
                get_profile_field(&db, "@a:example.com", name)
                    .await
                    .unwrap(),
                Some(value.clone()),
                "field {name} must round-trip its JSON type"
            );
        }
        let fields = get_profile_fields(&db, "@a:example.com").await.unwrap();
        assert_eq!(fields.get("bool_field").unwrap(), &Value::Bool(true));
        assert_eq!(fields.get("numeric_field").unwrap(), &serde_json::json!(1));
        assert_eq!(fields.get("null_field").unwrap(), &Value::Null);
        assert!(fields.get("absent").is_none());

        // Overwriting one key does not drop the others (the single-statement
        // JSON merge replaces only its own key).
        set_profile_field(
            &db,
            "@a:example.com",
            "object_field",
            &serde_json::json!({"n": 2}),
        )
        .await
        .unwrap();
        let fields = get_profile_fields(&db, "@a:example.com").await.unwrap();
        assert_eq!(
            fields.get("object_field").unwrap(),
            &serde_json::json!({"n": 2})
        );
        assert_eq!(fields.get("bool_field").unwrap(), &Value::Bool(true));
    }

    #[tokio::test]
    async fn profile_column_writes_do_not_clobber_each_other() {
        let db = test_db().await;
        create_profile(&db, "@a:example.com").await.unwrap();

        // Each setter writes only its own column (Synapse `simple_upsert_txn`
        // values={...}), so the sibling values survive every write — the
        // lost-update the pre-read `update_columns([Displayname, AvatarUrl,
        // Fields])` upsert used to cause.
        set_profile_displayname(&db, "@a:example.com", Some("Alice"))
            .await
            .unwrap();
        set_profile_avatar_url(&db, "@a:example.com", Some("mxc://s/x"))
            .await
            .unwrap();
        set_profile_field(&db, "@a:example.com", "k", &Value::String("v".to_owned()))
            .await
            .unwrap();
        set_profile_displayname(&db, "@a:example.com", Some("Alicia"))
            .await
            .unwrap();

        let info = get_profileinfo(&db, "@a:example.com").await.unwrap();
        assert_eq!(info.display_name.as_deref(), Some("Alicia"));
        assert_eq!(info.avatar_url.as_deref(), Some("mxc://s/x"));
        assert_eq!(
            get_profile_field(&db, "@a:example.com", "k").await.unwrap(),
            Some(Value::String("v".to_owned()))
        );

        // And the other direction: an avatar-only write keeps displayname.
        set_profile_avatar_url(&db, "@a:example.com", Some("mxc://s/y"))
            .await
            .unwrap();
        let info = get_profileinfo(&db, "@a:example.com").await.unwrap();
        assert_eq!(info.display_name.as_deref(), Some("Alicia"));
        assert_eq!(info.avatar_url.as_deref(), Some("mxc://s/y"));
    }

    #[tokio::test]
    async fn user_ips_roundtrip() {
        let db = test_db().await;
        // Relative to the real clock: prune_old_user_ips uses now_ms().
        let now = now_ms();

        insert_user_ip(
            &db,
            "@a:example.com",
            "tok1",
            Some("dev1"),
            "1.2.3.4",
            "agent/1",
            now - 1000,
        )
        .await
        .unwrap();
        // Same (user, token, ip) upserts the mutable columns.
        insert_user_ip(
            &db,
            "@a:example.com",
            "tok1",
            Some("dev1"),
            "1.2.3.4",
            "agent/2",
            now - 500,
        )
        .await
        .unwrap();
        insert_user_ip(
            &db,
            "@a:example.com",
            "tok1",
            None,
            "5.6.7.8",
            "agent/1",
            now - 750,
        )
        .await
        .unwrap();

        let rows = get_user_ip_and_agents(&db, "@a:example.com").await.unwrap();
        assert_eq!(rows.len(), 2);
        // Newest first (Synapse's ORDER BY last_seen DESC).
        assert_eq!(rows[0].ip, "1.2.3.4");
        assert_eq!(rows[0].last_seen, now - 500);
        assert_eq!(rows[0].user_agent, "agent/2");
        assert_eq!(rows[1].ip, "5.6.7.8");

        assert_eq!(
            get_last_seen_for_user_id(&db, "@a:example.com")
                .await
                .unwrap(),
            Some(now - 500)
        );
        assert_eq!(
            get_last_seen_for_user_id(&db, "@b:example.com")
                .await
                .unwrap(),
            None
        );

        assert_eq!(prune_old_user_ips_before(&db, now - 750).await.unwrap(), 1);
        assert_eq!(
            get_user_ip_and_agents(&db, "@a:example.com")
                .await
                .unwrap()
                .len(),
            1
        );

        // The retention default drops rows older than 28 days.
        insert_user_ip(
            &db,
            "@a:example.com",
            "tok2",
            None,
            "9.9.9.9",
            "old",
            now - 30 * 86_400_000,
        )
        .await
        .unwrap();
        assert_eq!(prune_old_user_ips(&db).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn registration_token_roundtrip() {
        let db = test_db().await;
        let now = now_ms();

        assert!(!registration_token_is_valid(&db, "missing").await.unwrap());
        assert!(
            create_registration_token(&db, "tok1", 16, Some(2), Some(now + 10_000))
                .await
                .unwrap()
        );
        // Duplicate create reports false (Synapse's return).
        assert!(
            !create_registration_token(&db, "tok1", 16, Some(2), None)
                .await
                .unwrap()
        );
        assert!(
            create_registration_token(&db, "", 16, None, None)
                .await
                .is_err()
        );

        assert!(registration_token_is_valid(&db, "tok1").await.unwrap());
        set_registration_token_pending(&db, "tok1").await.unwrap();
        set_registration_token_pending(&db, "tok1").await.unwrap();
        // Allowance spent by the two pendings.
        assert!(!registration_token_is_valid(&db, "tok1").await.unwrap());
        let err = set_registration_token_pending(&db, "tok1")
            .await
            .unwrap_err();
        assert_errcode(&err, "M_FORBIDDEN");

        use_registration_token(&db, "tok1").await.unwrap();
        let one = get_one_registration_token(&db, "tok1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one["pending"], 1);
        assert_eq!(one["completed"], 1);

        // Unlimited token: pending never exhausts it.
        assert!(
            create_registration_token(&db, "tok2", 16, None, None)
                .await
                .unwrap()
        );
        assert!(registration_token_is_valid(&db, "tok2").await.unwrap());
        set_registration_token_pending(&db, "tok2").await.unwrap();
        assert!(registration_token_is_valid(&db, "tok2").await.unwrap());

        // Expiry is honoured (strict `< now`).
        assert!(
            create_registration_token(&db, "tok3", 16, None, Some(now - 1))
                .await
                .unwrap()
        );
        assert!(!registration_token_is_valid(&db, "tok3").await.unwrap());

        let all = get_registration_tokens(&db).await.unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(
            get_registration_tokens_filtered(&db, Some(true))
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            get_registration_tokens_filtered(&db, Some(false))
                .await
                .unwrap()
                .len(),
            2
        );

        let updated = update_registration_token(&db, "tok2", 16, Some(5), Some(now + 50))
            .await
            .unwrap();
        assert_eq!(updated["uses_allowed"], 5);
        assert!(
            update_registration_token(&db, "missing", 16, None, None)
                .await
                .is_err()
        );

        assert!(delete_registration_token(&db, "tok3").await.unwrap());
        assert!(!delete_registration_token(&db, "tok3").await.unwrap());
    }

    #[tokio::test]
    async fn login_token_roundtrip() {
        let db = test_db().await;
        let now = now_ms();

        let issued = add_login_token_to_user(
            &db,
            "@a:example.com",
            "lt1",
            now + 10_000,
            Some("oidc"),
            Some("idp-session"),
        )
        .await
        .unwrap();
        assert_eq!(issued, "lt1");

        let lookup = consume_login_token(&db, "lt1").await.unwrap();
        assert_eq!(lookup.user_id, "@a:example.com");
        assert_eq!(lookup.auth_provider_id.as_deref(), Some("oidc"));
        assert_eq!(
            lookup.auth_provider_session_id.as_deref(),
            Some("idp-session")
        );

        // One-shot: reuse is an invalid token.
        assert!(consume_login_token(&db, "lt1").await.is_err());
        assert!(consume_login_token(&db, "missing").await.is_err());

        // Expired tokens are claimed but rejected (Synapse's order).
        add_login_token_to_user(&db, "@a:example.com", "lt2", now - 1, None, None)
            .await
            .unwrap();
        let err = consume_login_token(&db, "lt2").await.unwrap_err();
        assert_errcode(&err, "M_FORBIDDEN");
        assert!(consume_login_token(&db, "lt2").await.is_err());

        // Sibling tokens of one IdP session are invalidated together.
        add_login_token_to_user(
            &db,
            "@a:example.com",
            "lt3",
            now + 10_000,
            Some("oidc"),
            Some("s2"),
        )
        .await
        .unwrap();
        add_login_token_to_user(
            &db,
            "@a:example.com",
            "lt4",
            now + 10_000,
            Some("oidc"),
            Some("s2"),
        )
        .await
        .unwrap();
        add_login_token_to_user(
            &db,
            "@a:example.com",
            "lt5",
            now + 10_000,
            Some("oidc"),
            Some("s3"),
        )
        .await
        .unwrap();
        assert_eq!(
            invalidate_login_tokens_by_session_id(&db, "s2")
                .await
                .unwrap(),
            2
        );
        assert!(consume_login_token(&db, "lt3").await.is_err());
        assert!(consume_login_token(&db, "lt4").await.is_err());
        assert!(consume_login_token(&db, "lt5").await.is_ok());
    }

    #[tokio::test]
    async fn pending_deactivation_and_erasure() {
        let db = test_db().await;

        assert_eq!(get_user_pending_deactivation(&db).await.unwrap(), None);
        add_user_pending_deactivation(&db, "@b:example.com")
            .await
            .unwrap();
        add_user_pending_deactivation(&db, "@a:example.com")
            .await
            .unwrap();
        // The table is intentionally non-unique (Synapse); duplicates allowed.
        add_user_pending_deactivation(&db, "@a:example.com")
            .await
            .unwrap();
        // Deterministic queue order.
        assert_eq!(
            get_user_pending_deactivation(&db).await.unwrap().as_deref(),
            Some("@a:example.com")
        );

        del_user_pending_deactivation(&db, "@a:example.com")
            .await
            .unwrap();
        assert_eq!(
            get_user_pending_deactivation(&db).await.unwrap().as_deref(),
            Some("@b:example.com")
        );
        del_user_pending_deactivation(&db, "@b:example.com")
            .await
            .unwrap();
        assert_eq!(get_user_pending_deactivation(&db).await.unwrap(), None);

        assert!(!is_user_erased(&db, "@a:example.com").await.unwrap());
        mark_user_erased(&db, "@a:example.com").await.unwrap();
        // Idempotent.
        mark_user_erased(&db, "@a:example.com").await.unwrap();
        assert!(is_user_erased(&db, "@a:example.com").await.unwrap());

        let batch = is_user_erased_batch(
            &db,
            &["@a:example.com".to_owned(), "@b:example.com".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(batch.get("@a:example.com"), Some(&true));
        assert_eq!(batch.get("@b:example.com"), Some(&false));
    }

    #[tokio::test]
    async fn per_user_experimental_features_round_trip() {
        let db = test_db().await;
        // Synapse `list_enabled_features`: only `enabled = TRUE` rows.
        assert!(
            list_enabled_features(&db, "@a:example.com")
                .await
                .unwrap()
                .is_empty()
        );
        set_features_for_user(
            &db,
            "@a:example.com",
            &[
                ("feature_a".to_owned(), true),
                ("feature_b".to_owned(), false),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            list_enabled_features(&db, "@a:example.com").await.unwrap(),
            ["feature_a".to_owned()].into_iter().collect()
        );
        assert!(
            is_feature_enabled(&db, "@a:example.com", "feature_a")
                .await
                .unwrap()
        );
        assert!(
            !is_feature_enabled(&db, "@a:example.com", "feature_b")
                .await
                .unwrap()
        );
        // A missing row is false (Synapse's "None and false are the same").
        assert!(
            !is_feature_enabled(&db, "@a:example.com", "feature_c")
                .await
                .unwrap()
        );

        // Upsert flips the row rather than duplicating the PK.
        set_features_for_user(&db, "@a:example.com", &[("feature_a".to_owned(), false)])
            .await
            .unwrap();
        assert!(
            list_enabled_features(&db, "@a:example.com")
                .await
                .unwrap()
                .is_empty()
        );
        // Other users are untouched.
        assert!(
            list_enabled_features(&db, "@b:example.com")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn admin_user_page_likes_literally_on_postgres() {
        let Ok(url) = std::env::var("SHITPOST_TEST_POSTGRES_URL") else {
            return;
        };
        let mut opt = ConnectOptions::new(url);
        opt.sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect postgres");
        apply_sql(&db, include_str!("../migrations/0100_accounts.sql")).await;
        for name in [
            "@a%b:example.org",
            "@a_b:example.org",
            "@ab:example.org",
            "@A%B:example.org",
            "@zz:example.org",
        ] {
            db.execute_unprepared(&format!("INSERT INTO users (name) VALUES ('{name}')"))
                .await
                .unwrap_or_else(|err| panic!("insert {name}: {err}"));
        }

        // `_` matches one character unless escaped; only the literal one matches.
        let (rows, total) = admin_user_page(&db, "a_b", 0, 50).await.unwrap();
        assert_eq!(total, 1);
        assert_eq!(
            rows.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(),
            ["@a_b:example.org"]
        );

        // `%` matches only the literal percent sign, case-insensitively.
        let (rows, total) = admin_user_page(&db, "%", 0, 50).await.unwrap();
        assert_eq!(total, 2);
        assert_eq!(rows.len(), 2);

        // Offset walks the same MXID order as a full page.
        let (all, total) = admin_user_page(&db, "", 0, 50).await.unwrap();
        assert_eq!(total, 5);
        let expected: Vec<String> = all
            .iter()
            .skip(2)
            .take(2)
            .map(|row| row.name.clone())
            .collect();
        assert_eq!(expected.len(), 2);
        let (page, _) = admin_user_page(&db, "", 2, 2).await.unwrap();
        assert_eq!(
            page.into_iter().map(|row| row.name).collect::<Vec<_>>(),
            expected
        );
    }
}
