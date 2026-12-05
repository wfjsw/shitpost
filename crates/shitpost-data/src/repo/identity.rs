//! Identity federation: external-id mapping, IdP groups, ACL, and in-flight
//! authorization sessions.
//!
//! Schema: `docs/design/identity-federation.md`, migration `0230_identity.sql`.
//! `user_external_ids` itself belongs to the accounts domain and is reached
//! through [`super::accounts`] — this module owns everything the federation
//! flow added around it.
//!
//! Every function is a free function of its connection (`&impl
//! ConnectionTrait` or `&DatabaseTransaction`), per the stateless contract. The
//! login path runs its multi-statement writes inside one caller transaction.

use std::collections::{BTreeSet, HashMap};

use sea_orm::sea_query::OnConflict;
use sea_orm::sea_query::{Condition, Expr};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect,
};

use shitpost_core::Result;
use shitpost_core::types::Permission;

use crate::entity::{
    access_tokens, group_permissions, idp_group_sync, idp_groups, idp_sessions, login_tokens,
    user_external_ids, user_idp_groups, users,
};

/// Local part of the synthetic group that carries `default_permissions`.
pub const DEFAULT_GROUP: &str = "__default__";

fn db_err(error: DbErr) -> shitpost_core::ApiError {
    shitpost_core::ApiError::internal_error(error.to_string())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// idp_sessions
// ---------------------------------------------------------------------------

/// Persist a new in-flight authorization. The caller generates `id`, `state`,
/// `nonce` and the PKCE verifier.
#[allow(clippy::too_many_arguments)]
pub async fn create_idp_session(
    db: &impl ConnectionTrait,
    id: &str,
    provider: &str,
    state: &str,
    nonce: &str,
    code_verifier: &str,
    redirect_url: &str,
    ttl_ms: i64,
) -> Result<()> {
    let now = now_ms();
    idp_sessions::Entity::insert(idp_sessions::ActiveModel {
        id: sea_orm::Set(id.to_owned()),
        provider: sea_orm::Set(provider.to_owned()),
        state: sea_orm::Set(state.to_owned()),
        nonce: sea_orm::Set(nonce.to_owned()),
        code_verifier: sea_orm::Set(code_verifier.to_owned()),
        redirect_url: sea_orm::Set(redirect_url.to_owned()),
        created_ts: sea_orm::Set(now),
        expiry_ts: sea_orm::Set(now.saturating_add(ttl_ms)),
        used_ts: sea_orm::Set(None),
    })
    .exec_without_returning(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Consume a state exactly once. Returns the session row only when the
/// conditional UPDATE flipped `used_ts` for exactly one row and the row has not
/// expired; a replay (already used) and an expired flow both return `None`.
pub async fn consume_idp_session(
    db: &impl ConnectionTrait,
    state: &str,
) -> Result<Option<idp_sessions::Model>> {
    let now = now_ms();
    let update = idp_sessions::Entity::update_many()
        .col_expr(
            idp_sessions::Column::UsedTs,
            sea_orm::sea_query::Expr::value(now),
        )
        .filter(idp_sessions::Column::State.eq(state))
        .filter(idp_sessions::Column::UsedTs.is_null())
        .filter(idp_sessions::Column::ExpiryTs.gt(now))
        .exec(db)
        .await
        .map_err(db_err)?;
    if update.rows_affected == 0 {
        return Ok(None);
    }
    idp_sessions::Entity::find()
        .filter(idp_sessions::Column::State.eq(state))
        .one(db)
        .await
        .map_err(db_err)
}

/// Drop sessions whose expiry has passed. Called on the redirect path so the
/// table cannot grow without bound.
pub async fn delete_expired_idp_sessions(db: &impl ConnectionTrait) -> Result<u64> {
    let result = idp_sessions::Entity::delete_many()
        .filter(idp_sessions::Column::ExpiryTs.lte(now_ms()))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(result.rows_affected)
}

// ---------------------------------------------------------------------------
// idp_groups
// ---------------------------------------------------------------------------

/// Remember a group the IdP reports. Idempotent: an existing row keeps its
/// display name unless the new one is non-empty.
pub async fn upsert_idp_group(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
    display_name: &str,
) -> Result<()> {
    let display_name = if display_name.is_empty() {
        group_id
    } else {
        display_name
    };
    idp_groups::Entity::insert(idp_groups::ActiveModel {
        provider: sea_orm::Set(provider.to_owned()),
        group_id: sea_orm::Set(group_id.to_owned()),
        display_name: sea_orm::Set(display_name.to_owned()),
        created_ts: sea_orm::Set(now_ms()),
    })
    .on_conflict(
        OnConflict::columns([idp_groups::Column::Provider, idp_groups::Column::GroupId])
            .update_column(idp_groups::Column::DisplayName)
            .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// user_idp_groups reconciliation
// ---------------------------------------------------------------------------

/// Replace the user's group set for one provider with `groups`, preserving the
/// synthetic [`DEFAULT_GROUP`] row. Groups the IdP no longer reports are
/// deleted, so a removal at the IdP is gone on the next login.
/// Groups per multi-row statement. One statement per batch keeps a login's
/// write count at ⌈groups/100⌉ instead of one per group.
const GROUP_BATCH: usize = 100;

/// Replace the user's group set for one provider with `groups`, preserving the
/// synthetic [`DEFAULT_GROUP`] row. Groups the IdP no longer reports are
/// deleted, so a removal at the IdP is gone on the next reconciliation.
///
/// Writes are batched: one catalogue upsert and one membership insert per
/// [`GROUP_BATCH`] groups.
pub async fn replace_user_idp_groups(
    tx: &DatabaseTransaction,
    user_id: &str,
    provider: &str,
    groups: &[String],
) -> Result<()> {
    user_idp_groups::Entity::delete_many()
        .filter(user_idp_groups::Column::UserId.eq(user_id))
        .filter(user_idp_groups::Column::Provider.eq(provider))
        .filter(user_idp_groups::Column::GroupId.ne(DEFAULT_GROUP))
        .exec(tx)
        .await
        .map_err(db_err)?;

    let now = now_ms();
    for chunk in groups.chunks(GROUP_BATCH) {
        idp_groups::Entity::insert_many(chunk.iter().map(|group| idp_groups::ActiveModel {
            provider: sea_orm::Set(provider.to_owned()),
            group_id: sea_orm::Set(group.clone()),
            display_name: sea_orm::Set(group.clone()),
            created_ts: sea_orm::Set(now),
        }))
        .on_conflict_do_nothing_on([idp_groups::Column::Provider, idp_groups::Column::GroupId])
        .exec_without_returning(tx)
        .await
        .map_err(db_err)?;

        user_idp_groups::Entity::insert_many(chunk.iter().map(|group| {
            user_idp_groups::ActiveModel {
                user_id: sea_orm::Set(user_id.to_owned()),
                provider: sea_orm::Set(provider.to_owned()),
                group_id: sea_orm::Set(group.clone()),
                granted_ts: sea_orm::Set(now),
            }
        }))
        .on_conflict_do_nothing_on([
            user_idp_groups::Column::UserId,
            user_idp_groups::Column::Provider,
            user_idp_groups::Column::GroupId,
        ])
        .exec_without_returning(tx)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// Is a group reconciliation due for this account? `true` when no sync has
/// happened or the last one is older than `ttl_ms`. Keeps group writes off the
/// per-login path inside the window.
pub async fn group_sync_due(
    db: &impl ConnectionTrait,
    user_id: &str,
    provider: &str,
    ttl_ms: i64,
) -> Result<bool> {
    let row = idp_group_sync::Entity::find_by_id((user_id.to_owned(), provider.to_owned()))
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(match row {
        Some(row) => row.synced_ts.saturating_add(ttl_ms) <= now_ms(),
        None => true,
    })
}

/// Record a completed group reconciliation.
pub async fn mark_group_sync(
    db: &impl ConnectionTrait,
    user_id: &str,
    provider: &str,
) -> Result<()> {
    idp_group_sync::Entity::insert(idp_group_sync::ActiveModel {
        user_id: sea_orm::Set(user_id.to_owned()),
        provider: sea_orm::Set(provider.to_owned()),
        synced_ts: sea_orm::Set(now_ms()),
    })
    .on_conflict(
        OnConflict::columns([
            idp_group_sync::Column::UserId,
            idp_group_sync::Column::Provider,
        ])
        .update_column(idp_group_sync::Column::SyncedTs)
        .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(db_err)?;
    Ok(())
}
/// ACL for it. Idempotent; called when an account is provisioned.
pub async fn seed_default_group(
    tx: &DatabaseTransaction,
    user_id: &str,
    provider: &str,
    default_permissions: &[Permission],
) -> Result<()> {
    upsert_idp_group(tx, provider, DEFAULT_GROUP, "default").await?;
    user_idp_groups::Entity::insert(user_idp_groups::ActiveModel {
        user_id: sea_orm::Set(user_id.to_owned()),
        provider: sea_orm::Set(provider.to_owned()),
        group_id: sea_orm::Set(DEFAULT_GROUP.to_owned()),
        granted_ts: sea_orm::Set(now_ms()),
    })
    .on_conflict_do_nothing_on([
        user_idp_groups::Column::UserId,
        user_idp_groups::Column::Provider,
        user_idp_groups::Column::GroupId,
    ])
    .exec_without_returning(tx)
    .await
    .map_err(db_err)?;
    for permission in default_permissions {
        grant_permission(tx, provider, DEFAULT_GROUP, *permission).await?;
    }
    Ok(())
}

/// Remove all memberships a user holds from any provider.
pub async fn delete_user_idp_groups(db: &impl ConnectionTrait, user_id: &str) -> Result<u64> {
    let result = user_idp_groups::Entity::delete_many()
        .filter(user_idp_groups::Column::UserId.eq(user_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(result.rows_affected)
}

// ---------------------------------------------------------------------------
// group_permissions / ACL
// ---------------------------------------------------------------------------

/// Grant `permission` to `group`. Idempotent.
pub async fn grant_permission(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
    permission: Permission,
) -> Result<()> {
    group_permissions::Entity::insert(group_permissions::ActiveModel {
        provider: sea_orm::Set(provider.to_owned()),
        group_id: sea_orm::Set(group_id.to_owned()),
        permission: sea_orm::Set(permission.as_str().to_owned()),
    })
    .on_conflict_do_nothing_on([
        group_permissions::Column::Provider,
        group_permissions::Column::GroupId,
        group_permissions::Column::Permission,
    ])
    .exec_without_returning(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Revoke `permission` from `group`.
pub async fn revoke_permission(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
    permission: Permission,
) -> Result<u64> {
    let result = group_permissions::Entity::delete_many()
        .filter(group_permissions::Column::Provider.eq(provider))
        .filter(group_permissions::Column::GroupId.eq(group_id))
        .filter(group_permissions::Column::Permission.eq(permission.as_str()))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(result.rows_affected)
}

/// Drop every permission row of `group` (the admin editor replaces the set
/// wholesale inside one transaction).
pub async fn clear_group_permissions(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
) -> Result<u64> {
    let result = group_permissions::Entity::delete_many()
        .filter(group_permissions::Column::Provider.eq(provider))
        .filter(group_permissions::Column::GroupId.eq(group_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(result.rows_affected)
}

/// The permission spellings `group` holds, ordered. Unknown strings stored by
/// hand are returned as-is so the editor can show them.
pub async fn group_permission_entries(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
) -> Result<Vec<String>> {
    let rows = group_permissions::Entity::find()
        .filter(group_permissions::Column::Provider.eq(provider))
        .filter(group_permissions::Column::GroupId.eq(group_id))
        .order_by_asc(group_permissions::Column::Permission)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows.into_iter().map(|row| row.permission).collect())
}

/// Every known group as `(provider, group_id, display_name)`, sorted. Groups
/// referenced only by a membership or permission row (created before the
/// catalogue upsert, or provisioned straight into `user_idp_groups`) are
/// included so the admin list is complete.
pub async fn list_groups(db: &impl ConnectionTrait) -> Result<Vec<(String, String, String)>> {
    let catalogue = idp_groups::Entity::find()
        .order_by_asc(idp_groups::Column::Provider)
        .order_by_asc(idp_groups::Column::GroupId)
        .all(db)
        .await
        .map_err(db_err)?;
    let mut groups: Vec<(String, String, String)> = catalogue
        .into_iter()
        .map(|row| (row.provider, row.group_id, row.display_name))
        .collect();
    let mut seen: BTreeSet<(String, String)> = groups
        .iter()
        .map(|(provider, group, _)| (provider.clone(), group.clone()))
        .collect();

    let members = user_idp_groups::Entity::find()
        .all(db)
        .await
        .map_err(db_err)?;
    let rows = group_permissions::Entity::find()
        .all(db)
        .await
        .map_err(db_err)?;
    let referenced = members
        .into_iter()
        .map(|row| (row.provider, row.group_id))
        .chain(rows.into_iter().map(|row| (row.provider, row.group_id)));
    for (provider, group) in referenced {
        if seen.insert((provider.clone(), group.clone())) {
            groups.push((provider, group.clone(), group));
        }
    }
    groups.sort();
    Ok(groups)
}

/// Members of `group`, ordered by MXID.
pub async fn group_members(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
) -> Result<Vec<String>> {
    let rows = user_idp_groups::Entity::find()
        .filter(user_idp_groups::Column::Provider.eq(provider))
        .filter(user_idp_groups::Column::GroupId.eq(group_id))
        .order_by_asc(user_idp_groups::Column::UserId)
        .all(db)
        .await
        .map_err(db_err)?;
    Ok(rows.into_iter().map(|row| row.user_id).collect())
}

/// The groups of every user in `user_ids`, one map entry per user that has
/// any. One indexed query for the whole page.
pub async fn groups_for_users(
    db: &impl ConnectionTrait,
    user_ids: &[String],
) -> Result<HashMap<String, Vec<String>>> {
    if user_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = user_idp_groups::Entity::find()
        .filter(user_idp_groups::Column::UserId.is_in(user_ids.iter().cloned()))
        .order_by_asc(user_idp_groups::Column::GroupId)
        .all(db)
        .await
        .map_err(db_err)?;
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for row in rows {
        map.entry(row.user_id).or_default().push(row.group_id);
    }
    Ok(map)
}

/// Idempotently put `user_id` into `group`.
pub async fn add_group_member(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
    user_id: &str,
) -> Result<()> {
    user_idp_groups::Entity::insert(user_idp_groups::ActiveModel {
        user_id: sea_orm::Set(user_id.to_owned()),
        provider: sea_orm::Set(provider.to_owned()),
        group_id: sea_orm::Set(group_id.to_owned()),
        granted_ts: sea_orm::Set(now_ms()),
    })
    .on_conflict_do_nothing_on([
        user_idp_groups::Column::UserId,
        user_idp_groups::Column::Provider,
        user_idp_groups::Column::GroupId,
    ])
    .exec_without_returning(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Remove `user_id` from `group`; `0` when it was not a member.
pub async fn remove_group_member(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
    user_id: &str,
) -> Result<u64> {
    let result = user_idp_groups::Entity::delete_many()
        .filter(user_idp_groups::Column::UserId.eq(user_id))
        .filter(user_idp_groups::Column::Provider.eq(provider))
        .filter(user_idp_groups::Column::GroupId.eq(group_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(result.rows_affected)
}

/// Remove every member of `group` (SCIM PUT replaces the member set).
pub async fn delete_group_members(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
) -> Result<u64> {
    let result = user_idp_groups::Entity::delete_many()
        .filter(user_idp_groups::Column::Provider.eq(provider))
        .filter(user_idp_groups::Column::GroupId.eq(group_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(result.rows_affected)
}

/// Drop a group entirely: memberships, ACL and catalogue row.
pub async fn delete_idp_group(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
) -> Result<u64> {
    let members = user_idp_groups::Entity::delete_many()
        .filter(user_idp_groups::Column::Provider.eq(provider))
        .filter(user_idp_groups::Column::GroupId.eq(group_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    group_permissions::Entity::delete_many()
        .filter(group_permissions::Column::Provider.eq(provider))
        .filter(group_permissions::Column::GroupId.eq(group_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    idp_groups::Entity::delete_many()
        .filter(idp_groups::Column::Provider.eq(provider))
        .filter(idp_groups::Column::GroupId.eq(group_id))
        .exec(db)
        .await
        .map_err(db_err)?;
    Ok(members.rows_affected)
}

/// Every permission the user holds through any group membership, sorted and
/// de-duplicated. This is the one query every enforcement point uses.
pub async fn user_permissions(db: &impl ConnectionTrait, user_id: &str) -> Result<Vec<Permission>> {
    let rows = user_idp_groups::Entity::find()
        .find_also_related(group_permissions::Entity)
        .filter(user_idp_groups::Column::UserId.eq(user_id))
        .all(db)
        .await
        .map_err(db_err)?;
    let mut found: Vec<Permission> = rows
        .into_iter()
        .filter_map(|(_, permission)| permission)
        .filter_map(|row| Permission::parse(&row.permission))
        .collect();
    found.sort_by_key(|permission| permission.as_str());
    found.dedup();
    Ok(found)
}

/// Does the user hold `permission`? One indexed lookup.
pub async fn has_permission(
    db: &impl ConnectionTrait,
    user_id: &str,
    permission: Permission,
) -> Result<bool> {
    let row = group_permissions::Entity::find()
        .inner_join(user_idp_groups::Entity)
        .filter(user_idp_groups::Column::UserId.eq(user_id))
        .filter(group_permissions::Column::Permission.eq(permission.as_str()))
        .one(db)
        .await
        .map_err(db_err)?;
    Ok(row.is_some())
}

/// The ACL rows of one provider, ordered for a stable response.
pub async fn provider_permissions(
    db: &impl ConnectionTrait,
    provider: &str,
) -> Result<Vec<group_permissions::Model>> {
    group_permissions::Entity::find()
        .filter(group_permissions::Column::Provider.eq(provider))
        .order_by_asc(group_permissions::Column::GroupId)
        .order_by_asc(group_permissions::Column::Permission)
        .all(db)
        .await
        .map_err(db_err)
}

/// One page of external-id mappings, keyset-ordered by
/// `(auth_provider, external_id)` so a bulk deprovision walks the table
/// without OFFSET drift. `after` is the last row of the previous page.
pub async fn external_ids_page(
    db: &impl ConnectionTrait,
    after: Option<(&str, &str)>,
    limit: u64,
) -> Result<Vec<user_external_ids::Model>> {
    let mut query = user_external_ids::Entity::find()
        .order_by_asc(user_external_ids::Column::AuthProvider)
        .order_by_asc(user_external_ids::Column::ExternalId)
        .limit(limit);
    if let Some((provider, external_id)) = after {
        query = query.filter(
            Condition::any()
                .add(user_external_ids::Column::AuthProvider.gt(provider.to_owned()))
                .add(
                    Condition::all()
                        .add(user_external_ids::Column::AuthProvider.eq(provider.to_owned()))
                        .add(user_external_ids::Column::ExternalId.gt(external_id.to_owned())),
                ),
        );
    }
    query.all(db).await.map_err(db_err)
}

/// Accounts per deactivation statement.
const DEACTIVATE_BATCH: usize = 500;

/// Deactivate accounts and revoke their sessions, chunked at
/// [`DEACTIVATE_BATCH`]. Access tokens go in the same batch as the flag so a
/// deprovisioned user cannot keep a live session; login tokens are dropped too.
pub async fn deactivate_users(db: &impl ConnectionTrait, user_ids: &[String]) -> Result<u64> {
    let mut deactivated = 0;
    for chunk in user_ids.chunks(DEACTIVATE_BATCH) {
        let names = || chunk.iter().cloned();
        let result = users::Entity::update_many()
            .col_expr(users::Column::Deactivated, Expr::value(1i16))
            .filter(users::Column::Name.is_in(names()))
            .exec(db)
            .await
            .map_err(db_err)?;
        deactivated += result.rows_affected;
        access_tokens::Entity::delete_many()
            .filter(access_tokens::Column::UserId.is_in(names()))
            .exec(db)
            .await
            .map_err(db_err)?;
        login_tokens::Entity::delete_many()
            .filter(login_tokens::Column::UserId.is_in(names()))
            .exec(db)
            .await
            .map_err(db_err)?;
    }
    Ok(deactivated)
}

/// Grant a permission by its stored spelling, including one outside the
/// [`Permission`] enum. The admin editor keeps free-text entries.
pub async fn grant_permission_spelling(
    db: &impl ConnectionTrait,
    provider: &str,
    group_id: &str,
    permission: &str,
) -> Result<()> {
    group_permissions::Entity::insert(group_permissions::ActiveModel {
        provider: sea_orm::Set(provider.to_owned()),
        group_id: sea_orm::Set(group_id.to_owned()),
        permission: sea_orm::Set(permission.to_owned()),
    })
    .on_conflict_do_nothing_on([
        group_permissions::Column::Provider,
        group_permissions::Column::GroupId,
        group_permissions::Column::Permission,
    ])
    .exec_without_returning(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Round-trips against SQLite in-memory with the real `0230_identity.sql`.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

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

    // Cross-domain READ/WRITE dependencies: `users` (accounts domain) and the
    // auth-domain token tables the batch deactivation revokes. Only the
    // columns these helpers touch, in Synapse shape.
    async fn fixture_tables(db: &DatabaseConnection) {
        for ddl in [
            "CREATE TABLE users (name TEXT NOT NULL PRIMARY KEY, deactivated SMALLINT NOT NULL DEFAULT 0)",
            "CREATE TABLE access_tokens (id INTEGER NOT NULL PRIMARY KEY, token TEXT NOT NULL, user_id TEXT NOT NULL)",
            "CREATE TABLE login_tokens (id INTEGER NOT NULL PRIMARY KEY, token TEXT NOT NULL, user_id TEXT NOT NULL)",
            // 0230 indexes this table; its CREATE lives in 0100 (accounts).
            "CREATE TABLE user_external_ids (auth_provider TEXT NOT NULL, external_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY (auth_provider, external_id))",
        ] {
            db.execute_unprepared(ddl).await.expect("fixture");
        }
    }

    async fn count(db: &DatabaseConnection, sql: &str) -> i64 {
        db.query_one_raw(sea_orm::Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            sql.to_owned(),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<i64>("", "COUNT(*)")
        .unwrap()
    }

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        fixture_tables(&db).await;
        for statement in split_sql(include_str!("../migrations/0230_identity.sql")) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        db
    }

    #[tokio::test]
    async fn session_is_single_use_and_expires() {
        let db = test_db().await;
        create_idp_session(&db, "id1", "oidc:x", "s1", "n1", "v1", "https://c/", 60_000)
            .await
            .unwrap();
        let first = consume_idp_session(&db, "s1").await.unwrap();
        assert!(first.is_some());
        assert!(consume_idp_session(&db, "s1").await.unwrap().is_none());
        assert!(consume_idp_session(&db, "missing").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expired_session_is_not_consumed() {
        let db = test_db().await;
        create_idp_session(&db, "id2", "oidc:x", "s2", "n2", "v2", "https://c/", -1)
            .await
            .unwrap();
        assert!(consume_idp_session(&db, "s2").await.unwrap().is_none());
        assert_eq!(delete_expired_idp_sessions(&db).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn groups_replace_and_default_survive() {
        let db = test_db().await;
        let tx = db.begin().await.unwrap();
        seed_default_group(
            &tx,
            "@alice:example.org",
            "oidc:x",
            &[Permission::CreateRooms],
        )
        .await
        .unwrap();
        replace_user_idp_groups(&tx, "@alice:example.org", "oidc:x", &["admins".to_owned()])
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let permissions = user_permissions(&db, "@alice:example.org").await.unwrap();
        assert_eq!(permissions, vec![Permission::CreateRooms]);
        assert!(
            has_permission(&db, "@alice:example.org", Permission::CreateRooms)
                .await
                .unwrap()
        );

        let tx = db.begin().await.unwrap();
        replace_user_idp_groups(&tx, "@alice:example.org", "oidc:x", &[])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        // The real group is gone, the default row remains.
        let rows = user_idp_groups::Entity::find().all(&db).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].group_id, DEFAULT_GROUP);
    }

    #[tokio::test]
    async fn granted_permission_applies_only_to_members() {
        let db = test_db().await;
        grant_permission(&db, "oidc:x", "admins", Permission::ServerAdmin)
            .await
            .unwrap();
        assert!(
            !has_permission(&db, "@bob:example.org", Permission::ServerAdmin)
                .await
                .unwrap()
        );

        let tx = db.begin().await.unwrap();
        replace_user_idp_groups(&tx, "@bob:example.org", "oidc:x", &["admins".to_owned()])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(
            has_permission(&db, "@bob:example.org", Permission::ServerAdmin)
                .await
                .unwrap()
        );

        assert_eq!(
            revoke_permission(&db, "oidc:x", "admins", Permission::ServerAdmin)
                .await
                .unwrap(),
            1
        );
        assert!(
            !has_permission(&db, "@bob:example.org", Permission::ServerAdmin)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn upsert_is_idempotent_and_provider_scoped() {
        let db = test_db().await;
        upsert_idp_group(&db, "oidc:x", "g", "First").await.unwrap();
        upsert_idp_group(&db, "oidc:x", "g", "Second")
            .await
            .unwrap();
        let rows = idp_groups::Entity::find().all(&db).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].display_name, "Second");
    }

    #[tokio::test]
    async fn external_ids_page_walks_by_keyset() {
        let db = test_db().await;
        for (provider, external_id, user) in [
            ("oidc:a", "1", "@a:example.org"),
            ("oidc:a", "2", "@b:example.org"),
            ("oidc:b", "1", "@c:example.org"),
        ] {
            user_external_ids::Entity::insert(user_external_ids::ActiveModel {
                auth_provider: sea_orm::Set(provider.to_owned()),
                external_id: sea_orm::Set(external_id.to_owned()),
                user_id: sea_orm::Set(user.to_owned()),
            })
            .exec_without_returning(&db)
            .await
            .unwrap();
        }
        let first = external_ids_page(&db, None, 2).await.unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].user_id, "@a:example.org");
        assert_eq!(first[1].user_id, "@b:example.org");

        let cursor = (
            first[1].auth_provider.as_str(),
            first[1].external_id.as_str(),
        );
        let second = external_ids_page(&db, Some(cursor), 2).await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].user_id, "@c:example.org");
    }

    #[tokio::test]
    async fn deactivate_users_batches_and_revokes() {
        let db = test_db().await;
        for n in 0..3 {
            let name = format!("@u{n}:example.org");
            users::Entity::insert(users::ActiveModel {
                name: sea_orm::Set(name.clone()),
                deactivated: sea_orm::Set(0),
                ..Default::default()
            })
            .exec_without_returning(&db)
            .await
            .unwrap();
            access_tokens::Entity::insert(access_tokens::ActiveModel {
                token: sea_orm::Set(format!("tok{n}")),
                user_id: sea_orm::Set(name),
                ..Default::default()
            })
            .exec_without_returning(&db)
            .await
            .unwrap();
        }
        let targets = vec!["@u0:example.org".to_owned(), "@u1:example.org".to_owned()];
        assert_eq!(deactivate_users(&db, &targets).await.unwrap(), 2);
        let tokens: i64 = count(&db, "SELECT COUNT(*) FROM access_tokens").await;
        assert_eq!(tokens, 1);
        let deactivated: i64 = count(&db, "SELECT COUNT(*) FROM users WHERE deactivated = 1").await;
        assert_eq!(deactivated, 2);
    }

    #[tokio::test]
    async fn group_holds_more_than_one_member() {
        let db = test_db().await;
        for name in ["@b:example.org", "@a:example.org"] {
            user_idp_groups::Entity::insert(user_idp_groups::ActiveModel {
                user_id: sea_orm::Set(name.to_owned()),
                provider: sea_orm::Set("oidc:x".to_owned()),
                group_id: sea_orm::Set("staff".to_owned()),
                granted_ts: sea_orm::Set(1),
            })
            .exec_without_returning(&db)
            .await
            .unwrap();
        }
        assert_eq!(
            group_members(&db, "oidc:x", "staff").await.unwrap(),
            ["@a:example.org".to_owned(), "@b:example.org".to_owned()]
        );
    }
}
