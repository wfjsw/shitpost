//! Repository free functions for the `directory` domain.
//!
//! Tables: `user_directory`, `user_directory_search`, `users_in_public_rooms`,
//! `users_who_share_private_rooms`, `appservice_room_list` (see
//! `migrations/1400_directory.sql`). Two functions write the `rooms` table's
//! `is_public` column (Synapse `RoomWorkerStore.set_room_is_public` lives
//! beside the room directory code; the design assigns it to this domain).
//!
//! Synapse sources ported here:
//! * `storage/databases/main/user_directory.py`
//!   (`UserDirectoryStore` / `UserDirectoryBackgroundUpdateStore`)
//! * `storage/databases/main/room.py` (`set_room_is_public`,
//!   `set_room_is_public_appservice`, `get_public_room_ids`,
//!   `count_public_rooms`, `get_largest_public_rooms`)
//!
//! Shapes: free functions, no `&self`, no state. `&impl ConnectionTrait`
//! accepts both `&DatabaseConnection` and `&DatabaseTransaction` — multi-
//! statement writes are atomic when the caller passes an open transaction
//! (Synapse wraps the same statements in one `runInteraction`). Nothing here
//! allocates ids from process memory; nothing is cached.

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{
    appservice_room_list, user_directory, user_directory_search, users_in_public_rooms,
    users_who_share_private_rooms,
};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, IntoActiveModel, QueryFilter, Statement,
    Value,
};
use shitpost_core::types::{ProfileInfo, PublicRoomsFilter, SearchResult, ThirdPartyInstanceID};
use std::collections::HashSet;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// One `/publicRooms` listing row. Synapse `LargestRoomStats`
/// (`storage/databases/main/room.py`) — the CS response builder
/// (`RoomListHandler.build_room_entry`) reads every field below, so the row
/// carries them all rather than only `room_id`/`joined_members`.
///
/// `state_events` is not selected by Synapse's listing query and is set to 0
/// there too (`get_largest_public_rooms`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargestRoomStats {
    pub room_id: String,
    pub name: Option<String>,
    pub canonical_alias: Option<String>,
    pub joined_members: i32,
    pub join_rules: Option<String>,
    pub guest_access: Option<String>,
    pub history_visibility: Option<String>,
    pub state_events: i32,
    pub avatar: Option<String>,
    pub topic: Option<String>,
    pub room_type: Option<String>,
}

/// Search knobs Synapse reads from `homeserver.yaml`
/// (`user_directory_search_all_users`, `user_directory_exclude_remote_users`,
/// `user_directory_search_prefer_local_users`, `server_name`). The design's
/// fixed `search_user_dir` signature has no room for them; [`search_user_dir`]
/// delegates here with the defaults, and handlers that honour the config call
/// [`search_user_dir_with_opts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchUserDirOpts {
    /// Synapse `user_directory_search_all_users` (default false): when true the
    /// public/private share visibility filter is skipped and only the searcher
    /// is excluded.
    pub search_all_users: bool,
    /// Synapse `user_directory_exclude_remote_users` (default false): when
    /// true, drop remote users (the `users` table only holds local users, so
    /// the join becomes an inner join).
    pub exclude_remote_users: bool,
    /// Synapse `user_directory_search_prefer_local_users` (default false):
    /// rank users on `server_name` above others.
    pub prefer_local_users: bool,
    /// Local server name, for `prefer_local_users`.
    pub server_name: String,
}

// ---------------------------------------------------------------------------
// Search text helpers (Synapse `_filter_text_for_index`, `_parse_query_*`)
// ---------------------------------------------------------------------------

/// Synapse `_filter_text_for_index`: lowercase, then NFKC-normalise.
///
/// NFKC is omitted here (no `unicode-normalization` dependency in this crate);
/// `str::to_lowercase` already covers the case-insensitivity requirement
/// Synapse documents as load-bearing.
fn filter_text_for_index(text: &str) -> String {
    text.to_lowercase()
}

/// Split text into alphanumeric tokens. Index and query share this tokenizer,
/// so a token-prefix match on the tokenised `value` column behaves like an FTS
/// index: `alice:example.com` yields `alice`, `example`, `com`, and a search
/// for `example` matches it.
fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The searchable string stored in `user_directory_search.value`:
/// lowercased tokens of the user id (localpart + domain) plus the filtered
/// display name, space-joined.
///
/// Synapse's SQLite path stores `f"{user_id} {filtered_display_name}"` and
/// relies on fts4 tokenisation; PostgreSQL builds a weighted tsvector
/// (localpart A, display name B, domain D). The portable column holds the
/// tokens directly — see `migrations/1400_directory.sql`.
fn searchable_value(user_id: &str, display_name: Option<&str>) -> String {
    let mut tokens = tokenize(&user_id.to_lowercase());
    if let Some(name) = display_name {
        tokens.extend(tokenize(&filter_text_for_index(name)));
    }
    tokens.join(" ")
}

/// Query words for a search term: the same tokenizer used at index time.
/// Synapse additionally glues `-._` between ICU word pieces
/// (`_parse_words_with_icu`) so its FTS dialects tokenize query and index
/// alike; here both sides share one tokenizer, so no gluing is needed.
fn parse_search_words(search_term: &str) -> Vec<String> {
    tokenize(&filter_text_for_index(search_term))
}

// ---------------------------------------------------------------------------
// SQL plumbing
// ---------------------------------------------------------------------------

/// Build a [`Statement`], rewriting `?` placeholders to `$n` on PostgreSQL.
///
/// Every raw query in this module writes `?` and binds positionally; the
/// helper keeps the SQL text backend-neutral. The SQL strings never contain a
/// literal `?` (LIKE patterns are bound, not inlined).
fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    let backend = db.get_database_backend();
    if backend == sea_orm::DbBackend::Postgres {
        let mut out = String::with_capacity(sql.len() + values.len() * 2);
        for (i, part) in sql.split('?').enumerate() {
            if i > 0 {
                out.push('$');
                out.push_str(&i.to_string());
            }
            out.push_str(part);
        }
        crate::repo::sql_stmt(backend, out, values)
    } else {
        crate::repo::sql_stmt(backend, sql.to_owned(), values)
    }
}

/// The published-room set for a third-party network selection.
///
/// Synapse `count_public_rooms` / `get_largest_public_rooms`:
/// * `None` — `include_all_networks`: `rooms.is_public UNION appservice_room_list`
/// * `Some((appservice_id, _))` with empty `appservice_id` — the main list
///   only (`rooms.is_public`); this is Synapse's `ThirdPartyInstanceID(None, None)`
///   default for the CS API
/// * `Some((appservice_id, network_id))` — that appservice's list only
fn published_sql(network_tuple: &Option<ThirdPartyInstanceID>) -> (String, Vec<Value>) {
    match network_tuple {
        None => (
            "SELECT room_id FROM rooms WHERE is_public \
             UNION SELECT room_id FROM appservice_room_list"
                .to_owned(),
            Vec::new(),
        ),
        Some((appservice_id, _)) if appservice_id.is_empty() => (
            "SELECT room_id FROM rooms WHERE is_public".to_owned(),
            Vec::new(),
        ),
        Some((appservice_id, network_id)) => (
            "SELECT room_id FROM appservice_room_list \
             WHERE appservice_id = ? AND network_id = ?"
                .to_owned(),
            vec![
                Value::from(appservice_id.clone()),
                Value::from(network_id.clone()),
            ],
        ),
    }
}

/// Synapse `_construct_room_type_where_clause` over `room_stats_state`:
/// `room_types` ORs `room_type IS NULL` (the empty-string stand-in for
/// Synapse's `None` element — the shared `PublicRoomsFilter` holds `Vec<String>`
/// and cannot carry nulls) with an `IN` list; `not_room_types` is the matching
/// exclusion (extension over Synapse's two-field filter dict, kept because the
/// shared type has the field).
fn room_type_clause(search_filter: Option<&PublicRoomsFilter>) -> (String, Vec<Value>) {
    let mut sql = String::new();
    let mut args = Vec::new();

    if let Some(filter) = search_filter {
        if let Some(types) = &filter.room_types
            && !types.is_empty()
        {
            let mut parts = Vec::new();
            let mut in_list = Vec::new();
            for ty in types {
                if ty.is_empty() {
                    parts.push("s.room_type IS NULL".to_owned());
                } else {
                    in_list.push(ty.clone());
                }
            }
            if !in_list.is_empty() {
                let holes = vec!["?"; in_list.len()].join(", ");
                parts.push(format!("s.room_type IN ({holes})"));
                args.extend(in_list.into_iter().map(Value::from));
            }
            sql.push_str(&format!(" AND ({})", parts.join(" OR ")));
        }
        if let Some(types) = &filter.not_room_types
            && !types.is_empty()
        {
            let mut parts = Vec::new();
            let mut in_list = Vec::new();
            for ty in types {
                if ty.is_empty() {
                    parts.push("s.room_type IS NOT NULL".to_owned());
                } else {
                    in_list.push(ty.clone());
                }
            }
            if !in_list.is_empty() {
                let holes = vec!["?"; in_list.len()].join(", ");
                // NULL NOT IN (...) is unknown; keep untyped rooms unless
                // they were explicitly excluded above.
                parts.push(format!(
                    "(s.room_type IS NULL OR s.room_type NOT IN ({holes}))"
                ));
                args.extend(in_list.into_iter().map(Value::from));
            }
            sql.push_str(&format!(" AND ({})", parts.join(" AND ")));
        }
    }

    (sql, args)
}

// ---------------------------------------------------------------------------
// user_directory / user_directory_search profiles
// ---------------------------------------------------------------------------

/// Synapse `UserDirectoryStore._get_user_in_directory`: `(display_name,
/// avatar_url)` for a directory row, `None` if the user is unknown.
pub async fn get_user_in_directory(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<(Option<String>, Option<String>)>, DbErr> {
    let row = user_directory::Entity::find_by_id(user_id.to_owned())
        .one(db)
        .await?;
    Ok(row.map(|model| (model.display_name, model.avatar_url)))
}

/// Synapse `update_profile_in_user_dir` → `_update_profiles_in_user_dir_txn`
/// for a single profile: upsert `user_directory (display_name, avatar_url)` on
/// `user_id` and rebuild the `user_directory_search` row. `room_id` is never
/// written (Synapse no longer maintains it). Re-inserting a row is not a
/// no-op: the profile columns and the search index are replaced.
///
/// Federation note: Synapse's txn also clears `user_directory_stale_remote_users`
/// for remote users; that table is out of scope (federation).
pub async fn update_profile_in_user_dir(
    db: &impl ConnectionTrait,
    user_id: &str,
    display_name: Option<&str>,
    avatar_url: Option<&str>,
) -> Result<(), DbErr> {
    update_profiles_in_user_dir(
        db,
        [(
            user_id.to_owned(),
            display_name.map(str::to_owned),
            avatar_url.map(str::to_owned),
        )],
    )
    .await
}

/// Batched [`update_profile_in_user_dir`]. Synapse
/// `_update_profiles_in_user_dir_txn(profiles)` — the background populate path
/// feeds it up to `SHARE_PRIVATE_WORKING_SET` rows at a time. An empty
/// iterator is a no-op (Synapse `simple_upsert_many_txn`).
pub async fn update_profiles_in_user_dir(
    db: &impl ConnectionTrait,
    profiles: impl IntoIterator<Item = (String, Option<String>, Option<String>)>,
) -> Result<(), DbErr> {
    let profiles: Vec<(String, Option<String>, Option<String>)> = profiles.into_iter().collect();
    if profiles.is_empty() {
        return Ok(());
    }

    let dir_rows = profiles
        .iter()
        .map(|(user_id, display_name, avatar_url)| {
            user_directory::Model {
                user_id: user_id.clone(),
                room_id: None,
                display_name: display_name.clone(),
                avatar_url: avatar_url.clone(),
            }
            .into_active_model()
        })
        .collect::<Vec<_>>();
    user_directory::Entity::insert_many(dir_rows)
        .on_conflict(
            OnConflict::column(user_directory::Column::UserId)
                .update_columns([
                    user_directory::Column::DisplayName,
                    user_directory::Column::AvatarUrl,
                ])
                .to_owned(),
        )
        .exec(db)
        .await?;

    let search_rows = profiles
        .iter()
        .map(|(user_id, display_name, _)| {
            user_directory_search::Model {
                user_id: user_id.clone(),
                value: Some(searchable_value(user_id, display_name.as_deref())),
            }
            .into_active_model()
        })
        .collect::<Vec<_>>();
    user_directory_search::Entity::insert_many(search_rows)
        .on_conflict(
            OnConflict::column(user_directory_search::Column::UserId)
                .update_columns([user_directory_search::Column::Value])
                .to_owned(),
        )
        .exec(db)
        .await?;

    Ok(())
}

/// Synapse `remove_from_user_dir`: delete the user from `user_directory`,
/// `user_directory_search`, `users_in_public_rooms`, and **both** sides of
/// `users_who_share_private_rooms` (`user_id` and `other_user_id`). Called on
/// deactivation and when a user leaves every directory-visible room. Pass a
/// `&DatabaseTransaction` to make the five deletes atomic (Synapse runs them
/// in one `runInteraction` txn).
pub async fn remove_from_user_dir(db: &impl ConnectionTrait, user_id: &str) -> Result<(), DbErr> {
    user_directory::Entity::delete_many()
        .filter(user_directory::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    user_directory_search::Entity::delete_many()
        .filter(user_directory_search::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    users_in_public_rooms::Entity::delete_many()
        .filter(users_in_public_rooms::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    users_who_share_private_rooms::Entity::delete_many()
        .filter(users_who_share_private_rooms::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    users_who_share_private_rooms::Entity::delete_many()
        .filter(users_who_share_private_rooms::Column::OtherUserId.eq(user_id))
        .exec(db)
        .await?;
    Ok(())
}

/// Synapse `delete_all_from_user_dir`: wipe the directory (background rebuild).
/// `DELETE FROM` on every backend (Synapse uses `TRUNCATE` on PostgreSQL;
/// `DELETE` is the portable form and SQLite has no `TRUNCATE`).
pub async fn delete_all_from_user_dir(db: &impl ConnectionTrait) -> Result<(), DbErr> {
    user_directory::Entity::delete_many().exec(db).await?;
    user_directory_search::Entity::delete_many()
        .exec(db)
        .await?;
    users_in_public_rooms::Entity::delete_many()
        .exec(db)
        .await?;
    users_who_share_private_rooms::Entity::delete_many()
        .exec(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Share tables
// ---------------------------------------------------------------------------

/// `ON CONFLICT DO NOTHING` inserts report "nothing inserted" as
/// [`DbErr::RecordNotInserted`] when every row conflicted. Synapse's
/// `simple_upsert` with no value columns is a no-op on conflict, so that
/// outcome is success here.
fn ignore_not_inserted(result: Result<(), DbErr>) -> Result<(), DbErr> {
    match result {
        Err(DbErr::RecordNotInserted) => Ok(()),
        other => other,
    }
}

/// Synapse `add_users_who_share_private_room`: insert `(user_id, other_user_id,
/// room_id)` rows — the first element of each pair must be a local user. The
/// upsert is `ON CONFLICT DO NOTHING`: re-adding an existing triple is a
/// no-op (Synapse `simple_upsert_many` with no value columns).
pub async fn add_users_who_share_private_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_id_tuples: impl IntoIterator<Item = (String, String)>,
) -> Result<(), DbErr> {
    let rows: Vec<_> = user_id_tuples
        .into_iter()
        .map(|(user_id, other_user_id)| {
            users_who_share_private_rooms::Model {
                user_id,
                other_user_id,
                room_id: room_id.to_owned(),
            }
            .into_active_model()
        })
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    ignore_not_inserted(
        users_who_share_private_rooms::Entity::insert_many(rows)
            .on_conflict(
                OnConflict::columns([
                    users_who_share_private_rooms::Column::UserId,
                    users_who_share_private_rooms::Column::OtherUserId,
                    users_who_share_private_rooms::Column::RoomId,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec(db)
            .await
            .map(|_| ()),
    )?;
    Ok(())
}

/// Synapse `add_users_in_public_rooms`: insert `(user_id, room_id)` rows.
/// Re-adding is a no-op (`ON CONFLICT DO NOTHING`).
pub async fn add_users_in_public_rooms(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_ids: impl IntoIterator<Item = String>,
) -> Result<(), DbErr> {
    let rows: Vec<_> = user_ids
        .into_iter()
        .map(|user_id| {
            users_in_public_rooms::Model {
                user_id,
                room_id: room_id.to_owned(),
            }
            .into_active_model()
        })
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    ignore_not_inserted(
        users_in_public_rooms::Entity::insert_many(rows)
            .on_conflict(
                OnConflict::columns([
                    users_in_public_rooms::Column::UserId,
                    users_in_public_rooms::Column::RoomId,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec(db)
            .await
            .map(|_| ()),
    )?;
    Ok(())
}

/// Synapse `remove_user_who_share_room`: delete both `users_who_share_private_rooms`
/// directions for `(user_id, room_id)` and the `users_in_public_rooms` row.
pub async fn remove_user_who_share_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<(), DbErr> {
    users_who_share_private_rooms::Entity::delete_many()
        .filter(users_who_share_private_rooms::Column::UserId.eq(user_id))
        .filter(users_who_share_private_rooms::Column::RoomId.eq(room_id))
        .exec(db)
        .await?;
    users_who_share_private_rooms::Entity::delete_many()
        .filter(users_who_share_private_rooms::Column::OtherUserId.eq(user_id))
        .filter(users_who_share_private_rooms::Column::RoomId.eq(room_id))
        .exec(db)
        .await?;
    users_in_public_rooms::Entity::delete_many()
        .filter(users_in_public_rooms::Column::UserId.eq(user_id))
        .filter(users_in_public_rooms::Column::RoomId.eq(room_id))
        .exec(db)
        .await?;
    Ok(())
}

/// Synapse `get_users_in_dir_due_to_room`: user ids marked into the directory
/// because of this room — `users_in_public_rooms.user_id` for the room plus
/// `users_who_share_private_rooms.other_user_id` for the room.
///
/// Note the asymmetry Synapse has (and this port keeps): the private-share
/// query selects **only** `other_user_id`, not `user_id`. Design wording
/// agrees ("public members + private-share others").
pub async fn get_users_in_dir_due_to_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<HashSet<String>, DbErr> {
    let mut ids = HashSet::new();
    for row in users_in_public_rooms::Entity::find()
        .filter(users_in_public_rooms::Column::RoomId.eq(room_id))
        .all(db)
        .await?
    {
        ids.insert(row.user_id);
    }
    for row in users_who_share_private_rooms::Entity::find()
        .filter(users_who_share_private_rooms::Column::RoomId.eq(room_id))
        .all(db)
        .await?
    {
        ids.insert(row.other_user_id);
    }
    Ok(ids)
}

/// Synapse `get_user_dir_rooms_user_is_in`: rooms the user appears in via the
/// share tables (union of `users_who_share_private_rooms.room_id` and
/// `users_in_public_rooms.room_id` for `user_id`). Synapse returns an
/// unordered set; this orders by `room_id` for determinism.
pub async fn get_user_dir_rooms_user_is_in(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let mut rooms = HashSet::new();
    for row in users_who_share_private_rooms::Entity::find()
        .filter(users_who_share_private_rooms::Column::UserId.eq(user_id))
        .all(db)
        .await?
    {
        rooms.insert(row.room_id);
    }
    for row in users_in_public_rooms::Entity::find()
        .filter(users_in_public_rooms::Column::UserId.eq(user_id))
        .all(db)
        .await?
    {
        rooms.insert(row.room_id);
    }
    let mut rooms: Vec<String> = rooms.into_iter().collect();
    rooms.sort();
    Ok(rooms)
}

// ---------------------------------------------------------------------------
// Share-table maintenance (Synapse `handlers/user_directory.py` cuts)
// ---------------------------------------------------------------------------

/// Synapse `UserDirectoryStore.is_room_world_readable_or_publicly_joinable`:
/// the room is "public" for directory purposes when `m.room.join_rules` is
/// `public` **or** `m.room.history_visibility` is `world_readable`. This is
/// state-derived and independent of `rooms.is_public` (the published-room-list
/// flag) — Synapse `set_room_is_public` never touches the share tables.
pub async fn is_room_world_readable_or_publicly_joinable(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<bool, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT c.type, j.json FROM current_state_events AS c \
             INNER JOIN event_json AS j ON j.event_id = c.event_id \
             WHERE c.room_id = ? AND c.state_key = '' \
               AND c.type IN ('m.room.join_rules', 'm.room.history_visibility')",
            vec![room_id.into()],
        ))
        .await?;
    for row in rows {
        let event_type: String = row.try_get_by_index(0)?;
        let json: String = row.try_get_by_index(1)?;
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&json) else {
            continue;
        };
        let content = parsed.get("content").cloned().unwrap_or_default();
        let publicly_discoverable = match event_type.as_str() {
            "m.room.join_rules" => {
                content.get("join_rule").and_then(|v| v.as_str()) == Some("public")
            }
            "m.room.history_visibility" => {
                content.get("history_visibility").and_then(|v| v.as_str()) == Some("world_readable")
            }
            _ => false,
        };
        if publicly_discoverable {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Synapse `UserDirectoryStore.should_include_local_user_in_dir`: appservice
/// senders, appservice-namespace users, support users and deactivated users
/// stay out of the directory. Unknown users answer `false` (Synapse's
/// `StoreError` path on the deactivated lookup).
pub async fn should_include_local_user_in_dir(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<bool, DbErr> {
    let services = super::appservice::list_app_services(db).await?;
    for service in &services {
        if service.sender == user_id
            || super::appservice::is_interested_in_user_str(service, user_id)
        {
            return Ok(false);
        }
    }
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT deactivated, user_type FROM users WHERE name = ?",
            vec![user_id.into()],
        ))
        .await?;
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    let deactivated: i16 = row.try_get_by_index(0)?;
    if deactivated != 0 {
        return Ok(false);
    }
    let user_type: Option<String> = row.try_get_by_index(1)?;
    Ok(user_type.as_deref() != Some("support"))
}

/// Synapse `UserDirectoryHandler._track_user_joined_room`: a join into a
/// world-readable / publicly-joinable room puts the user in
/// `users_in_public_rooms`; otherwise every `(local member, other member)` pair
/// lands in `users_who_share_private_rooms`. Excluded local users are skipped
/// on both sides, as in Synapse.
pub async fn track_user_joined_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    joining_user_id: &str,
) -> Result<(), DbErr> {
    if !include_in_dir(db, joining_user_id).await? {
        return Ok(());
    }
    if is_room_world_readable_or_publicly_joinable(db, room_id).await? {
        add_users_in_public_rooms(db, room_id, [joining_user_id.to_owned()]).await?;
        return Ok(());
    }
    let members = super::rooms::get_users_in_room(db, room_id).await?;
    let mut pairs = Vec::new();
    let joining_is_local = user_has_local_account(db, joining_user_id).await?;
    for other in members {
        if other == joining_user_id || !include_in_dir(db, &other).await? {
            continue;
        }
        // First element of a pair is the local user (the repo contract).
        if joining_is_local {
            pairs.push((joining_user_id.to_owned(), other.clone()));
        }
        if user_has_local_account(db, &other).await? {
            pairs.push((other.clone(), joining_user_id.to_owned()));
        }
    }
    add_users_who_share_private_room(db, room_id, pairs).await
}

/// Synapse `UserDirectoryHandler._handle_remove_user`: drop the user's share
/// rows for the room. A remote user with no remaining directory rooms is also
/// dropped from the directory itself.
pub async fn handle_remove_user_from_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_id: &str,
) -> Result<(), DbErr> {
    remove_user_who_share_room(db, user_id, room_id).await?;
    if !user_has_local_account(db, user_id).await? {
        let rooms = get_user_dir_rooms_user_is_in(db, user_id).await?;
        if rooms.is_empty() {
            remove_from_user_dir(db, user_id).await?;
        }
    }
    Ok(())
}

/// Synapse `UserDirectoryHandler._handle_room_publicity_change`'s rebuild:
/// forget the room's share rows and re-track every current member. Called on
/// `m.room.join_rules` / `m.room.history_visibility` changes (and after any
/// write that may have flipped the room's publicness).
pub async fn resync_room_share_rows(db: &impl ConnectionTrait, room_id: &str) -> Result<(), DbErr> {
    let members = super::rooms::get_users_in_room(db, room_id).await?;
    for member in &members {
        remove_user_who_share_room(db, member, room_id).await?;
    }
    for member in &members {
        track_user_joined_room(db, room_id, member).await?;
    }
    Ok(())
}

/// Synapse `is_mine_id` for this local-only port: a user is local exactly when
/// the `users` table holds its account. Remote users have no `users` row (the
/// same cut `SearchUserDirOpts::exclude_remote_users` joins on).
async fn user_has_local_account(db: &impl ConnectionTrait, user_id: &str) -> Result<bool, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT 1 FROM users WHERE name = ?",
            vec![user_id.into()],
        ))
        .await?;
    Ok(!rows.is_empty())
}

/// [`should_include_local_user_in_dir`] for any user: remote users are always
/// included (Synapse `not self.is_mine_id(user) or ...`).
async fn include_in_dir(db: &impl ConnectionTrait, user_id: &str) -> Result<bool, DbErr> {
    if !user_has_local_account(db, user_id).await? {
        return Ok(true);
    }
    should_include_local_user_in_dir(db, user_id).await
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

/// Synapse `UserDirectoryStore.search_user_dir` with the default config
/// (share-visibility filter on, remote users kept, no local preference,
/// locked users hidden or shown per `show_locked_users`).
///
/// Visibility filter (Synapse `where_clause`): the candidate must either be in
/// any `users_in_public_rooms` row, or appear as `other_user_id` of a
/// `users_who_share_private_rooms` row owned by the searcher. Synapse does not
/// exclude the searcher from that clause — a searcher who is in a public room
/// can find themselves; this port matches. With `search_all_users` the filter
/// is replaced by `user_id != searcher`.
pub async fn search_user_dir(
    db: &impl ConnectionTrait,
    user_id: &str,
    search_term: &str,
    limit: u32,
    show_locked_users: bool,
) -> Result<SearchResult, DbErr> {
    search_user_dir_with_opts(
        db,
        user_id,
        search_term,
        limit,
        show_locked_users,
        &SearchUserDirOpts::default(),
    )
    .await
}

/// [`search_user_dir`] with Synapse's `homeserver.yaml` knobs. Ranking is
/// deterministic and portable (exact user id, then exact display name, then
/// display-name prefix, then profile completeness); Synapse ranks with
/// `ts_rank_cd` on PostgreSQL and the `rank(matchinfo(...))` UDF on SQLite
/// (storage/engines/sqlite.py), neither of which is portable SQL.
pub async fn search_user_dir_with_opts(
    db: &impl ConnectionTrait,
    user_id: &str,
    search_term: &str,
    limit: u32,
    show_locked_users: bool,
    opts: &SearchUserDirOpts,
) -> Result<SearchResult, DbErr> {
    let words = parse_search_words(search_term);
    if words.is_empty() {
        // Synapse hands the empty term to `to_tsquery`/`MATCH`, which errors.
        // No words means nothing to match: an empty, unlimited result set is
        // the safe portable behaviour.
        return Ok(SearchResult {
            results: Vec::new(),
            limited: false,
        });
    }

    let mut sql = String::from(
        "SELECT d.user_id, d.display_name, d.avatar_url \
         FROM user_directory_search AS t \
         INNER JOIN user_directory AS d ON d.user_id = t.user_id \
         ",
    );
    sql.push_str(if opts.exclude_remote_users {
        "JOIN users AS u ON t.user_id = u.name"
    } else {
        "LEFT JOIN users AS u ON t.user_id = u.name"
    });
    sql.push_str(" WHERE ");

    let mut args: Vec<Value> = Vec::new();

    if opts.search_all_users {
        sql.push_str("(t.user_id != ?)");
        args.push(Value::from(user_id.to_owned()));
    } else {
        sql.push_str(
            "(EXISTS (SELECT 1 FROM users_in_public_rooms WHERE user_id = t.user_id) \
              OR EXISTS (SELECT 1 FROM users_who_share_private_rooms \
                         WHERE user_id = ? AND other_user_id = t.user_id))",
        );
        args.push(Value::from(user_id.to_owned()));
    }

    if !show_locked_users {
        // Synapse: AND (u.locked IS NULL OR u.locked = FALSE). NULL keeps
        // remote users (LEFT JOIN miss) and users rows from before the column
        // existed visible.
        sql.push_str(" AND (u.locked IS NULL OR u.locked = FALSE)");
    }

    // Every query word must match some token of the indexed value as a prefix.
    // Tokens are alphanumeric and space-joined, so `word%` covers the first
    // token and `% word%` every later one; the words themselves contain no
    // LIKE metacharacters.
    for word in &words {
        sql.push_str(" AND (t.value LIKE ? OR t.value LIKE ?)");
        args.push(Value::from(format!("{word}%")));
        args.push(Value::from(format!("% {word}%")));
    }

    sql.push_str(
        " ORDER BY CASE WHEN lower(d.user_id) = ? THEN 0 \
                        WHEN lower(d.display_name) = ? THEN 1 \
                        WHEN lower(d.display_name) LIKE ? THEN 2 \
                        ELSE 3 END",
    );
    let lowered = filter_text_for_index(search_term);
    args.push(Value::from(lowered.clone()));
    args.push(Value::from(lowered.clone()));
    args.push(Value::from(format!("{lowered}%")));
    if opts.prefer_local_users && !opts.server_name.is_empty() {
        // Synapse `user_directory_search_prefer_local_users` boost: its own
        // ORDER BY term right after the match rank (the SQLite form), i.e.
        // ahead of the profile-completeness tiebreaks.
        sql.push_str(", (CASE WHEN d.user_id LIKE ? THEN 0 ELSE 1 END)");
        args.push(Value::from(format!("%:{}", opts.server_name)));
    }
    sql.push_str(", d.display_name IS NULL, d.avatar_url IS NULL, d.user_id LIMIT ?");
    args.push(Value::from(i64::from(limit) + 1));

    let rows = db.query_all_raw(stmt(db, &sql, args)).await?;
    let limited = rows.len() > limit as usize;
    let mut results = Vec::with_capacity(limit as usize);
    for row in rows.iter().take(limit as usize) {
        results.push(ProfileInfo {
            user_id: row.try_get_by_index::<String>(0)?,
            display_name: row.try_get_by_index::<Option<String>>(1)?,
            avatar_url: row.try_get_by_index::<Option<String>>(2)?,
        });
    }
    Ok(SearchResult { results, limited })
}

// ---------------------------------------------------------------------------
// Published room lists
// ---------------------------------------------------------------------------

/// Synapse `RoomWorkerStore.set_room_is_public` — flip `rooms.is_public` for
/// the CS PUT/DELETE `/directory/list/room/{room_id}` path. `simple_update_one`
/// semantics: errors (`"No row found (rooms)"`) when the room is unknown
/// rather than silently inserting or ignoring.
pub async fn set_room_is_public(
    db: &impl ConnectionTrait,
    room_id: &str,
    is_public: bool,
) -> Result<(), DbErr> {
    let res = db
        .execute_raw(stmt(
            db,
            "UPDATE rooms SET is_public = ? WHERE room_id = ?",
            vec![Value::from(is_public), Value::from(room_id.to_owned())],
        ))
        .await?;
    if res.rows_affected() == 0 {
        return Err(DbErr::Custom("No row found (rooms)".to_owned()));
    }
    Ok(())
}

/// Synapse `RoomWorkerStore.set_room_is_public_appservice` —
/// PUT/DELETE `/directory/list/appservice/{network_id}/{room_id}`.
/// `is_public` inserts (upsert, re-insert is a no-op); otherwise the row is
/// deleted (deleting a missing row is a no-op, matching `simple_delete`).
pub async fn set_room_is_public_appservice(
    db: &impl ConnectionTrait,
    room_id: &str,
    appservice_id: &str,
    network_id: &str,
    is_public: bool,
) -> Result<(), DbErr> {
    if is_public {
        ignore_not_inserted(
            appservice_room_list::Entity::insert(
                appservice_room_list::Model {
                    appservice_id: appservice_id.to_owned(),
                    network_id: network_id.to_owned(),
                    room_id: room_id.to_owned(),
                }
                .into_active_model(),
            )
            .on_conflict(
                OnConflict::columns([
                    appservice_room_list::Column::AppserviceId,
                    appservice_room_list::Column::NetworkId,
                    appservice_room_list::Column::RoomId,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec(db)
            .await
            .map(|_| ()),
        )?;
    } else {
        appservice_room_list::Entity::delete_many()
            .filter(appservice_room_list::Column::AppserviceId.eq(appservice_id))
            .filter(appservice_room_list::Column::NetworkId.eq(network_id))
            .filter(appservice_room_list::Column::RoomId.eq(room_id))
            .exec(db)
            .await?;
    }
    Ok(())
}

/// `rooms.is_public` for a room, `None` if the room is unknown. Backs
/// GET `/directory/list/room/{room_id}` (Synapse `rest/client/directory.py`
/// reads `get_room` and maps the flag to `"public"`/`"private"`). Cross-domain
/// read of the rooms table — the write side is [`set_room_is_public`].
pub async fn get_room_is_public(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Option<bool>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT is_public FROM rooms WHERE room_id = ?",
            vec![Value::from(room_id.to_owned())],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(row.try_get_by_index::<bool>(0)?)),
    }
}

/// Is the room published on this appservice network's list? Backs
/// GET `/directory/list/appservice/{network_id}/{room_id}`.
pub async fn is_room_published_appservice(
    db: &impl ConnectionTrait,
    room_id: &str,
    appservice_id: &str,
    network_id: &str,
) -> Result<bool, DbErr> {
    let row = appservice_room_list::Entity::find_by_id((
        appservice_id.to_owned(),
        network_id.to_owned(),
        room_id.to_owned(),
    ))
    .one(db)
    .await?;
    Ok(row.is_some())
}

/// Room ids published on an appservice network's list, ordered by `room_id`.
pub async fn get_appservice_room_ids(
    db: &impl ConnectionTrait,
    appservice_id: &str,
    network_id: &str,
) -> Result<Vec<String>, DbErr> {
    let mut rows = appservice_room_list::Entity::find()
        .filter(appservice_room_list::Column::AppserviceId.eq(appservice_id))
        .filter(appservice_room_list::Column::NetworkId.eq(network_id))
        .all(db)
        .await?;
    let mut ids: Vec<String> = rows.drain(..).map(|row| row.room_id).collect();
    ids.sort();
    Ok(ids)
}

/// Synapse `RoomWorkerStore.get_public_room_ids` — every `rooms.room_id` with
/// `is_public` set (initial sync's "all public rooms" list). Synapse leaves
/// the order undefined; this orders by `room_id` for determinism.
pub async fn get_public_room_ids(db: &impl ConnectionTrait) -> Result<Vec<String>, DbErr> {
    let mut rows = db
        .query_all_raw(stmt(
            db,
            "SELECT room_id FROM rooms WHERE is_public ORDER BY room_id",
            Vec::new(),
        ))
        .await?;
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows.drain(..) {
        ids.push(row.try_get_by_index::<String>(0)?);
    }
    Ok(ids)
}

/// Synapse `RoomWorkerStore.count_public_rooms` — `total_room_count_estimate`
/// for GET/POST `/publicRooms`. Published-set union (see [`published_sql`])
/// joined to `room_stats_state` + `room_stats_current`, keeping rooms whose
/// `join_rules` is `public`/`knock`/`knock_restricted` or whose
/// `history_visibility` is `world_readable`, with `joined_members > 0`.
///
/// Following Synapse exactly, `search_filter.generic_search_term` is **not**
/// applied here (only `room_types`); the count is an estimate over the whole
/// visible list even when the listing itself is search-filtered.
pub async fn count_public_rooms(
    db: &impl ConnectionTrait,
    network_tuple: Option<ThirdPartyInstanceID>,
    ignore_non_federatable: bool,
    search_filter: Option<&PublicRoomsFilter>,
) -> Result<u64, DbErr> {
    let (published, mut args) = published_sql(&network_tuple);
    let mut sql = format!(
        "SELECT COUNT(*) FROM ({published}) AS published \
         LEFT JOIN room_stats_state AS s ON s.room_id = published.room_id \
         LEFT JOIN room_stats_current AS c ON c.room_id = published.room_id \
         WHERE (s.room_id IS NULL OR s.join_rules = 'public' OR s.join_rules = 'knock' \
                OR s.join_rules = 'knock_restricted' \
                OR s.history_visibility = 'world_readable') \
         AND (c.room_id IS NULL OR c.joined_members > 0)"
    );
    let (types_sql, types_args) = room_type_clause(search_filter);
    sql.push_str(&types_sql);
    args.extend(types_args);
    if ignore_non_federatable {
        // Synapse appends bare `is_federatable`; NULL is not federatable.
        sql.push_str(" AND COALESCE(s.is_federatable, TRUE)");
    }

    let row = db.query_one_raw(stmt(db, &sql, args)).await?;
    match row {
        None => Ok(0),
        Some(row) => Ok(u64::try_from(row.try_get_by_index::<i64>(0)?).unwrap_or(u64::MAX)),
    }
}

/// Synapse `RoomWorkerStore.get_largest_public_rooms` — the paginated
/// `/publicRooms` listing. Same published-set and visibility filter as
/// [`count_public_rooms`]; `generic_search_term` is a `LIKE '%term%'` over
/// lowercased `name`/`topic`/`canonical_alias` (Synapse binds the lowered term
/// three times and does not escape LIKE metacharacters — kept as-is). Ordered
/// by `joined_members` then `room_id`; `forwards` selects `DESC` (and leaves
/// the rows as returned) while `!forwards` selects `ASC` and reverses, so the
/// final order is always "biggest first" for forward pagination. `bounds` is
/// the exclusive pagination cursor `(last_joined_members, last_room_id)`.
pub async fn get_largest_public_rooms(
    db: &impl ConnectionTrait,
    network_tuple: Option<ThirdPartyInstanceID>,
    search_filter: Option<&PublicRoomsFilter>,
    limit: Option<u32>,
    bounds: Option<(i32, String)>,
    forwards: bool,
    ignore_non_federatable: bool,
) -> Result<Vec<LargestRoomStats>, DbErr> {
    let (published, mut args) = published_sql(&network_tuple);
    let mut sql = format!(
        "SELECT published.room_id, s.name, s.topic, s.canonical_alias, \
                CAST(COALESCE(c.joined_members, 0) AS BIGINT), s.avatar, s.history_visibility, \
                s.guest_access, s.join_rules, s.room_type \
         FROM ({published}) AS published \
         LEFT JOIN room_stats_state AS s ON s.room_id = published.room_id \
         LEFT JOIN room_stats_current AS c ON c.room_id = published.room_id \
         WHERE (s.room_id IS NULL OR s.join_rules = 'public' OR s.join_rules = 'knock' \
                OR s.join_rules = 'knock_restricted' \
                OR s.history_visibility = 'world_readable') \
         AND (c.room_id IS NULL OR c.joined_members > 0)"
    );

    if let Some((last_joined_members, last_room_id)) = &bounds {
        // Synapse pulls a common bound out for the query planner:
        // forwards  -> joined <= last AND (joined < last OR room_id < last)
        // backwards -> joined >= last AND (joined > last OR room_id > last)
        // Both forms exclude the bound row itself.
        if forwards {
            sql.push_str(
                " AND COALESCE(c.joined_members, 0) <= ? AND (COALESCE(c.joined_members, 0) < ? OR published.room_id < ?)",
            );
        } else {
            sql.push_str(
                " AND COALESCE(c.joined_members, 0) >= ? AND (COALESCE(c.joined_members, 0) > ? OR published.room_id > ?)",
            );
        }
        args.push(Value::from(*last_joined_members as i64));
        args.push(Value::from(*last_joined_members as i64));
        args.push(Value::from(last_room_id.clone()));
    }

    if ignore_non_federatable {
        sql.push_str(" AND COALESCE(s.is_federatable, TRUE)");
    }

    if let Some(filter) = search_filter
        && let Some(term) = &filter.generic_search_term
        && !term.is_empty()
    {
        sql.push_str(
            " AND (LOWER(s.name) LIKE ? OR LOWER(s.topic) LIKE ? \
                  OR LOWER(s.canonical_alias) LIKE ?)",
        );
        let pattern = format!("%{}%", term.to_lowercase());
        args.push(Value::from(pattern.clone()));
        args.push(Value::from(pattern.clone()));
        args.push(Value::from(pattern));
    }

    let (types_sql, types_args) = room_type_clause(search_filter);
    sql.push_str(&types_sql);
    args.extend(types_args);

    let dir = if forwards { "DESC" } else { "ASC" };
    sql.push_str(&format!(
        " ORDER BY COALESCE(c.joined_members, 0) {dir}, published.room_id {dir}"
    ));
    if let Some(limit) = limit {
        sql.push_str(" LIMIT ?");
        args.push(Value::from(i64::from(limit)));
    }

    let rows = db.query_all_raw(stmt(db, &sql, args)).await?;
    let mut results = Vec::with_capacity(rows.len());
    for row in rows.iter() {
        let joined = row.try_get_by_index::<i64>(4)?;
        results.push(LargestRoomStats {
            room_id: row.try_get_by_index::<String>(0)?,
            name: row.try_get_by_index::<Option<String>>(1)?,
            topic: row.try_get_by_index::<Option<String>>(2)?,
            canonical_alias: row.try_get_by_index::<Option<String>>(3)?,
            joined_members: i32::try_from(joined).unwrap_or(i32::MAX),
            avatar: row.try_get_by_index::<Option<String>>(5)?,
            history_visibility: row.try_get_by_index::<Option<String>>(6)?,
            guest_access: row.try_get_by_index::<Option<String>>(7)?,
            join_rules: row.try_get_by_index::<Option<String>>(8)?,
            room_type: row.try_get_by_index::<Option<String>>(9)?,
            state_events: 0,
        });
    }
    if !forwards {
        results.reverse();
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection};

    /// Strip `--` line comments and split on `;`.
    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => {
                    stripped.push_str(&line[..idx]);
                }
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

    /// In-memory SQLite, one connection (so every statement shares the same
    /// scratch database), with the directory migration applied plus minimal
    /// fixtures for the cross-domain tables these queries read and write
    /// (`rooms`, `room_stats_state`, `room_stats_current`, `users` — owned by
    /// other domains; their real migrations are not this module's concern).
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");

        for statement in split_sql(include_str!("../migrations/1400_directory.sql")) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        db.execute_unprepared(
            "CREATE TABLE rooms (
                room_id TEXT NOT NULL PRIMARY KEY,
                creator TEXT,
                is_public BOOLEAN DEFAULT FALSE NOT NULL,
                room_version TEXT,
                has_auth_chain_index BOOLEAN
            )",
        )
        .await
        .expect("rooms fixture");
        db.execute_unprepared(
            "CREATE TABLE room_stats_state (
                room_id TEXT NOT NULL,
                name TEXT,
                canonical_alias TEXT,
                join_rules TEXT,
                history_visibility TEXT,
                encryption TEXT,
                avatar TEXT,
                guest_access TEXT,
                is_federatable BOOLEAN,
                topic TEXT,
                room_type TEXT
            )",
        )
        .await
        .expect("room_stats_state fixture");
        db.execute_unprepared(
            "CREATE TABLE room_stats_current (
                room_id TEXT NOT NULL,
                current_state_events INTEGER NOT NULL DEFAULT 0,
                joined_members INTEGER NOT NULL DEFAULT 0,
                invited_members INTEGER NOT NULL DEFAULT 0,
                left_members INTEGER NOT NULL DEFAULT 0,
                banned_members INTEGER NOT NULL DEFAULT 0,
                local_users_in_room INTEGER NOT NULL DEFAULT 0,
                completed_delta_stream_id BIGINT NOT NULL DEFAULT 0
            )",
        )
        .await
        .expect("room_stats_current fixture");
        db.execute_unprepared(
            "CREATE TABLE users (
                name TEXT NOT NULL PRIMARY KEY,
                locked BOOLEAN DEFAULT FALSE NOT NULL
            )",
        )
        .await
        .expect("users fixture");
        db
    }

    struct RoomFixture<'a> {
        room_id: &'a str,
        is_public: bool,
        joined_members: i64,
        join_rules: &'a str,
        history_visibility: &'a str,
        room_type: Option<&'a str>,
        name: Option<&'a str>,
        topic: Option<&'a str>,
        canonical_alias: Option<&'a str>,
        is_federatable: bool,
    }

    impl<'a> RoomFixture<'a> {
        fn private(room_id: &'a str, joined_members: i64) -> Self {
            Self {
                room_id,
                is_public: false,
                joined_members,
                join_rules: "private",
                history_visibility: "shared",
                room_type: None,
                name: None,
                topic: None,
                canonical_alias: None,
                is_federatable: true,
            }
        }

        fn public(room_id: &'a str, joined_members: i64) -> Self {
            Self {
                room_id,
                is_public: true,
                joined_members,
                join_rules: "public",
                history_visibility: "shared",
                room_type: None,
                name: None,
                topic: None,
                canonical_alias: None,
                is_federatable: true,
            }
        }

        async fn insert(&self, db: &DatabaseConnection) {
            db.execute_unprepared(&format!(
                "INSERT INTO rooms (room_id, creator, is_public) VALUES ('{}', '@c:x', {})",
                self.room_id, self.is_public
            ))
            .await
            .expect("insert room");
            let room_type = match self.room_type {
                Some(ty) => format!("'{ty}'"),
                None => "NULL".to_owned(),
            };
            let name = match self.name {
                Some(n) => format!("'{n}'"),
                None => "NULL".to_owned(),
            };
            let topic = match self.topic {
                Some(t) => format!("'{t}'"),
                None => "NULL".to_owned(),
            };
            let canonical_alias = match self.canonical_alias {
                Some(a) => format!("'{a}'"),
                None => "NULL".to_owned(),
            };
            db.execute_unprepared(&format!(
                "INSERT INTO room_stats_state (room_id, name, canonical_alias, join_rules, \
                 history_visibility, avatar, guest_access, is_federatable, topic, room_type) \
                 VALUES ('{}', {name}, {canonical_alias}, '{}', '{}', NULL, 'forbidden', {}, \
                         {topic}, {room_type})",
                self.room_id, self.join_rules, self.history_visibility, self.is_federatable
            ))
            .await
            .expect("insert room_stats_state");
            db.execute_unprepared(&format!(
                "INSERT INTO room_stats_current (room_id, joined_members) VALUES ('{}', {})",
                self.room_id, self.joined_members
            ))
            .await
            .expect("insert room_stats_current");
        }
    }

    async fn add_local_user(db: &DatabaseConnection, name: &str, locked: bool) {
        db.execute_unprepared(&format!(
            "INSERT INTO users (name, locked) VALUES ('{name}', {locked})"
        ))
        .await
        .expect("insert user");
    }

    // -- profile round-trips -------------------------------------------------

    #[tokio::test]
    async fn get_user_in_directory_round_trip() {
        let db = test_db().await;
        assert_eq!(get_user_in_directory(&db, "@a:x").await.unwrap(), None);

        update_profile_in_user_dir(&db, "@a:x", Some("Alice"), Some("mxc://x/a"))
            .await
            .unwrap();
        assert_eq!(
            get_user_in_directory(&db, "@a:x").await.unwrap(),
            Some((Some("Alice".to_owned()), Some("mxc://x/a".to_owned())))
        );

        // Upsert overwrites, including with NULLs.
        update_profile_in_user_dir(&db, "@a:x", None, None)
            .await
            .unwrap();
        assert_eq!(
            get_user_in_directory(&db, "@a:x").await.unwrap(),
            Some((None, None))
        );
    }

    #[tokio::test]
    async fn update_profiles_in_user_dir_batch() {
        let db = test_db().await;
        update_profiles_in_user_dir(
            &db,
            [
                ("@a:x".to_owned(), Some("Alice".to_owned()), None),
                ("@b:x".to_owned(), None, Some("mxc://x/b".to_owned())),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            get_user_in_directory(&db, "@a:x").await.unwrap(),
            Some((Some("Alice".to_owned()), None))
        );
        assert_eq!(
            get_user_in_directory(&db, "@b:x").await.unwrap(),
            Some((None, Some("mxc://x/b".to_owned())))
        );
        // Empty batch is a no-op.
        update_profiles_in_user_dir(&db, []).await.unwrap();
    }

    #[tokio::test]
    async fn update_profile_rebuilds_search_index() {
        let db = test_db().await;
        update_profile_in_user_dir(&db, "@alice:example.com", Some("Alice A"), None)
            .await
            .unwrap();

        // Indexed value = tokens of user id + filtered display name.
        let row = user_directory_search::Entity::find_by_id("@alice:example.com".to_owned())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.value.as_deref(), Some("alice example com alice a"));

        // Renaming replaces the previous tokens.
        update_profile_in_user_dir(&db, "@alice:example.com", Some("Zoe"), None)
            .await
            .unwrap();
        let row = user_directory_search::Entity::find_by_id("@alice:example.com".to_owned())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.value.as_deref(), Some("alice example com zoe"));
    }

    #[tokio::test]
    async fn remove_from_user_dir_clears_everything() {
        let db = test_db().await;
        update_profile_in_user_dir(&db, "@a:x", Some("A"), None)
            .await
            .unwrap();
        update_profile_in_user_dir(&db, "@b:x", Some("B"), None)
            .await
            .unwrap();
        add_users_in_public_rooms(&db, "!r:x", ["@a:x".to_owned()])
            .await
            .unwrap();
        add_users_who_share_private_room(
            &db,
            "!p:x",
            [
                ("@a:x".to_owned(), "@b:x".to_owned()),
                ("@b:x".to_owned(), "@a:x".to_owned()),
            ],
        )
        .await
        .unwrap();

        remove_from_user_dir(&db, "@a:x").await.unwrap();

        assert_eq!(get_user_in_directory(&db, "@a:x").await.unwrap(), None);
        assert!(
            user_directory_search::Entity::find_by_id("@a:x".to_owned())
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
        // Public row gone; share rows gone from BOTH sides; @b's profile row stays.
        assert!(
            get_users_in_dir_due_to_room(&db, "!r:x")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            get_users_in_dir_due_to_room(&db, "!p:x")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            get_user_dir_rooms_user_is_in(&db, "@a:x")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            get_user_in_directory(&db, "@b:x").await.unwrap(),
            Some((Some("B".to_owned()), None))
        );
    }

    #[tokio::test]
    async fn delete_all_from_user_dir_wipes_tables() {
        let db = test_db().await;
        update_profile_in_user_dir(&db, "@a:x", Some("A"), None)
            .await
            .unwrap();
        add_users_in_public_rooms(&db, "!r:x", ["@a:x".to_owned()])
            .await
            .unwrap();
        add_users_who_share_private_room(&db, "!p:x", [("@a:x".to_owned(), "@b:x".to_owned())])
            .await
            .unwrap();

        delete_all_from_user_dir(&db).await.unwrap();

        assert_eq!(get_user_in_directory(&db, "@a:x").await.unwrap(), None);
        assert!(
            get_users_in_dir_due_to_room(&db, "!r:x")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            get_users_in_dir_due_to_room(&db, "!p:x")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // -- share tables -------------------------------------------------------

    #[tokio::test]
    async fn share_table_round_trip() {
        let db = test_db().await;
        add_users_who_share_private_room(&db, "!p:x", [("@a:x".to_owned(), "@b:x".to_owned())])
            .await
            .unwrap();
        // Duplicate insert is a no-op, not an error.
        add_users_who_share_private_room(&db, "!p:x", [("@a:x".to_owned(), "@b:x".to_owned())])
            .await
            .unwrap();
        add_users_in_public_rooms(&db, "!r:x", ["@a:x".to_owned(), "@c:x".to_owned()])
            .await
            .unwrap();
        add_users_in_public_rooms(&db, "!r:x", ["@a:x".to_owned()])
            .await
            .unwrap();

        // get_users_in_dir_due_to_room: public members + private-share others
        // only (Synapse selects `other_user_id` alone from the share table).
        assert_eq!(
            get_users_in_dir_due_to_room(&db, "!p:x").await.unwrap(),
            HashSet::from(["@b:x".to_owned()])
        );
        assert_eq!(
            get_users_in_dir_due_to_room(&db, "!r:x").await.unwrap(),
            HashSet::from(["@a:x".to_owned(), "@c:x".to_owned()])
        );

        // get_user_dir_rooms_user_is_in reads the `user_id` (local) side of
        // the share table plus public rows: a user seen only as
        // `other_user_id` has no rows of their own.
        assert_eq!(
            get_user_dir_rooms_user_is_in(&db, "@a:x").await.unwrap(),
            vec!["!p:x".to_owned(), "!r:x".to_owned()]
        );
        assert!(
            get_user_dir_rooms_user_is_in(&db, "@b:x")
                .await
                .unwrap()
                .is_empty()
        );

        // Two locals sharing a private room get both pair directions.
        add_users_who_share_private_room(&db, "!p:x", [("@b:x".to_owned(), "@a:x".to_owned())])
            .await
            .unwrap();
        assert_eq!(
            get_user_dir_rooms_user_is_in(&db, "@b:x").await.unwrap(),
            vec!["!p:x".to_owned()]
        );
        assert_eq!(
            get_users_in_dir_due_to_room(&db, "!p:x").await.unwrap(),
            HashSet::from(["@a:x".to_owned(), "@b:x".to_owned()])
        );

        // remove_user_who_share_room: both share directions + the public row.
        remove_user_who_share_room(&db, "@a:x", "!p:x")
            .await
            .unwrap();
        assert!(
            get_users_in_dir_due_to_room(&db, "!p:x")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            get_user_dir_rooms_user_is_in(&db, "@b:x")
                .await
                .unwrap()
                .is_empty()
        );
        remove_user_who_share_room(&db, "@a:x", "!r:x")
            .await
            .unwrap();
        assert_eq!(
            get_users_in_dir_due_to_room(&db, "!r:x").await.unwrap(),
            HashSet::from(["@c:x".to_owned()])
        );
    }

    // -- search -------------------------------------------------------------

    #[tokio::test]
    async fn search_user_dir_visibility_and_ranking() {
        let db = test_db().await;
        add_local_user(&db, "@alice:x", false).await;
        add_local_user(&db, "@bob:x", false).await;

        update_profile_in_user_dir(&db, "@alice:x", Some("Alice"), None)
            .await
            .unwrap();
        update_profile_in_user_dir(&db, "@bob:x", Some("Albert"), None)
            .await
            .unwrap();
        update_profile_in_user_dir(&db, "@carol:remote", Some("Alice"), None)
            .await
            .unwrap();
        update_profile_in_user_dir(&db, "@dave:x", Some("Dave"), None)
            .await
            .unwrap();

        // Alice + Carol share a private room with searcher Bob; Dave is only in
        // a public room (visible to everyone in the directory's rule); nobody
        // is connected to a phantom @erin:x.
        add_users_who_share_private_room(
            &db,
            "!p:x",
            [
                ("@bob:x".to_owned(), "@alice:x".to_owned()),
                ("@bob:x".to_owned(), "@carol:remote".to_owned()),
            ],
        )
        .await
        .unwrap();
        add_users_in_public_rooms(&db, "!r:x", ["@dave:x".to_owned()])
            .await
            .unwrap();

        let found = search_user_dir(&db, "@bob:x", "alice", 10, false)
            .await
            .unwrap();
        assert!(!found.limited);
        // Exact display name first, then the user-id-prefix match; the
        // searcher himself is in no public room and shares with nobody as
        // other_user_id, so he is absent.
        assert_eq!(
            found
                .results
                .iter()
                .map(|r| r.user_id.as_str())
                .collect::<Vec<_>>(),
            vec!["@alice:x", "@carol:remote"]
        );

        // Prefix matching over localpart tokens.
        let found = search_user_dir(&db, "@bob:x", "caro", 10, false)
            .await
            .unwrap();
        assert_eq!(found.results.len(), 1);
        assert_eq!(found.results[0].user_id, "@carol:remote");

        // Public-room members are searchable without sharing a room.
        let found = search_user_dir(&db, "@alice:x", "dave", 10, false)
            .await
            .unwrap();
        assert_eq!(found.results.len(), 1);
        assert_eq!(found.results[0].user_id, "@dave:x");

        // Unrelated users are filtered out.
        let found = search_user_dir(&db, "@bob:x", "erin", 10, false)
            .await
            .unwrap();
        assert!(found.results.is_empty());

        // Domain tokens match too.
        let found = search_user_dir(&db, "@bob:x", "remote", 10, false)
            .await
            .unwrap();
        assert_eq!(found.results.len(), 1);
        assert_eq!(found.results[0].user_id, "@carol:remote");

        // Empty search term matches nothing and does not error.
        let found = search_user_dir(&db, "@bob:x", "", 10, false).await.unwrap();
        assert!(found.results.is_empty());
    }

    #[tokio::test]
    async fn search_user_dir_limit_and_locked() {
        let db = test_db().await;
        add_local_user(&db, "@alice:x", false).await;
        add_local_user(&db, "@bob:x", true).await;
        add_local_user(&db, "@carol:x", false).await;
        for (uid, name) in [
            ("@alice:x", "Member"),
            ("@bob:x", "Member"),
            ("@carol:x", "Member"),
        ] {
            update_profile_in_user_dir(&db, uid, Some(name), None)
                .await
                .unwrap();
            add_users_in_public_rooms(&db, "!r:x", [uid.to_owned()])
                .await
                .unwrap();
        }

        // Locked user hidden by default.
        let found = search_user_dir(&db, "@alice:x", "member", 10, false)
            .await
            .unwrap();
        assert_eq!(
            found
                .results
                .iter()
                .map(|r| r.user_id.as_str())
                .collect::<Vec<_>>(),
            vec!["@alice:x", "@carol:x"]
        );

        // Shown when asked.
        let found = search_user_dir(&db, "@alice:x", "member", 10, true)
            .await
            .unwrap();
        assert_eq!(found.results.len(), 3);

        // limited flag: probe limit is limit + 1 rows.
        let found = search_user_dir(&db, "@alice:x", "member", 1, true)
            .await
            .unwrap();
        assert!(found.limited);
        assert_eq!(found.results.len(), 1);
    }

    #[tokio::test]
    async fn search_user_dir_opts() {
        let db = test_db().await;
        add_local_user(&db, "@alice:x", false).await;
        add_local_user(&db, "@bob:x", false).await;
        update_profile_in_user_dir(&db, "@alice:x", Some("Alice"), None)
            .await
            .unwrap();
        update_profile_in_user_dir(&db, "@bob:x", Some("Alice"), None)
            .await
            .unwrap();
        update_profile_in_user_dir(&db, "@carol:remote", Some("Alice"), None)
            .await
            .unwrap();

        // Default visibility filter: only the searcher's private-share others.
        let found = search_user_dir(&db, "@alice:x", "alice", 10, true)
            .await
            .unwrap();
        assert!(found.results.is_empty());

        // search_all_users: everyone but the searcher.
        let found = search_user_dir_with_opts(
            &db,
            "@alice:x",
            "alice",
            10,
            true,
            &SearchUserDirOpts {
                search_all_users: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            found
                .results
                .iter()
                .map(|r| r.user_id.as_str())
                .collect::<Vec<_>>(),
            vec!["@bob:x", "@carol:remote"]
        );

        // exclude_remote_users drops the remote candidate.
        let found = search_user_dir_with_opts(
            &db,
            "@alice:x",
            "alice",
            10,
            true,
            &SearchUserDirOpts {
                search_all_users: true,
                exclude_remote_users: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(found.results.len(), 1);
        assert_eq!(found.results[0].user_id, "@bob:x");

        // prefer_local_users orders @:x above @:remote.
        let found = search_user_dir_with_opts(
            &db,
            "@alice:x",
            "alice",
            10,
            true,
            &SearchUserDirOpts {
                search_all_users: true,
                exclude_remote_users: false,
                prefer_local_users: true,
                server_name: "x".to_owned(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            found
                .results
                .iter()
                .map(|r| r.user_id.as_str())
                .collect::<Vec<_>>(),
            vec!["@bob:x", "@carol:remote"]
        );
    }

    #[test]
    fn searchable_value_token_table() {
        // Decision table for the index text: tokens of the user id plus the
        // filtered display name, lowercased, space-joined.
        let cases = [
            ("@alice:example.com", None, "alice example com"),
            (
                "@alice:example.com",
                Some("Alice A"),
                "alice example com alice a",
            ),
            ("@Alice:Example.com", Some("BOB"), "alice example com bob"),
            ("@a:x", Some(""), "a x"),
            ("@a:x", Some("  "), "a x"),
            ("@user-71:server", None, "user 71 server"),
        ];
        for (user_id, display, want) in cases {
            assert_eq!(searchable_value(user_id, display), want, "case {user_id:?}");
        }
    }

    #[test]
    fn parse_search_words_table() {
        let cases: [(&str, Vec<String>); 6] = [
            ("alice", vec!["alice".to_owned()]),
            ("Alice Smith", vec!["alice".to_owned(), "smith".to_owned()]),
            (
                "alice@example.com",
                vec!["alice".to_owned(), "example".to_owned(), "com".to_owned()],
            ),
            ("user-71", vec!["user".to_owned(), "71".to_owned()]),
            ("!!!", Vec::new()),
            ("", Vec::new()),
        ];
        for (term, want) in cases {
            assert_eq!(parse_search_words(term), want, "case {term:?}");
        }
    }

    // -- published room lists ----------------------------------------------

    #[tokio::test]
    async fn set_room_is_public_round_trip() {
        let db = test_db().await;
        RoomFixture::private("!a:x", 1).insert(&db).await;

        assert_eq!(get_room_is_public(&db, "!a:x").await.unwrap(), Some(false));
        set_room_is_public(&db, "!a:x", true).await.unwrap();
        assert_eq!(get_room_is_public(&db, "!a:x").await.unwrap(), Some(true));
        assert_eq!(
            get_public_room_ids(&db).await.unwrap(),
            vec!["!a:x".to_owned()]
        );
        set_room_is_public(&db, "!a:x", false).await.unwrap();
        assert!(get_public_room_ids(&db).await.unwrap().is_empty());
        assert_eq!(get_room_is_public(&db, "!missing:x").await.unwrap(), None);

        // Synapse simple_update_one: unknown room is an error, not a no-op.
        let err = set_room_is_public(&db, "!missing:x", true)
            .await
            .unwrap_err();
        assert!(matches!(err, DbErr::Custom(msg) if msg == "No row found (rooms)"));
    }

    #[tokio::test]
    async fn set_room_is_public_appservice_round_trip() {
        let db = test_db().await;
        RoomFixture::private("!a:x", 1).insert(&db).await;

        assert!(
            !is_room_published_appservice(&db, "!a:x", "as1", "net1")
                .await
                .unwrap()
        );
        set_room_is_public_appservice(&db, "!a:x", "as1", "net1", true)
            .await
            .unwrap();
        // Re-insert is a no-op.
        set_room_is_public_appservice(&db, "!a:x", "as1", "net1", true)
            .await
            .unwrap();
        assert!(
            is_room_published_appservice(&db, "!a:x", "as1", "net1")
                .await
                .unwrap()
        );
        assert!(
            !is_room_published_appservice(&db, "!a:x", "as1", "net2")
                .await
                .unwrap()
        );
        assert_eq!(
            get_appservice_room_ids(&db, "as1", "net1").await.unwrap(),
            vec!["!a:x".to_owned()]
        );

        set_room_is_public_appservice(&db, "!a:x", "as1", "net1", false)
            .await
            .unwrap();
        // Deleting a missing row is a no-op.
        set_room_is_public_appservice(&db, "!a:x", "as1", "net1", false)
            .await
            .unwrap();
        assert!(
            !is_room_published_appservice(&db, "!a:x", "as1", "net1")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn count_public_rooms_networks_and_filters() {
        let db = test_db().await;
        // Published on the main list (rooms.is_public), publicly joinable.
        let mut main = RoomFixture::public("!main:x", 5);
        main.name = Some("Main Room");
        main.insert(&db).await;
        // Published ONLY on the appservice network list; still needs the
        // join-rules visibility filter to pass (public join rule).
        let mut app = RoomFixture::private("!app:x", 3);
        app.join_rules = "public";
        app.name = Some("App Room");
        app.insert(&db).await;
        // Published but empty: joined_members > 0 keeps it out.
        RoomFixture::public("!empty:x", 0).insert(&db).await;
        // Published, knock join rule counts (Synapse keeps knock rooms).
        let mut knock = RoomFixture::public("!knock:x", 2);
        knock.join_rules = "knock";
        knock.insert(&db).await;
        // Published but not publicly joinable / world readable.
        let mut unreadable = RoomFixture::public("!unreadable:x", 9);
        unreadable.join_rules = "private";
        unreadable.insert(&db).await;
        let mut space = RoomFixture::public("!space:x", 1);
        space.room_type = Some("m.space");
        space.insert(&db).await;
        set_room_is_public_appservice(&db, "!app:x", "as1", "net1", true)
            .await
            .unwrap();

        // include_all_networks (None): main list UNION appservice list.
        // Visible: !main:x, !app:x, !knock:x, !space:x.
        assert_eq!(count_public_rooms(&db, None, false, None).await.unwrap(), 4);

        // CS default: empty appservice id -> main list only.
        assert_eq!(
            count_public_rooms(&db, Some(("".to_owned(), "".to_owned())), false, None)
                .await
                .unwrap(),
            3
        );

        // Explicit appservice network.
        assert_eq!(
            count_public_rooms(
                &db,
                Some(("as1".to_owned(), "net1".to_owned())),
                false,
                None
            )
            .await
            .unwrap(),
            1
        );

        // room_types filter; "" stands for untyped rooms.
        let filter = PublicRoomsFilter {
            room_types: Some(vec!["m.space".to_owned()]),
            ..Default::default()
        };
        assert_eq!(
            count_public_rooms(&db, None, false, Some(&filter))
                .await
                .unwrap(),
            1
        );
        let filter = PublicRoomsFilter {
            room_types: Some(vec!["".to_owned()]),
            ..Default::default()
        };
        assert_eq!(
            count_public_rooms(&db, None, false, Some(&filter))
                .await
                .unwrap(),
            3
        );
        let filter = PublicRoomsFilter {
            not_room_types: Some(vec!["m.space".to_owned()]),
            ..Default::default()
        };
        assert_eq!(
            count_public_rooms(&db, None, false, Some(&filter))
                .await
                .unwrap(),
            3
        );

        // ignore_non_federatable drops non-federatable rooms.
        db.execute_unprepared(
            "UPDATE room_stats_state SET is_federatable = FALSE WHERE room_id = '!main:x'",
        )
        .await
        .unwrap();
        assert_eq!(count_public_rooms(&db, None, true, None).await.unwrap(), 3);

        // Synapse quirk kept: generic_search_term is ignored by the count.
        let filter = PublicRoomsFilter {
            generic_search_term: Some("no such room".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            count_public_rooms(&db, None, false, Some(&filter))
                .await
                .unwrap(),
            4
        );
    }

    #[tokio::test]
    async fn get_largest_public_rooms_ordering_bounds_and_search() {
        let db = test_db().await;
        let mut big = RoomFixture::public("!big:x", 10);
        big.name = Some("Big Room");
        big.topic = Some("large things");
        big.canonical_alias = Some("#big:x");
        big.insert(&db).await;
        let mut mid = RoomFixture::public("!mid:x", 5);
        mid.name = Some("Mid Room");
        mid.insert(&db).await;
        let mut small = RoomFixture::public("!small:x", 5);
        small.name = Some("Small Room");
        small.insert(&db).await;
        let mut hidden = RoomFixture::private("!hidden:x", 50);
        hidden.join_rules = "invite";
        hidden.insert(&db).await;

        let all = get_largest_public_rooms(&db, None, None, None, None, true, false)
            .await
            .unwrap();
        // Biggest first; `room_id DESC` breaks the joined_members tie
        // (Synapse: ORDER BY joined_members DESC, room_id DESC).
        assert_eq!(
            all.iter().map(|r| r.room_id.as_str()).collect::<Vec<_>>(),
            vec!["!big:x", "!small:x", "!mid:x"]
        );
        assert_eq!(all[0].joined_members, 10);
        assert_eq!(all[0].name.as_deref(), Some("Big Room"));
        assert_eq!(all[0].topic.as_deref(), Some("large things"));
        assert_eq!(all[0].canonical_alias.as_deref(), Some("#big:x"));
        assert_eq!(all[0].join_rules.as_deref(), Some("public"));
        assert_eq!(all[0].guest_access.as_deref(), Some("forbidden"));
        assert_eq!(all[0].history_visibility.as_deref(), Some("shared"));
        assert_eq!(all[0].state_events, 0);

        // limit
        let limited = get_largest_public_rooms(&db, None, None, Some(1), None, true, false)
            .await
            .unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].room_id, "!big:x");

        // bounds are exclusive: continue after (!big) -> the 5-member pair.
        let page = get_largest_public_rooms(
            &db,
            None,
            None,
            None,
            Some((10, "!big:x".to_owned())),
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            page.iter().map(|r| r.room_id.as_str()).collect::<Vec<_>>(),
            vec!["!small:x", "!mid:x"]
        );

        // backwards pagination walks towards the start of the DESC sequence
        // and still reports biggest-first order.
        let back = get_largest_public_rooms(
            &db,
            None,
            None,
            None,
            Some((5, "!mid:x".to_owned())),
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            back.iter().map(|r| r.room_id.as_str()).collect::<Vec<_>>(),
            vec!["!big:x", "!small:x"]
        );

        // generic_search_term: LIKE over name/topic/canonical_alias.
        let filter = PublicRoomsFilter {
            generic_search_term: Some("large".to_owned()),
            ..Default::default()
        };
        let found = get_largest_public_rooms(&db, None, Some(&filter), None, None, true, false)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].room_id, "!big:x");

        let filter = PublicRoomsFilter {
            generic_search_term: Some("#big".to_owned()),
            ..Default::default()
        };
        let found = get_largest_public_rooms(&db, None, Some(&filter), None, None, true, false)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);

        // appservice network sees only its list.
        set_room_is_public_appservice(&db, "!mid:x", "as1", "net1", true)
            .await
            .unwrap();
        let found = get_largest_public_rooms(
            &db,
            Some(("as1".to_owned(), "net1".to_owned())),
            None,
            None,
            None,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].room_id, "!mid:x");
    }
}
