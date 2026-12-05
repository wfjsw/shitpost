//! Repository free functions for the `account_data` domain.
//!
//! Ports `synapse/storage/databases/main/account_data.py`, `tags.py` and
//! `filtering.py` to free functions over SeaORM connections. No `&self`, no
//! caches, no process-local state: Synapse's `@cached` lookups and
//! `StreamChangeCache` shortcuts are process-local and forbidden — every
//! query goes straight to SQL.
//!
//! Account-data stream ids (global, room, and the tag revisions) come from
//! the shared multi-writer allocator: the `account_data` row of
//! `stream_sequences` bumped inside the writing transaction (RESOLVED.md
//! multiwriter-gap-skip; Synapse's `account_data_sequence` / in-memory
//! MultiWriterIdGenerator are not carried). The bump is one atomic
//! `last_id = last_id + 1` statement, so it is rollback-safe and cannot hand
//! out the same id twice when two processes race. The writers below take that
//! further: the bump, the row write, and the writer's `stream_positions`
//! watermark commit in ONE transaction (RESOLVED.md steps 1-2), because
//! `/sync`'s account-data token is `MAX(stream_positions)` (step 3,
//! [`current_token`]) — if a reader could observe the bump before the row
//! commits it would advance a client's `since` past a row that has not landed
//! yet and that update would be lost to that client forever (Synapse wraps
//! each write in one `runInteraction`). The `*_txn` variants join a
//! caller-opened transaction instead; the plain wrappers open their own.
//!
//! `m.ignored_user_list` is denormalized into `ignored_users` on every global
//! account-data write, including the `'{}'` tombstone (placement_notes
//! "promote ignore-list denormalization"); filters/visibility and push bulk
//! read that table. `user_filters` keys on the full MXID only (0900 DDL).

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{
    account_data, ignored_users, room_account_data, room_tags, room_tags_revisions, user_filters,
};
use crate::repo::streams::allocate_ids;
use crate::repo::streams::stream_positions::{advance_stream_position, get_current_token};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, Set,
    Statement, TransactionTrait, sea_query::OnConflict,
};
use shitpost_core::Result;
use shitpost_core::types::JsonValue;
use std::collections::BTreeMap;

/// Logical stream name of the account-data stream — the `stream_sequences`
/// key shared by `account_data`, `room_account_data` and
/// `room_tags_revisions` (Synapse `_account_data_id_gen`).
pub const ACCOUNT_DATA_STREAM: &str = "account_data";

/// The `m.ignored_user_list` account-data type, denormalized into
/// `ignored_users`.
pub const IGNORED_USER_LIST_TYPE: &str = "m.ignored_user_list";

/// Writer name stamped into `instance_name`. The design's exact-signature
/// variants cannot know which worker is writing (the parameter lists omit
/// it), so writes are attributed to Synapse's default instance name — the
/// same call `repo::devices` makes. Multi-writer processes that care about
/// per-writer watermarks must extend the signature; nothing CS-visible reads
/// the column.
pub const DEFAULT_WRITER_INSTANCE: &str = "master";

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// Allocate the next account-data stream id (see the module docs).
async fn next_stream_id(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    let mut ids = allocate_ids(db, ACCOUNT_DATA_STREAM, 1, true).await?;
    ids.pop()
        .ok_or_else(|| DbErr::Custom("account_data: allocator returned no id".to_owned()))
}

/// Current account-data stream token: `MAX(stream_positions.stream_id)` over
/// the writers of `account_data` (RESOLVED.md `multiwriter-gap-skip` step 3,
/// `streams::stream_positions::get_current_token`). Never the allocator
/// watermark: `stream_sequences.last_id` can name an id whose transaction has
/// not committed, and a `/sync` `next_batch` minted from it would skip the row
/// forever.
async fn current_token(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    get_current_token(db, ACCOUNT_DATA_STREAM).await
}

fn parse_json(raw: &str) -> Result<JsonValue, DbErr> {
    serde_json::from_str(raw)
        .map_err(|e| DbErr::Custom(format!("account-data content is not JSON: {e}")))
}

fn encode_json(value: &JsonValue) -> Result<String, DbErr> {
    serde_json::to_string(value)
        .map_err(|e| DbErr::Custom(format!("account-data content does not serialize: {e}")))
}

/// Sync `ignored_users` to the `m.ignored_user_list` content (Synapse
/// `_add_account_data_for_user`'s denormalization). Called on every global
/// account-data write; a `'{}'` tombstone clears the rows.
async fn sync_ignored_users(
    db: &impl ConnectionTrait,
    ignorer_user_id: &str,
    content: &JsonValue,
) -> Result<(), DbErr> {
    let previously: Vec<String> = ignored_users::Entity::find()
        .filter(ignored_users::Column::IgnorerUserId.eq(ignorer_user_id))
        .all(db)
        .await?
        .into_iter()
        .map(|m| m.ignored_user_id)
        .collect();

    let currently: std::collections::BTreeSet<String> = content
        .get("ignored_users")
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    let previously_set: std::collections::BTreeSet<String> = previously.into_iter().collect();
    if previously_set == currently {
        return Ok(());
    }

    for stale in previously_set.difference(&currently) {
        ignored_users::Entity::delete_many()
            .filter(ignored_users::Column::IgnorerUserId.eq(ignorer_user_id))
            .filter(ignored_users::Column::IgnoredUserId.eq(stale.as_str()))
            .exec(db)
            .await?;
    }
    for fresh in currently.difference(&previously_set) {
        ignored_users::Entity::insert(ignored_users::ActiveModel {
            ignorer_user_id: Set(ignorer_user_id.to_owned()),
            ignored_user_id: Set(fresh.clone()),
        })
        .on_conflict(
            OnConflict::columns([
                ignored_users::Column::IgnorerUserId,
                ignored_users::Column::IgnoredUserId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec(db)
        .await?;
    }
    Ok(())
}

/// All global account data for a user (`account_data`). Used by sync / export.
pub async fn get_global_account_data_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<BTreeMap<String, JsonValue>, DbErr> {
    let rows = account_data::Entity::find()
        .filter(account_data::Column::UserId.eq(user_id))
        .all(db)
        .await?;
    let mut out = BTreeMap::new();
    for row in rows {
        out.insert(row.account_data_type, parse_json(&row.content)?);
    }
    Ok(out)
}

/// Single global account-data blob by type (GET account_data).
pub async fn get_global_account_data_by_type_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    data_type: &str,
) -> Result<Option<JsonValue>, DbErr> {
    let row = account_data::Entity::find_by_id((user_id.to_owned(), data_type.to_owned()))
        .one(db)
        .await?;
    row.map(|m| parse_json(&m.content)).transpose()
}

/// Stream id of the stored global blob (stream-id bookkeeping).
pub async fn get_latest_stream_id_for_global_account_data_by_type_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    data_type: &str,
) -> Result<Option<i64>, DbErr> {
    let row = account_data::Entity::find_by_id((user_id.to_owned(), data_type.to_owned()))
        .one(db)
        .await?;
    Ok(row.map(|m| m.stream_id))
}

/// Upsert global account data (PUT). Allocates a stream_id and returns the
/// max account-data stream token. Synapse's `add_account_data_for_user`.
/// Denormalizes `m.ignored_user_list` into `ignored_users`.
///
/// Opens its own transaction so the `stream_sequences` bump and the row write
/// commit atomically. Without that, a `/sync` that reads
/// `get_max_allocated` between the two statements would mint a `next_batch`
/// past a row that has not committed and that client would never see the
/// update — Synapse wraps the pair in one `runInteraction`
/// (`account_data.py:_add_account_data_for_user_txn`).
///
/// Callers that already hold a `&DatabaseTransaction` should call
/// [`add_account_data_for_user_txn`] instead, so the account-data write joins
/// their transaction.
pub async fn add_account_data_for_user(
    db: &(impl ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>),
    user_id: &str,
    account_data_type: &str,
    content: &JsonValue,
) -> Result<i64, DbErr> {
    let txn = db.begin().await?;
    let token = add_account_data_for_user_txn(&txn, user_id, account_data_type, content).await?;
    txn.commit().await?;
    Ok(token)
}

/// [`add_account_data_for_user`] inside the caller's transaction.
///
/// The stream-id allocation, the row upsert, the `ignored_users`
/// denormalization, and the writer's `stream_positions` watermark all join
/// `db` — RESOLVED.md `multiwriter-gap-skip` steps 1-2. The caller holds the
/// transaction (and therefore the `stream_sequences` row lock) until commit:
/// `db` must be that `&DatabaseTransaction`, never a bare pool connection.
pub async fn add_account_data_for_user_txn(
    db: &DatabaseTransaction,
    user_id: &str,
    account_data_type: &str,
    content: &JsonValue,
) -> Result<i64, DbErr> {
    let next_id = next_stream_id(db).await?;
    let content_json = encode_json(content)?;
    account_data::Entity::insert(account_data::ActiveModel {
        user_id: Set(user_id.to_owned()),
        account_data_type: Set(account_data_type.to_owned()),
        stream_id: Set(next_id),
        content: Set(content_json),
        instance_name: Set(Some(DEFAULT_WRITER_INSTANCE.to_owned())),
    })
    .on_conflict(
        OnConflict::columns([
            account_data::Column::UserId,
            account_data::Column::AccountDataType,
        ])
        .update_columns([
            account_data::Column::StreamId,
            account_data::Column::Content,
        ])
        .to_owned(),
    )
    .exec(db)
    .await?;

    if account_data_type == IGNORED_USER_LIST_TYPE {
        sync_ignored_users(db, user_id, content).await?;
    }
    advance_stream_position(
        db,
        ACCOUNT_DATA_STREAM,
        DEFAULT_WRITER_INSTANCE,
        next_id,
        true,
    )
    .await?;
    current_token(db).await
}

/// Tombstone global account data by setting content to `'{}'`. Not CS-called
/// in the 166 (no DELETE); kept because Synapse implements removal as a
/// content tombstone rather than a row delete (the row keeps its stream
/// position). Returns the max account-data stream token.
pub async fn remove_account_data_for_user(
    db: &(impl ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>),
    user_id: &str,
    account_data_type: &str,
) -> Result<i64, DbErr> {
    let empty = JsonValue::Object(Default::default());
    add_account_data_for_user(db, user_id, account_data_type, &empty).await
}

/// All per-room account data for a user, keyed room_id then type (sync full
/// dump).
pub async fn get_room_account_data_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<BTreeMap<String, BTreeMap<String, JsonValue>>, DbErr> {
    let rows = room_account_data::Entity::find()
        .filter(room_account_data::Column::UserId.eq(user_id))
        .all(db)
        .await?;
    let mut out: BTreeMap<String, BTreeMap<String, JsonValue>> = BTreeMap::new();
    for row in rows {
        out.entry(row.room_id)
            .or_default()
            .insert(row.account_data_type, parse_json(&row.content)?);
    }
    Ok(out)
}

/// All types of room account data for one (user, room).
pub async fn get_account_data_for_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<BTreeMap<String, JsonValue>, DbErr> {
    let rows = room_account_data::Entity::find()
        .filter(room_account_data::Column::UserId.eq(user_id))
        .filter(room_account_data::Column::RoomId.eq(room_id))
        .all(db)
        .await?;
    let mut out = BTreeMap::new();
    for row in rows {
        out.insert(row.account_data_type, parse_json(&row.content)?);
    }
    Ok(out)
}

/// Single room account-data blob (GET room account_data).
pub async fn get_account_data_for_room_and_type(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
    account_data_type: &str,
) -> Result<Option<JsonValue>, DbErr> {
    let row = room_account_data::Entity::find_by_id((
        user_id.to_owned(),
        room_id.to_owned(),
        account_data_type.to_owned(),
    ))
    .one(db)
    .await?;
    row.map(|m| parse_json(&m.content)).transpose()
}

/// Upsert room account data (PUT). Allocates stream_id; returns the max
/// account-data stream token.
///
/// Opens its own transaction so the stream-id bump and the row write commit
/// together — see [`add_account_data_for_user`] for why that matters to
/// `/sync`'s account-data token.
pub async fn add_account_data_to_room(
    db: &(impl ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>),
    user_id: &str,
    room_id: &str,
    account_data_type: &str,
    content: &JsonValue,
) -> Result<i64, DbErr> {
    let txn = db.begin().await?;
    let token =
        add_account_data_to_room_txn(&txn, user_id, room_id, account_data_type, content).await?;
    txn.commit().await?;
    Ok(token)
}

/// [`add_account_data_to_room`] inside the caller's transaction. Allocation,
/// row upsert, and the `stream_positions` watermark join `db`
/// (multiwriter-gap-skip) — see [`add_account_data_for_user_txn`].
pub async fn add_account_data_to_room_txn(
    db: &DatabaseTransaction,
    user_id: &str,
    room_id: &str,
    account_data_type: &str,
    content: &JsonValue,
) -> Result<i64, DbErr> {
    let next_id = next_stream_id(db).await?;
    room_account_data::Entity::insert(room_account_data::ActiveModel {
        user_id: Set(user_id.to_owned()),
        room_id: Set(room_id.to_owned()),
        account_data_type: Set(account_data_type.to_owned()),
        stream_id: Set(next_id),
        content: Set(encode_json(content)?),
        instance_name: Set(Some(DEFAULT_WRITER_INSTANCE.to_owned())),
    })
    .on_conflict(
        OnConflict::columns([
            room_account_data::Column::UserId,
            room_account_data::Column::RoomId,
            room_account_data::Column::AccountDataType,
        ])
        .update_columns([
            room_account_data::Column::StreamId,
            room_account_data::Column::Content,
        ])
        .to_owned(),
    )
    .exec(db)
    .await?;
    advance_stream_position(
        db,
        ACCOUNT_DATA_STREAM,
        DEFAULT_WRITER_INSTANCE,
        next_id,
        true,
    )
    .await?;
    current_token(db).await
}

/// Tombstone room account data (content `'{}'`). Same tombstone convention as
/// [`remove_account_data_for_user`]. Returns the max account-data stream
/// token.
pub async fn remove_account_data_for_room(
    db: &(impl ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>),
    user_id: &str,
    room_id: &str,
    account_data_type: &str,
) -> Result<i64, DbErr> {
    let empty = JsonValue::Object(Default::default());
    add_account_data_to_room(db, user_id, room_id, account_data_type, &empty).await
}

/// All tags for a user, keyed room_id then tag (sync tags).
pub async fn get_tags_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<BTreeMap<String, BTreeMap<String, JsonValue>>, DbErr> {
    let rows = room_tags::Entity::find()
        .filter(room_tags::Column::UserId.eq(user_id))
        .all(db)
        .await?;
    let mut out: BTreeMap<String, BTreeMap<String, JsonValue>> = BTreeMap::new();
    for row in rows {
        out.entry(row.room_id)
            .or_default()
            .insert(row.tag, parse_json(&row.content)?);
    }
    Ok(out)
}

/// Tags for one (user, room) (GET tags).
pub async fn get_tags_for_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<BTreeMap<String, JsonValue>, DbErr> {
    let rows = room_tags::Entity::find()
        .filter(room_tags::Column::UserId.eq(user_id))
        .filter(room_tags::Column::RoomId.eq(room_id))
        .all(db)
        .await?;
    let mut out = BTreeMap::new();
    for row in rows {
        out.insert(row.tag, parse_json(&row.content)?);
    }
    Ok(out)
}

/// Bump the (user, room) tag revision to `next_id` (Synapse
/// `_update_revision_txn`).
async fn update_tag_revision(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
    next_id: i64,
) -> Result<(), DbErr> {
    room_tags_revisions::Entity::insert(room_tags_revisions::ActiveModel {
        user_id: Set(user_id.to_owned()),
        room_id: Set(room_id.to_owned()),
        stream_id: Set(next_id),
        instance_name: Set(Some(DEFAULT_WRITER_INSTANCE.to_owned())),
    })
    .on_conflict(
        OnConflict::columns([
            room_tags_revisions::Column::UserId,
            room_tags_revisions::Column::RoomId,
        ])
        .update_column(room_tags_revisions::Column::StreamId)
        .to_owned(),
    )
    .exec(db)
    .await?;
    Ok(())
}

/// Upsert `room_tags` row and bump `room_tags_revisions.stream_id`. Returns
/// the max account-data stream token (Synapse `add_tag_to_room`).
///
/// Opens its own transaction so the stream-id bump, the tag row, and the
/// revision row commit together — see [`add_account_data_for_user`].
pub async fn add_tag_to_room(
    db: &(impl ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>),
    user_id: &str,
    room_id: &str,
    tag: &str,
    content: &JsonValue,
) -> Result<i64, DbErr> {
    let txn = db.begin().await?;
    let token = add_tag_to_room_txn(&txn, user_id, room_id, tag, content).await?;
    txn.commit().await?;
    Ok(token)
}

/// [`add_tag_to_room`] inside the caller's transaction. Allocation, the tag
/// row, the revision row, and the `stream_positions` watermark join `db`
/// (multiwriter-gap-skip) — see [`add_account_data_for_user_txn`].
pub async fn add_tag_to_room_txn(
    db: &DatabaseTransaction,
    user_id: &str,
    room_id: &str,
    tag: &str,
    content: &JsonValue,
) -> Result<i64, DbErr> {
    let next_id = next_stream_id(db).await?;
    room_tags::Entity::insert(room_tags::ActiveModel {
        user_id: Set(user_id.to_owned()),
        room_id: Set(room_id.to_owned()),
        tag: Set(tag.to_owned()),
        content: Set(encode_json(content)?),
    })
    .on_conflict(
        OnConflict::columns([
            room_tags::Column::UserId,
            room_tags::Column::RoomId,
            room_tags::Column::Tag,
        ])
        .update_column(room_tags::Column::Content)
        .to_owned(),
    )
    .exec(db)
    .await?;
    update_tag_revision(db, user_id, room_id, next_id).await?;
    advance_stream_position(
        db,
        ACCOUNT_DATA_STREAM,
        DEFAULT_WRITER_INSTANCE,
        next_id,
        true,
    )
    .await?;
    current_token(db).await
}

/// Delete `room_tags` row and bump `room_tags_revisions.stream_id`. Returns
/// the max account-data stream token (Synapse `remove_tag_from_room`).
///
/// Opens its own transaction so the stream-id bump, the tag delete, and the
/// revision row commit together — see [`add_account_data_for_user`].
pub async fn remove_tag_from_room(
    db: &(impl ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>),
    user_id: &str,
    room_id: &str,
    tag: &str,
) -> Result<i64, DbErr> {
    let txn = db.begin().await?;
    let token = remove_tag_from_room_txn(&txn, user_id, room_id, tag).await?;
    txn.commit().await?;
    Ok(token)
}

/// [`remove_tag_from_room`] inside the caller's transaction. Allocation, the
/// tag delete, the revision row, and the `stream_positions` watermark join
/// `db` (multiwriter-gap-skip) — see [`add_account_data_for_user_txn`].
pub async fn remove_tag_from_room_txn(
    db: &DatabaseTransaction,
    user_id: &str,
    room_id: &str,
    tag: &str,
) -> Result<i64, DbErr> {
    let next_id = next_stream_id(db).await?;
    room_tags::Entity::delete_many()
        .filter(room_tags::Column::UserId.eq(user_id))
        .filter(room_tags::Column::RoomId.eq(room_id))
        .filter(room_tags::Column::Tag.eq(tag))
        .exec(db)
        .await?;
    update_tag_revision(db, user_id, room_id, next_id).await?;
    advance_stream_position(
        db,
        ACCOUNT_DATA_STREAM,
        DEFAULT_WRITER_INSTANCE,
        next_id,
        true,
    )
    .await?;
    current_token(db).await
}

/// Batch global account-data stream rows in `(last_id, current_id]`
/// (replication / account_data stream consumers). Rows are
/// `(stream_id, user_id, account_data_type)` — Synapse
/// `get_updated_global_account_data`.
pub async fn get_updated_global_account_data(
    db: &impl ConnectionTrait,
    last_id: i64,
    current_id: i64,
    limit: i64,
) -> Result<Vec<(i64, String, String)>, DbErr> {
    if last_id == current_id {
        return Ok(Vec::new());
    }
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT stream_id, user_id, account_data_type FROM account_data
             WHERE ? < stream_id AND stream_id <= ?
             ORDER BY stream_id ASC LIMIT ?",
            vec![last_id.into(), current_id.into(), limit.into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
        ));
    }
    Ok(out)
}

/// Global account data for one user with `stream_id >` the given token (sync).
/// StreamChangeCache shortcuts are process-local and forbidden; this queries
/// SQL. Synapse `get_updated_global_account_data_for_user`.
pub async fn get_updated_global_account_data_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    stream_id: i64,
) -> Result<BTreeMap<String, JsonValue>, DbErr> {
    let rows = account_data::Entity::find()
        .filter(account_data::Column::UserId.eq(user_id))
        .filter(account_data::Column::StreamId.gt(stream_id))
        .all(db)
        .await?;
    let mut out = BTreeMap::new();
    for row in rows {
        out.insert(row.account_data_type, parse_json(&row.content)?);
    }
    Ok(out)
}

/// Batch room account-data stream rows in range. Rows are
/// `(stream_id, user_id, room_id, account_data_type)` — Synapse
/// `get_updated_room_account_data`.
pub async fn get_updated_room_account_data(
    db: &impl ConnectionTrait,
    last_id: i64,
    current_id: i64,
    limit: i64,
) -> Result<Vec<(i64, String, String, String)>, DbErr> {
    if last_id == current_id {
        return Ok(Vec::new());
    }
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT stream_id, user_id, room_id, account_data_type FROM room_account_data
             WHERE ? < stream_id AND stream_id <= ?
             ORDER BY stream_id ASC LIMIT ?",
            vec![last_id.into(), current_id.into(), limit.into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
            row.try_get_by_index(3)?,
        ));
    }
    Ok(out)
}

/// Room account data for one user since `stream_id` (sync). Synapse
/// `get_updated_room_account_data_for_user`.
pub async fn get_updated_room_account_data_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    stream_id: i64,
) -> Result<BTreeMap<String, BTreeMap<String, JsonValue>>, DbErr> {
    let rows = room_account_data::Entity::find()
        .filter(room_account_data::Column::UserId.eq(user_id))
        .filter(room_account_data::Column::StreamId.gt(stream_id))
        .all(db)
        .await?;
    let mut out: BTreeMap<String, BTreeMap<String, JsonValue>> = BTreeMap::new();
    for row in rows {
        out.entry(row.room_id)
            .or_default()
            .insert(row.account_data_type, parse_json(&row.content)?);
    }
    Ok(out)
}

/// Room account data for one user and room in a stream range
/// (`> from_stream_id`, `<= to_stream_id`) (initial sync). Synapse
/// `get_updated_room_account_data_for_user_for_room`.
pub async fn get_updated_room_account_data_for_user_for_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<BTreeMap<String, JsonValue>, DbErr> {
    let rows = room_account_data::Entity::find()
        .filter(room_account_data::Column::UserId.eq(user_id))
        .filter(room_account_data::Column::RoomId.eq(room_id))
        .filter(room_account_data::Column::StreamId.gt(from_stream_id))
        .filter(room_account_data::Column::StreamId.lte(to_stream_id))
        .all(db)
        .await?;
    let mut out = BTreeMap::new();
    for row in rows {
        out.insert(row.account_data_type, parse_json(&row.content)?);
    }
    Ok(out)
}

/// Tags for rooms whose revision changed since `stream_id` for one user (sync
/// `m.tag`). Synapse `get_updated_tags`: the changed room set comes from
/// `room_tags_revisions`, the payloads from `room_tags`.
pub async fn get_updated_tags(
    db: &impl ConnectionTrait,
    user_id: &str,
    stream_id: i64,
) -> Result<BTreeMap<String, BTreeMap<String, JsonValue>>, DbErr> {
    let revisions = room_tags_revisions::Entity::find()
        .filter(room_tags_revisions::Column::UserId.eq(user_id))
        .filter(room_tags_revisions::Column::StreamId.gt(stream_id))
        .all(db)
        .await?;
    if revisions.is_empty() {
        return Ok(BTreeMap::new());
    }
    let all_tags = get_tags_for_user(db, user_id).await?;
    let mut out = BTreeMap::new();
    for rev in revisions {
        let tags = all_tags.get(&rev.room_id).cloned().unwrap_or_default();
        out.insert(rev.room_id, tags);
    }
    Ok(out)
}

/// Batch `room_tags_revisions` rows in range (replication / stream
/// consumers). Synapse `get_all_updated_tags`: returns
/// `(rows, upto_token, limited)` where `rows` are
/// `(stream_id, user_id, room_id)` and `upto_token` is the last returned
/// stream_id when the limit truncated the range, else `current_id`.
pub async fn get_all_updated_tags(
    db: &impl ConnectionTrait,
    last_id: i64,
    current_id: i64,
    limit: i64,
) -> Result<(Vec<(i64, String, String)>, i64, bool), DbErr> {
    if last_id == current_id {
        return Ok((Vec::new(), current_id, false));
    }
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT stream_id, user_id, room_id FROM room_tags_revisions
             WHERE ? < stream_id AND stream_id <= ?
             ORDER BY stream_id ASC LIMIT ?",
            vec![last_id.into(), current_id.into(), limit.into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
        ));
    }
    let mut upto_token = current_id;
    let mut limited = false;
    if out.len() as i64 >= limit && limit > 0 {
        upto_token = out.last().map(|r| r.0).unwrap_or(current_id);
        limited = true;
    }
    Ok((out, upto_token, limited))
}

/// Whether `room_tags_revisions` advanced for (user, room) in
/// `(from_stream_id, to_stream_id]`. Synapse `has_tags_changed_for_room`.
pub async fn has_tags_changed_for_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<bool, DbErr> {
    let row = room_tags_revisions::Entity::find_by_id((user_id.to_owned(), room_id.to_owned()))
        .one(db)
        .await?;
    Ok(match row {
        Some(row) => row.stream_id > from_stream_id && row.stream_id <= to_stream_id,
        None => false,
    })
}

/// Fetch a stored filter by id (GET filter). Synapse `get_user_filter`.
pub async fn get_user_filter(
    db: &impl ConnectionTrait,
    user_id: &str,
    filter_id: i64,
) -> Result<Option<JsonValue>, DbErr> {
    let row = user_filters::Entity::find_by_id((user_id.to_owned(), filter_id))
        .one(db)
        .await?;
    row.map(|m| parse_json(&m.filter_json)).transpose()
}

/// Create filter: return the id of the existing row with an equal
/// `filter_json` (byte-equality of the canonical encoding, Synapse
/// `add_user_filter`); else `MAX(filter_id) + 1` INSERT. Retries a unique-key
/// race up to 5 times (two concurrent creates), exactly like Synapse. Does
/// not use a stream.
pub async fn add_user_filter(
    db: &impl ConnectionTrait,
    user_id: &str,
    user_filter: &JsonValue,
) -> Result<i64, DbErr> {
    let filter_json = encode_json(user_filter)?;

    let mut attempts = 0;
    loop {
        // Dedup: an equal canonical encoding returns the existing id.
        let existing = user_filters::Entity::find()
            .filter(user_filters::Column::UserId.eq(user_id))
            .filter(user_filters::Column::FilterJson.eq(filter_json.clone()))
            .one(db)
            .await?;
        if let Some(row) = existing {
            return Ok(row.filter_id);
        }

        let max_id: Option<i64> = {
            let row = db
                .query_one_raw(stmt(
                    db,
                    "SELECT MAX(filter_id) FROM user_filters WHERE user_id = ?",
                    vec![user_id.into()],
                ))
                .await?;
            match row {
                Some(row) => row.try_get_by_index(0)?,
                None => None,
            }
        };
        let filter_id = max_id.map(|m| m + 1).unwrap_or(0);

        let inserted = user_filters::Entity::insert(user_filters::ActiveModel {
            user_id: Set(user_id.to_owned()),
            filter_id: Set(filter_id),
            filter_json: Set(filter_json.clone()),
        })
        .exec(db)
        .await;

        match inserted {
            Ok(_) => return Ok(filter_id),
            Err(err) if is_unique_violation(&err) => {
                attempts += 1;
                if attempts >= 5 {
                    return Err(DbErr::Custom("could not generate a filter id".to_owned()));
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// True when `err` is a unique-key / primary-key violation.
fn is_unique_violation(err: &DbErr) -> bool {
    matches!(
        err.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    )
}

/// Hard-delete the account-data rows of a deactivated user (Synapse
/// `_purge_account_data_for_user_txn`): `account_data`, `room_account_data`,
/// `ignored_users` where the user is the *ignorer* (rows where they are the
/// ignoree belong to other users and stay), and the push-rule cache tables
/// (`push_rules`, `push_rules_enable`, `push_rules_stream`) — Synapse purges
/// those here too. `user_filters` and `room_tags*` are left alone, matching
/// Synapse's function exactly.
pub async fn purge_account_data_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<(), DbErr> {
    account_data::Entity::delete_many()
        .filter(account_data::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    room_account_data::Entity::delete_many()
        .filter(room_account_data::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    ignored_users::Entity::delete_many()
        .filter(ignored_users::Column::IgnorerUserId.eq(user_id))
        .exec(db)
        .await?;
    for (sql, col) in [
        ("DELETE FROM push_rules WHERE user_name = ?", "user_name"),
        (
            "DELETE FROM push_rules_enable WHERE user_name = ?",
            "user_name",
        ),
        ("DELETE FROM push_rules_stream WHERE user_id = ?", "user_id"),
    ] {
        let _ = col;
        db.execute_raw(stmt(db, sql, vec![user_id.into()])).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage against SQLite in-memory running the real
    //! 0700_streams + 0900_account_data DDL: stream allocation, the
    //! ignored_users denormalization, tag revisions, filter dedup, and the
    //! stream-window queries.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1900_membership_projection.sql"),
            include_str!("../migrations/0900_account_data.sql"),
            include_str!("../migrations/1300_push.sql"),
        ] {
            let body: String = file
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            for chunk in body.split(';') {
                let chunk = chunk.trim();
                if chunk.is_empty() {
                    continue;
                }
                db.execute_unprepared(chunk).await.expect("migration");
            }
        }
        db
    }

    #[tokio::test]
    async fn global_account_data_round_trip() {
        let db = test_db().await;

        let tok1 = add_account_data_for_user(
            &db,
            "@a:hs",
            "m.direct",
            &serde_json::json!({"@b:hs": ["!r:hs"]}),
        )
        .await
        .unwrap();
        assert_eq!(tok1, 1, "first allocation from the account_data sequence");

        let all = get_global_account_data_for_user(&db, "@a:hs")
            .await
            .unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all["m.direct"]["@b:hs"][0], "!r:hs");

        let one = get_global_account_data_by_type_for_user(&db, "@a:hs", "m.direct")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one["@b:hs"][0], "!r:hs");

        let sid =
            get_latest_stream_id_for_global_account_data_by_type_for_user(&db, "@a:hs", "m.direct")
                .await
                .unwrap();
        assert_eq!(sid, Some(1));

        // Upsert moves the same (user, type) row forward.
        let tok2 = add_account_data_for_user(&db, "@a:hs", "m.direct", &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(tok2, 2);
        let sid =
            get_latest_stream_id_for_global_account_data_by_type_for_user(&db, "@a:hs", "m.direct")
                .await
                .unwrap();
        assert_eq!(sid, Some(2), "same row, new stream id");

        // Tombstone keeps the row.
        let tok3 = remove_account_data_for_user(&db, "@a:hs", "m.direct")
            .await
            .unwrap();
        assert_eq!(tok3, 3);
        let one = get_global_account_data_by_type_for_user(&db, "@a:hs", "m.direct")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one, serde_json::json!({}));
    }

    #[tokio::test]
    async fn ignored_users_denormalize_on_every_write() {
        let db = test_db().await;

        add_account_data_for_user(
            &db,
            "@a:hs",
            IGNORED_USER_LIST_TYPE,
            &serde_json::json!({"ignored_users": {"@b:hs": {}, "@c:hs": {}}}),
        )
        .await
        .unwrap();

        let mut ignored: Vec<String> = ignored_users::Entity::find()
            .filter(ignored_users::Column::IgnorerUserId.eq("@a:hs"))
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.ignored_user_id)
            .collect();
        ignored.sort();
        assert_eq!(ignored, vec!["@b:hs".to_owned(), "@c:hs".to_owned()]);

        // Shrinking the list deletes stale rows.
        add_account_data_for_user(
            &db,
            "@a:hs",
            IGNORED_USER_LIST_TYPE,
            &serde_json::json!({"ignored_users": {"@c:hs": {}}}),
        )
        .await
        .unwrap();
        let ignored: Vec<String> = ignored_users::Entity::find()
            .filter(ignored_users::Column::IgnorerUserId.eq("@a:hs"))
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.ignored_user_id)
            .collect();
        assert_eq!(ignored, vec!["@c:hs".to_owned()]);

        // The '{}' tombstone clears the denormalization.
        remove_account_data_for_user(&db, "@a:hs", IGNORED_USER_LIST_TYPE)
            .await
            .unwrap();
        let count = ignored_users::Entity::find()
            .filter(ignored_users::Column::IgnorerUserId.eq("@a:hs"))
            .all(&db)
            .await
            .unwrap()
            .len();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn room_account_data_and_tags() {
        let db = test_db().await;

        let tok = add_account_data_to_room(
            &db,
            "@a:hs",
            "!r:hs",
            "m.fully_read",
            &serde_json::json!({"event_id": "$e"}),
        )
        .await
        .unwrap();
        assert_eq!(tok, 1);
        let got = get_account_data_for_room_and_type(&db, "@a:hs", "!r:hs", "m.fully_read")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got["event_id"], "$e");
        let by_room = get_room_account_data_for_user(&db, "@a:hs").await.unwrap();
        assert_eq!(by_room["!r:hs"]["m.fully_read"]["event_id"], "$e");
        let per_room = get_account_data_for_room(&db, "@a:hs", "!r:hs")
            .await
            .unwrap();
        assert_eq!(per_room.len(), 1);

        // Tags share the account_data stream and bump the per-room revision.
        let tok = add_tag_to_room(&db, "@a:hs", "!r:hs", "m.favourite", &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(tok, 2);
        let tok = add_tag_to_room(
            &db,
            "@a:hs",
            "!r:hs",
            "u.work",
            &serde_json::json!({"order": 1}),
        )
        .await
        .unwrap();
        assert_eq!(tok, 3);

        let tags = get_tags_for_room(&db, "@a:hs", "!r:hs").await.unwrap();
        assert_eq!(tags.len(), 2);
        assert_eq!(tags["u.work"]["order"], 1);
        let all = get_tags_for_user(&db, "@a:hs").await.unwrap();
        assert_eq!(all["!r:hs"].len(), 2);

        let tok = remove_tag_from_room(&db, "@a:hs", "!r:hs", "m.favourite")
            .await
            .unwrap();
        assert_eq!(tok, 4);
        let tags = get_tags_for_room(&db, "@a:hs", "!r:hs").await.unwrap();
        assert_eq!(tags.len(), 1);

        assert!(
            has_tags_changed_for_room(&db, "@a:hs", "!r:hs", 1, 4)
                .await
                .unwrap()
        );
        assert!(
            !has_tags_changed_for_room(&db, "@a:hs", "!r:hs", 4, 9)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn stream_windows_and_tag_batches() {
        let db = test_db().await;
        add_account_data_for_user(&db, "@a:hs", "t1", &serde_json::json!({"n": 1}))
            .await
            .unwrap();
        add_account_data_for_user(&db, "@b:hs", "t2", &serde_json::json!({"n": 2}))
            .await
            .unwrap();
        add_account_data_to_room(&db, "@a:hs", "!r:hs", "t3", &serde_json::json!({"n": 3}))
            .await
            .unwrap();
        add_tag_to_room(&db, "@a:hs", "!r:hs", "m.fav", &serde_json::json!({}))
            .await
            .unwrap();

        let rows = get_updated_global_account_data(&db, 0, 4, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], (1, "@a:hs".to_owned(), "t1".to_owned()));

        let rows = get_updated_room_account_data(&db, 0, 4, 10).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].3, "t3");

        let up = get_updated_global_account_data_for_user(&db, "@a:hs", 0)
            .await
            .unwrap();
        assert_eq!(up.len(), 1);
        let up = get_updated_room_account_data_for_user(&db, "@a:hs", 0)
            .await
            .unwrap();
        assert_eq!(up["!r:hs"].len(), 1);
        let up = get_updated_room_account_data_for_user_for_room(&db, "@a:hs", "!r:hs", 0, 4)
            .await
            .unwrap();
        assert_eq!(up.len(), 1);

        let up = get_updated_tags(&db, "@a:hs", 0).await.unwrap();
        assert_eq!(up["!r:hs"].len(), 1);

        let (rows, upto, limited) = get_all_updated_tags(&db, 0, 4, 10).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((upto, limited), (4, false));
        let (rows, upto, limited) = get_all_updated_tags(&db, 0, 4, 1).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((upto, limited), (4, true));
    }

    #[tokio::test]
    async fn user_filter_dedup_and_ids() {
        let db = test_db().await;

        let id1 = add_user_filter(
            &db,
            "@a:hs",
            &serde_json::json!({"room": {"timeline": {"limit": 10}}}),
        )
        .await
        .unwrap();
        assert_eq!(id1, 0, "first filter of a user is id 0 (Synapse)");
        let again = add_user_filter(
            &db,
            "@a:hs",
            &serde_json::json!({"room": {"timeline": {"limit": 10}}}),
        )
        .await
        .unwrap();
        assert_eq!(again, id1, "byte-identical filter reuses the id");

        let id2 = add_user_filter(
            &db,
            "@a:hs",
            &serde_json::json!({"room": {"timeline": {"limit": 20}}}),
        )
        .await
        .unwrap();
        assert_eq!(id2, 1, "MAX(filter_id) + 1");

        let got = get_user_filter(&db, "@a:hs", id2).await.unwrap().unwrap();
        assert_eq!(got["room"]["timeline"]["limit"], 20);
        assert!(get_user_filter(&db, "@a:hs", 99).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn purge_clears_the_synapse_set() {
        let db = test_db().await;
        add_account_data_for_user(&db, "@a:hs", "t", &serde_json::json!({}))
            .await
            .unwrap();
        add_account_data_to_room(&db, "@a:hs", "!r:hs", "t", &serde_json::json!({}))
            .await
            .unwrap();
        add_account_data_for_user(
            &db,
            "@a:hs",
            IGNORED_USER_LIST_TYPE,
            &serde_json::json!({"ignored_users": {"@b:hs": {}}}),
        )
        .await
        .unwrap();
        add_account_data_for_user(&db, "@b:hs", "t", &serde_json::json!({}))
            .await
            .unwrap();

        purge_account_data_for_user(&db, "@a:hs").await.unwrap();

        assert!(
            get_global_account_data_for_user(&db, "@a:hs")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            get_room_account_data_for_user(&db, "@a:hs")
                .await
                .unwrap()
                .is_empty()
        );
        let count = ignored_users::Entity::find()
            .filter(ignored_users::Column::IgnorerUserId.eq("@a:hs"))
            .all(&db)
            .await
            .unwrap()
            .len();
        assert_eq!(count, 0);
        assert_eq!(
            get_global_account_data_for_user(&db, "@b:hs")
                .await
                .unwrap()
                .len(),
            1,
            "other users' rows stay"
        );
    }

    #[tokio::test]
    async fn allocation_rolls_back_with_the_caller() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        add_account_data_for_user(&txn, "@a:hs", "t", &serde_json::json!({}))
            .await
            .unwrap();
        txn.rollback().await.unwrap();

        // The rolled-back id came back with the transaction.
        assert_eq!(current_token(&db).await.unwrap(), 0);
        let tok = add_account_data_for_user(&db, "@a:hs", "t", &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(tok, 1);
    }
}
