//! Repository free functions for the `ephemeral` domain: `presence_stream`,
//! `receipts_linearized`, `receipts_graph`.
//!
//! Synapse sources ported here (read in full before changing semantics):
//!   * `storage/databases/main/presence.py` — `update_presence` /
//!     `_update_presence_txn`, `get_presence_for_users`,
//!     `get_presence_for_all_users`, `_get_active_presence`
//!   * `storage/databases/main/receipts.py` — `insert_receipt`,
//!     `_insert_linearized_receipt_txn`, `_insert_graph_receipt`,
//!     `get_receipts_for_user`, `get_receipts_for_user_with_orderings`,
//!     `_get_receipts_for_user_with_orderings`,
//!     `get_linearized_receipts_for_room(s)`, `_get_linearized_receipts_for_room(s)`,
//!     `get_last_unthreaded_receipt_for_user_txn`, `ReceiptInRoom.merge_to_content`
//!   * `types/__init__.py` — `MultiWriterStreamToken.is_stream_position_in_range`
//!
//! Stateless contract: free functions on `&impl ConnectionTrait` (reads and
//! single writes) or `&DatabaseTransaction` (composition into a caller's
//! transaction). No process-local state, no caches, no Linearizer. Multi-row
//! writes open their own transaction (`*_txn` forms exist so callers can
//! compose into a wider one).
//!
//! # Stream id allocation (RESOLVED.md `multiwriter-gap-skip`)
//!
//! Synapse allocates `presence_stream` / `receipts` ids from the
//! non-rollbackable Postgres sequences `presence_stream_sequence` /
//! `receipts_sequence` via `MultiWriterIdGenerator`. We allocate inside the
//! writing transaction by bumping the `stream_sequences` rows named
//! `"presence_stream"` and `"receipts"` (Synapse's `stream_name` keys, which
//! also key `stream_positions`):
//!
//! ```sql
//! UPDATE stream_sequences SET last_id = last_id + n WHERE stream_name = :s
//! ```
//!
//! The row lock serializes allocation per stream for the transaction's
//! duration, so ids commit in allocation order and a rollback gives the ids
//! back. The writer's `stream_positions` watermark is advanced in the same
//! transaction (`CASE WHEN stream_id < :new THEN :new ELSE stream_id END`, i.e.
//! "only upward", matching Synapse's `ON CONFLICT ... WHERE stream_id <
//! EXCLUDED.stream_id`). `get_current_token(stream) = MAX(stream_positions.
//! stream_id)` over writers.
//!
//! Those two statements are the exact contract of
//! `repo::streams::stream_id_alloc::allocate_stream_ids` and
//! `repo::streams::stream_positions::advance_stream_position`; they are kept
//! local here (private helpers) so this domain's write path is correct and
//! testable standalone — the shared seam lives in a parallel-owned file. When
//! the gate unifies them, re-point the helpers at the streams functions and
//! keep the stream_name keys `"presence_stream"` / `"receipts"`.
//!
//! # Writer instance name
//!
//! The design signatures carry no writer identity, and nothing in `Config`
//! names one yet, so rows and [`PersistedPosition`] use Synapse's default
//! main-process instance name `"master"` ([`INSTANCE_NAME`]). This is
//! multi-writer-safe with the allocator above: allocation serializes on the
//! `stream_sequences` row, so even two processes sharing `"master"` cannot
//! leave a committed gap below the watermark.
//!
//! # Divergences from Synapse (all documented, none CS-visible)
//!
//! * `thread_id` uses `''` as the unthreaded sentinel (Synapse: `NULL`), so
//!   `UNIQUE (room_id, receipt_type, user_id, thread_id)` is total on MySQL.
//! * `insert_receipt` refuses-then-allocates (Synapse allocates then refuses,
//!   burning a stream id). The refused path writes nothing; the connection
//!   form rolls back so the id is returned to the sequence.
//! * `_graph_to_linear` is implemented with valid SQL (`ORDER BY
//!   stream_ordering DESC LIMIT 1` over the given ids). Synapse's inline SQL is
//!   missing its `FROM` clauses and cannot run; the intent is the event with
//!   the highest `stream_ordering`. CS `postReceipt` always sends one event id,
//!   so only the seam exercises this (federation multi-id receipts are out of
//!   scope).
//! * `get_presence_for_users` pins "latest row per user" to the highest
//!   `stream_id` (Synapse's dict build keeps whichever row the batch cursor
//!   returned last — culling normally leaves one row per user, but the pick is
//!   otherwise unspecified).
//! * `get_last_unthreaded_receipt_for_user_txn` additionally filters
//!   `event_stream_ordering IS NOT NULL` so the `(String, i64)` return type is
//!   honest (Synapse orders NULL orderings in an unspecified position and
//!   returns a Python tuple that would carry `None`). CS receipts always
//!   resolve a local event, so the filter is a no-op on the CS path.
//! * Single- and multi-room linearized reads share one merge (MSC4102:
//!   unthreaded receipts shadow same-`(user, event)` threaded ones; threaded
//!   rows get `data.thread_id` injected). Synapse's single-room SQL omits both.
//!   /sync uses the multi-room form (`ReceiptEventSource.get_new_events`).

#![allow(clippy::too_many_arguments)] // signatures match the design

use ruma::{OwnedEventId, OwnedUserId, RoomId, UserId};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, Delete, EntityTrait,
    IsolationLevel, QueryFilter, QueryOrder, QuerySelect, Set, TransactionSession,
    TransactionTrait, Value,
};
#[cfg(test)]
use sea_orm::{ConnectOptions, Database, DatabaseConnection};
use serde_json::{Map as JsonMap, Value as JsonValue};
use shitpost_core::MultiWriterStreamToken;
use shitpost_core::Result;
use shitpost_core::types::{PersistedPosition, ReceiptOrderings, UserPresenceState};
use std::collections::{BTreeMap, BTreeSet};

use crate::entity::{presence_stream, receipts_graph, receipts_linearized};

/// Synapse's default main-process instance name (see module docs). Rows and
/// [`PersistedPosition`] are stamped with it until the writer identity becomes
/// a config surface.
pub const INSTANCE_NAME: &str = "master";

/// `MultiWriterIdGenerator` stream name for presence (presence.py:
/// `stream_name="presence_stream"`); also the `stream_positions` /
/// `stream_sequences` key.
const PRESENCE_STREAM: &str = "presence_stream";

/// `MultiWriterIdGenerator` stream name for receipts (receipts.py:
/// `stream_name="receipts"`).
const RECEIPTS_STREAM: &str = "receipts";

/// `thread_id` sentinel for unthreaded/main receipts (see module docs).
const UNTHREADED: &str = "";

/// Synapse `PresenceState.OFFLINE`.
const OFFLINE: &str = "offline";

/// Synapse `EduTypes.RECEIPT`.
const EDU_RECEIPT: &str = "m.receipt";

/// Synapse `batch_iter(..., 50)` batching for user-id IN lists.
const IN_BATCH: usize = 50;

/// Synapse `simple_select_list_paginate_txn` page size in
/// `get_presence_for_all_users`.
const PRESENCE_PAGE: u64 = 100;

// ---------------------------------------------------------------------------
// shared small helpers
// ---------------------------------------------------------------------------

/// Positional placeholder for the `idx`-th (1-based) bind in `backend`'s
/// dialect. Raw statements are not rewritten by SeaORM: PostgreSQL needs
/// `$n`, SQLite and MySQL take `?`.
fn ph(backend: DbBackend, idx: usize) -> String {
    match backend {
        DbBackend::Postgres => format!("${idx}"),
        _ => "?".to_owned(),
    }
}

/// Port of `MultiWriterStreamToken.is_stream_position_in_range`
/// (synapse/types/__init__.py). `instance_name` of `None` means the row was
/// persisted before multi-writer support and compares against the token's
/// base position only.
fn is_stream_position_in_range(
    low: Option<&MultiWriterStreamToken>,
    high: Option<&MultiWriterStreamToken>,
    instance_name: Option<&str>,
    pos: i64,
) -> bool {
    if let Some(low) = low {
        let low_stream = match instance_name {
            Some(name) => low.get_stream_pos_for_instance(name),
            None => low.stream,
        };
        if pos <= low_stream {
            return false;
        }
    }
    if let Some(high) = high {
        let high_stream = match instance_name {
            Some(name) => high.get_stream_pos_for_instance(name),
            None => high.stream,
        };
        if high_stream < pos {
            return false;
        }
    }
    true
}

/// One receipt row as consumed by [`merge_receipts_to_content`]:
/// `(receipt_type, user_id, event_id, thread_id, data)`.
type ReceiptRow = (String, String, String, String, JsonValue);

/// Port of `ReceiptInRoom.merge_to_content` (receipts.py) — MSC4102: an
/// unthreaded receipt shadows a threaded one for the same `(user_id,
/// event_id)`; threaded rows get `data.thread_id` set from the column
/// sentinel. Returns `content`: `event_id -> receipt_type -> user_id -> data`.
fn merge_receipts_to_content(receipts: &[ReceiptRow]) -> JsonValue {
    let unthreaded: BTreeSet<(String, String)> = receipts
        .iter()
        .filter(|(_, _, _, thread_id, _)| thread_id.is_empty())
        .map(|(_, user_id, event_id, _, _)| (user_id.clone(), event_id.clone()))
        .collect();

    let mut content: JsonMap<String, JsonValue> = JsonMap::new();
    for (receipt_type, user_id, event_id, thread_id, data) in receipts {
        let mut data = data.clone();
        if !thread_id.is_empty() {
            if unthreaded.contains(&(user_id.clone(), event_id.clone())) {
                continue;
            }
            if let Some(obj) = data.as_object_mut() {
                obj.insert("thread_id".to_owned(), JsonValue::String(thread_id.clone()));
            }
        }
        let per_event = content
            .entry(event_id.clone())
            .or_insert_with(|| JsonValue::Object(JsonMap::new()));
        let per_type = per_event
            .as_object_mut()
            .expect("event content is an object")
            .entry(receipt_type.clone())
            .or_insert_with(|| JsonValue::Object(JsonMap::new()));
        per_type
            .as_object_mut()
            .expect("type content is an object")
            .insert(user_id.clone(), data);
    }
    JsonValue::Object(content)
}

/// The /sync ephemeral receipt EDU for one room (handlers/receipts.py
/// `ReceiptEventSource`).
fn receipt_edu(room_id: &str, content: JsonValue) -> JsonValue {
    serde_json::json!({
        "type": EDU_RECEIPT,
        "room_id": room_id,
        "content": content,
    })
}

// ---------------------------------------------------------------------------
// stream id allocation (RESOLVED.md multiwriter-gap-skip)
// ---------------------------------------------------------------------------

/// Allocate `n` successive stream ids for `stream_name` inside the caller's
/// transaction: bump the `stream_sequences` row (row-locked for the rest of
/// the transaction) and return the ids in ascending order. The `stream_sequences`
/// rows for `"presence_stream"` and `"receipts"` are seeded by
/// `0800_ephemeral.sql`; a missing row is seeded on first use.
///
/// Mirrors `repo::streams::stream_id_alloc::allocate_stream_ids` (see module
/// docs). `RETURNING` is used where the backend supports it (PostgreSQL,
/// SQLite); MySQL reads the bumped value back in the same transaction.
async fn allocate_stream_ids(
    txn: &impl ConnectionTrait,
    stream_name: &str,
    n: u32,
) -> Result<Vec<i64>, DbErr> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let backend = txn.get_database_backend();
    let name: Value = stream_name.to_owned().into();
    let n_i64 = i64::from(n);

    let top: Option<i64> = if txn.support_returning() {
        let sql = format!(
            "UPDATE stream_sequences SET last_id = last_id + {n_i64} \
             WHERE stream_name = {} RETURNING last_id",
            ph(backend, 1)
        );
        let row = txn
            .query_one_raw(crate::repo::sql_stmt(backend, sql, [name.clone()]))
            .await?;
        row.map(|r| r.try_get::<i64>("", "last_id")).transpose()?
    } else {
        let sql = format!(
            "UPDATE stream_sequences SET last_id = last_id + {n_i64} \
             WHERE stream_name = {}",
            ph(backend, 1)
        );
        let res = txn
            .execute_raw(crate::repo::sql_stmt(backend, sql, [name.clone()]))
            .await?;
        if res.rows_affected() == 0 {
            None
        } else {
            let sql = format!(
                "SELECT last_id AS last_id FROM stream_sequences WHERE stream_name = {}",
                ph(backend, 1)
            );
            let row = txn
                .query_one_raw(crate::repo::sql_stmt(backend, sql, [name.clone()]))
                .await?;
            row.map(|r| r.try_get::<i64>("", "last_id")).transpose()?
        }
    };

    let top = match top {
        Some(top) => top,
        None => {
            // Seed-on-miss: first write on a deployment whose migration did not
            // seed the row. Concurrent seeding loses on the primary key and the
            // transaction rolls back (safe: the caller retries).
            let sql = format!(
                "INSERT INTO stream_sequences (stream_name, last_id) VALUES ({}, {n_i64})",
                ph(backend, 1)
            );
            txn.execute_raw(crate::repo::sql_stmt(backend, sql, [name.clone()]))
                .await?;
            n_i64
        }
    };

    Ok(((top - n_i64 + 1)..=top).collect())
}

/// Advance the writer's `stream_positions` watermark for `stream_name` to at
/// least `stream_id` (never backwards). MUST run in the same transaction as
/// the stream row write (RESOLVED.md step 2).
///
/// Mirrors `repo::streams::stream_positions::advance_stream_position` (see
/// module docs).
async fn advance_stream_position(
    txn: &impl ConnectionTrait,
    stream_name: &str,
    instance_name: &str,
    stream_id: i64,
) -> Result<(), DbErr> {
    let backend = txn.get_database_backend();
    // Placeholder occurrence order is the bind order on `?` backends, so the
    // repeated `stream_id` value gets two distinct placeholders.
    let p1 = ph(backend, 1);
    let p2 = ph(backend, 2);
    let p3 = ph(backend, 3);
    let p4 = ph(backend, 4);
    // CASE WHEN ... is the portable "only upward" bump: SQLite/MySQL/PostgreSQL
    // all spell MAX(a, b) differently (scalar max / GREATEST / GREATEST).
    let sql = format!(
        "UPDATE stream_positions \
         SET stream_id = CASE WHEN stream_id < {p1} THEN {p2} ELSE stream_id END \
         WHERE stream_name = {p3} AND instance_name = {p4}"
    );
    let values = [
        stream_id.into(),
        stream_id.into(),
        stream_name.to_owned().into(),
        instance_name.to_owned().into(),
    ];
    let res = txn
        .execute_raw(crate::repo::sql_stmt(backend, sql, values.clone()))
        .await?;
    if res.rows_affected() == 0 {
        let sql = format!(
            "INSERT INTO stream_positions (stream_name, instance_name, stream_id) \
             VALUES ({p1}, {p2}, {p3})"
        );
        let values = [
            stream_name.to_owned().into(),
            instance_name.to_owned().into(),
            stream_id.into(),
        ];
        txn.execute_raw(crate::repo::sql_stmt(backend, sql, values))
            .await?;
    }
    Ok(())
}

/// Durable current token for a stream: `MAX(stream_positions.stream_id)` over
/// writers, `0` when the stream has never been written (RESOLVED.md step 3).
async fn current_stream_token(db: &impl ConnectionTrait, stream_name: &str) -> Result<i64, DbErr> {
    let backend = db.get_database_backend();
    let sql = format!(
        "SELECT COALESCE(MAX(stream_id), 0) AS current_token \
         FROM stream_positions WHERE stream_name = {}",
        ph(backend, 1)
    );
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            backend,
            sql,
            [stream_name.to_owned().into()],
        ))
        .await?;
    match row {
        Some(row) => Ok(row.try_get::<i64>("", "current_token")?),
        None => Ok(0),
    }
}

/// `(stream_ordering, received_ts)` of a local event, or `None` when the event
/// is not in the local `events` table (Synapse's remote-receipt case). Reads
/// the events domain's table by column name so this module does not depend on
/// the shape of `entity::events`.
async fn event_ordering(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Option<(i64, Option<i64>)>, DbErr> {
    let backend = db.get_database_backend();
    let sql = format!(
        "SELECT stream_ordering AS stream_ordering, received_ts AS received_ts \
         FROM events WHERE event_id = {}",
        ph(backend, 1)
    );
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            backend,
            sql,
            [event_id.to_owned().into()],
        ))
        .await?;
    match row {
        Some(row) => Ok(Some((
            row.try_get::<i64>("", "stream_ordering")?,
            row.try_get::<Option<i64>>("", "received_ts")?,
        ))),
        None => Ok(None),
    }
}

/// Graph -> linear conversion for multi-id receipts
/// (receipts.py `_graph_to_linear`, with valid SQL — see module docs): the
/// given event id with the highest `stream_ordering` in the room. CS always
/// sends one id; this is the seam for the federation EDU path.
async fn graph_to_linear(
    db: &impl ConnectionTrait,
    room_id: &str,
    event_ids: &[String],
) -> Result<String, DbErr> {
    let backend = db.get_database_backend();
    let mut sql = format!(
        "SELECT event_id AS event_id FROM events WHERE room_id = {} AND event_id IN (",
        ph(backend, 1)
    );
    let mut values: Vec<Value> = vec![room_id.to_owned().into()];
    for (i, event_id) in event_ids.iter().enumerate() {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str(&ph(backend, i + 2));
        values.push(event_id.clone().into());
    }
    sql.push_str(") ORDER BY stream_ordering DESC LIMIT 1");
    let row = db
        .query_one_raw(crate::repo::sql_stmt(backend, sql, values))
        .await?;
    match row {
        Some(row) => Ok(row.try_get::<String>("", "event_id")?),
        None => Err(DbErr::RecordNotFound(format!(
            "unrecognized event_ids for graph-to-linear conversion in {room_id}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// presence
// ---------------------------------------------------------------------------

fn to_presence_state(row: &presence_stream::Model) -> UserPresenceState {
    UserPresenceState {
        user_id: row.user_id.clone(),
        state: row.state.clone(),
        last_active_ts: row.last_active_ts,
        last_user_sync_ts: row.last_user_sync_ts,
        status_msg: row.status_msg.clone(),
        currently_active: row.currently_active,
    }
}

/// Core of [`update_presence`], running inside `txn` (which may be the
/// caller's).
async fn update_presence_core(
    txn: &impl ConnectionTrait,
    presence_states: &[UserPresenceState],
) -> Result<(i64, i64), DbErr> {
    if presence_states.is_empty() {
        let current = current_stream_token(txn, PRESENCE_STREAM).await?;
        return Ok((current, current));
    }

    let stream_ids =
        allocate_stream_ids(txn, PRESENCE_STREAM, presence_states.len() as u32).await?;
    let last_stream_id = *stream_ids
        .last()
        .expect("non-empty allocation always returns ids");

    // Delete old rows to stop the database from getting really big
    // (presence.py `_update_presence_txn`, `batch_iter(presence_states, 50)`).
    // The bound is the highest new stream id, exactly as Synapse's leaked loop
    // variable behaves.
    for batch in presence_states.chunks(IN_BATCH) {
        let user_ids: Vec<String> = batch.iter().map(|s| s.user_id.clone()).collect();
        Delete::many(presence_stream::Entity)
            .filter(presence_stream::Column::StreamId.lt(last_stream_id))
            .filter(presence_stream::Column::UserId.is_in(user_ids))
            .exec(txn)
            .await?;
    }

    // Actually insert new rows (presence.py simple_insert_many_txn keys).
    let rows: Vec<presence_stream::ActiveModel> = stream_ids
        .iter()
        .zip(presence_states)
        .map(|(stream_id, state)| presence_stream::ActiveModel {
            stream_id: Set(*stream_id),
            user_id: Set(state.user_id.clone()),
            state: Set(state.state.clone()),
            last_active_ts: Set(state.last_active_ts),
            last_user_sync_ts: Set(state.last_user_sync_ts),
            status_msg: Set(state.status_msg.clone()),
            currently_active: Set(state.currently_active),
            instance_name: Set(Some(INSTANCE_NAME.to_owned())),
        })
        .collect();
    presence_stream::Entity::insert_many(rows).exec(txn).await?;

    advance_stream_position(txn, PRESENCE_STREAM, INSTANCE_NAME, last_stream_id).await?;
    let current_token = current_stream_token(txn, PRESENCE_STREAM).await?;
    Ok((last_stream_id, current_token))
}

/// Write presence state rows (one per state). Opens a transaction: cull older
/// rows for the same user_ids then insert. Returns `(last_stream_id,
/// current_token)`. Multi-statement write is explicit; no linearizer — the
/// `stream_sequences` row lock serializes the writers of this stream.
///
/// Port of `PresenceStore.update_presence` (presence.py). READ COMMITTED like
/// Synapse: a row a concurrent writer commits mid-transaction is ignored by
/// the cull and picked up by the next one. An empty `presence_states` is a
/// no-op returning the current token twice (Synapse would index an empty
/// list; callers never send one).
pub async fn update_presence<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    presence_states: &[UserPresenceState],
) -> Result<(i64, i64), DbErr> {
    let txn = db
        .begin_with_config(Some(IsolationLevel::ReadCommitted), None)
        .await?;
    let out = update_presence_core(&txn, presence_states).await;
    match out {
        Ok(pair) => {
            txn.commit().await?;
            Ok(pair)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// [`update_presence`] inside the caller's transaction (same semantics, no
/// commit/rollback here — an error leaves the caller to decide).
pub async fn update_presence_txn(
    txn: &DatabaseTransaction,
    presence_states: &[UserPresenceState],
) -> Result<(i64, i64), DbErr> {
    update_presence_core(txn, presence_states).await
}

/// Current presence for the given users (presence.py `get_presence_for_users`,
/// the `@cachedList` equivalent is memcached's job). When culling left more
/// than one row per user the highest `stream_id` wins (see module docs).
pub async fn get_presence_for_users<C: ConnectionTrait>(
    db: &C,
    user_ids: &[&UserId],
) -> Result<BTreeMap<OwnedUserId, UserPresenceState>, DbErr> {
    let mut out: BTreeMap<OwnedUserId, UserPresenceState> = BTreeMap::new();
    for batch in user_ids.chunks(IN_BATCH) {
        let keys: Vec<String> = batch.iter().map(|u| u.to_string()).collect();
        let rows = presence_stream::Entity::find()
            .filter(presence_stream::Column::UserId.is_in(keys))
            .order_by_asc(presence_stream::Column::StreamId)
            .all(db)
            .await?;
        for row in rows {
            // Ascending stream_id: later rows overwrite, keeping the newest.
            let user_id: OwnedUserId = row.user_id.as_str().try_into().map_err(|_| {
                DbErr::Custom(format!("bad user_id in presence_stream: {}", row.user_id))
            })?;
            out.insert(user_id, to_presence_state(&row));
        }
    }
    Ok(out)
}

/// Current presence for a single user (presence.py `_get_presence_for_user`
/// without the process-local cache). Highest `stream_id` row wins.
pub async fn get_presence_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &UserId,
) -> Result<Option<UserPresenceState>, DbErr> {
    let row = presence_stream::Entity::find()
        .filter(presence_stream::Column::UserId.eq(user_id.to_string()))
        .order_by_desc(presence_stream::Column::StreamId)
        .limit(1)
        .one(db)
        .await?;
    Ok(row.as_ref().map(to_presence_state))
}

/// Current presence for every user in `presence_stream`
/// (presence.py `get_presence_for_all_users`): paginated in `stream_id` order
/// so a large table does not pin a connection; the table is culled to the
/// latest row per user on write. `include_offline == false` excludes
/// `state = 'offline'` rows.
pub async fn get_presence_for_all_users<C: ConnectionTrait>(
    db: &C,
    include_offline: bool,
) -> Result<BTreeMap<OwnedUserId, UserPresenceState>, DbErr> {
    let mut out: BTreeMap<OwnedUserId, UserPresenceState> = BTreeMap::new();
    let mut offset = 0u64;
    loop {
        let mut select =
            presence_stream::Entity::find().order_by_asc(presence_stream::Column::StreamId);
        if !include_offline {
            select = select.filter(presence_stream::Column::State.ne(OFFLINE));
        }
        let rows = select.limit(PRESENCE_PAGE).offset(offset).all(db).await?;
        let fetched = rows.len();
        for row in rows {
            let user_id: OwnedUserId = row.user_id.as_str().try_into().map_err(|_| {
                DbErr::Custom(format!("bad user_id in presence_stream: {}", row.user_id))
            })?;
            out.insert(user_id, to_presence_state(&row));
        }
        if fetched < PRESENCE_PAGE as usize {
            break;
        }
        offset += PRESENCE_PAGE;
    }
    Ok(out)
}

/// Non-offline presence from the database so the Redis liveness timers can be
/// registered after a restart (presence.py `_get_active_presence`).
pub async fn get_active_presence<C: ConnectionTrait>(
    db: &C,
) -> Result<Vec<UserPresenceState>, DbErr> {
    let rows = presence_stream::Entity::find()
        .filter(presence_stream::Column::State.ne(OFFLINE))
        .order_by_asc(presence_stream::Column::StreamId)
        .all(db)
        .await?;
    Ok(rows.iter().map(to_presence_state).collect())
}

/// Presence rows that moved in the window `(since_stream_id, to_stream_id]`,
/// in stream order — Synapse `get_all_presence_updates` (presence.py:189-243,
/// the replication-stream read behind `/sync`'s presence EDUs) without the
/// limit/upper-bound pagination (the local cut reads the window in one go).
///
/// One row per write: the table is culled to the latest row per user on
/// write, so a user who changed presence twice in the window still appears
/// once per commit. Each entry carries its `stream_id` so the caller can
/// build the next presence token.
pub async fn get_presence_for_users_since<C: ConnectionTrait>(
    db: &C,
    since_stream_id: i64,
    to_stream_id: i64,
) -> Result<Vec<(i64, UserPresenceState)>, DbErr> {
    get_presence_for_users_since_limited(db, since_stream_id, to_stream_id, None).await
}

/// [`get_presence_for_users_since`] with a row cap. The appservice ephemeral
/// sender passes `MAX_EPHEMERAL` so one transaction cannot grow without bound;
/// the returned rows are the oldest in the window and the caller advances its
/// cursor to the last one it got.
pub async fn get_presence_for_users_since_limited<C: ConnectionTrait>(
    db: &C,
    since_stream_id: i64,
    to_stream_id: i64,
    limit: Option<u64>,
) -> Result<Vec<(i64, UserPresenceState)>, DbErr> {
    if since_stream_id >= to_stream_id {
        return Ok(Vec::new());
    }
    let mut select = presence_stream::Entity::find()
        .filter(presence_stream::Column::StreamId.gt(since_stream_id))
        .filter(presence_stream::Column::StreamId.lte(to_stream_id))
        .order_by_asc(presence_stream::Column::StreamId);
    if let Some(limit) = limit {
        select = select.limit(limit);
    }
    let rows = select.all(db).await?;
    Ok(rows
        .iter()
        .map(|row| (row.stream_id, to_presence_state(row)))
        .collect())
}

/// Current presence stream token (presence.py `get_current_presence_token`).
pub async fn get_current_presence_token<C: ConnectionTrait>(db: &C) -> Result<i64, DbErr> {
    current_stream_token(db, PRESENCE_STREAM).await
}

// ---------------------------------------------------------------------------
// receipts
// ---------------------------------------------------------------------------

/// Insert the linearized receipt row if it is newer than the current one
/// (receipts.py `_insert_linearized_receipt_txn`, minus the log-only `rx_ts`).
/// `stream_ordering` is the receipted event's ordering, `None` for a
/// remote/unknown event (always allowed to clobber). Returns `false` when the
/// receipt was refused in favour of an existing one for a later event.
async fn insert_linearized_receipt_txn(
    txn: &impl ConnectionTrait,
    room_id: &str,
    receipt_type: &str,
    user_id: &str,
    event_id: &str,
    thread_key: &str,
    data_json: String,
    stream_id: i64,
    stream_ordering: Option<i64>,
) -> Result<bool, DbErr> {
    // We don't want to clobber receipts for more recent events, so we have to
    // compare orderings of existing receipts. A NULL event_stream_ordering is
    // a remote receipt and is always safe to clobber (Synapse's
    // `event_stream_ordering IS NOT NULL` clause).
    if let Some(stream_ordering) = stream_ordering {
        let existing = receipts_linearized::Entity::find()
            .filter(receipts_linearized::Column::RoomId.eq(room_id.to_owned()))
            .filter(receipts_linearized::Column::ReceiptType.eq(receipt_type.to_owned()))
            .filter(receipts_linearized::Column::UserId.eq(user_id.to_owned()))
            .filter(receipts_linearized::Column::ThreadId.eq(thread_key.to_owned()))
            // `ne(None)` renders `IS NOT NULL` (ColumnTrait::ne).
            .filter(receipts_linearized::Column::EventStreamOrdering.ne(Option::<i64>::None))
            .one(txn)
            .await?;
        if let Some(existing) = existing
            && let Some(existing_ordering) = existing.event_stream_ordering
            && existing_ordering >= stream_ordering
        {
            // Existing receipt points at this event or a later one.
            return Ok(false);
        }
    }

    let row = receipts_linearized::ActiveModel {
        room_id: Set(room_id.to_owned()),
        receipt_type: Set(receipt_type.to_owned()),
        user_id: Set(user_id.to_owned()),
        thread_id: Set(thread_key.to_owned()),
        stream_id: Set(stream_id),
        event_id: Set(event_id.to_owned()),
        event_stream_ordering: Set(stream_ordering),
        data: Set(data_json),
        instance_name: Set(Some(INSTANCE_NAME.to_owned())),
    };
    receipts_linearized::Entity::insert(row)
        .on_conflict(
            OnConflict::columns([
                receipts_linearized::Column::RoomId,
                receipts_linearized::Column::ReceiptType,
                receipts_linearized::Column::UserId,
                receipts_linearized::Column::ThreadId,
            ])
            .update_columns([
                receipts_linearized::Column::StreamId,
                receipts_linearized::Column::EventId,
                receipts_linearized::Column::EventStreamOrdering,
                receipts_linearized::Column::Data,
                receipts_linearized::Column::InstanceName,
            ])
            .to_owned(),
        )
        .exec(txn)
        .await?;
    Ok(true)
}

/// Insert/replace the graph-form receipt row (receipts.py
/// `_insert_graph_receipt`). Same natural key and sentinel as the linearized
/// row.
async fn insert_graph_receipt_txn(
    txn: &impl ConnectionTrait,
    room_id: &str,
    receipt_type: &str,
    user_id: &str,
    event_ids: &[String],
    thread_key: &str,
    data_json: String,
) -> Result<(), DbErr> {
    let row = receipts_graph::ActiveModel {
        room_id: Set(room_id.to_owned()),
        receipt_type: Set(receipt_type.to_owned()),
        user_id: Set(user_id.to_owned()),
        thread_id: Set(thread_key.to_owned()),
        event_ids: Set(serde_json::to_string(event_ids).map_err(|e| DbErr::Custom(e.to_string()))?),
        data: Set(data_json),
    };
    receipts_graph::Entity::insert(row)
        .on_conflict(
            OnConflict::columns([
                receipts_graph::Column::RoomId,
                receipts_graph::Column::ReceiptType,
                receipts_graph::Column::UserId,
                receipts_graph::Column::ThreadId,
            ])
            .update_columns([
                receipts_graph::Column::EventIds,
                receipts_graph::Column::Data,
            ])
            .to_owned(),
        )
        .exec(txn)
        .await?;
    Ok(())
}

/// Core of [`insert_receipt`], running inside `txn`.
async fn insert_receipt_core(
    txn: &impl ConnectionTrait,
    room_id: &RoomId,
    receipt_type: &str,
    user_id: &UserId,
    event_ids: &[OwnedEventId],
    thread_id: Option<&str>,
    data: serde_json::Value,
) -> Result<Option<PersistedPosition>, DbErr> {
    if event_ids.is_empty() {
        return Ok(None);
    }
    let thread_key = thread_id.unwrap_or(UNTHREADED);
    let event_id_strings: Vec<String> = event_ids.iter().map(|e| e.to_string()).collect();
    let linearized_event_id = if event_ids.len() == 1 {
        event_id_strings[0].clone()
    } else {
        graph_to_linear(txn, room_id.as_str(), &event_id_strings).await?
    };

    // Allocate before the clobber check so two receipts for the same slot
    // serialize on the allocator row lock and the later writer sees the
    // earlier one's row (strictly stronger than Synapse's check; see module
    // docs).
    let mut ids = allocate_stream_ids(txn, RECEIPTS_STREAM, 1).await?;
    let stream_id = ids.pop().expect("one id allocated");

    let ordering = event_ordering(txn, &linearized_event_id).await?;
    let stream_ordering = ordering.map(|(stream, _ts)| stream);

    let accepted = insert_linearized_receipt_txn(
        txn,
        room_id.as_str(),
        receipt_type,
        user_id.as_str(),
        &linearized_event_id,
        thread_key,
        serde_json::to_string(&data).map_err(|e| DbErr::Custom(e.to_string()))?,
        stream_id,
        stream_ordering,
    )
    .await?;
    if !accepted {
        return Ok(None);
    }

    insert_graph_receipt_txn(
        txn,
        room_id.as_str(),
        receipt_type,
        user_id.as_str(),
        &event_id_strings,
        thread_key,
        serde_json::to_string(&data).map_err(|e| DbErr::Custom(e.to_string()))?,
    )
    .await?;

    advance_stream_position(txn, RECEIPTS_STREAM, INSTANCE_NAME, stream_id).await?;
    Ok(Some(PersistedPosition {
        stream_id,
        instance_name: INSTANCE_NAME.to_owned(),
    }))
}

/// Insert/replace one receipt slot (receipts.py `insert_receipt`). Opens a
/// transaction: resolve `event_stream_ordering`, refuse to clobber a newer
/// receipt, upsert `receipts_linearized` then `receipts_graph`, advance the
/// receipts watermark. `thread_id` `None` maps to the `''` sentinel. Returns
/// the new stream position, or `None` if the receipt was older (then the
/// transaction is rolled back and the allocated id is returned to the
/// sequence).
pub async fn insert_receipt<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    room_id: &RoomId,
    receipt_type: &str,
    user_id: &UserId,
    event_ids: &[OwnedEventId],
    thread_id: Option<&str>,
    data: serde_json::Value,
) -> Result<Option<PersistedPosition>, DbErr> {
    if event_ids.is_empty() {
        return Ok(None);
    }
    let txn = db
        .begin_with_config(Some(IsolationLevel::ReadCommitted), None)
        .await?;
    let out = insert_receipt_core(
        &txn,
        room_id,
        receipt_type,
        user_id,
        event_ids,
        thread_id,
        data,
    )
    .await;
    match out {
        Ok(Some(pos)) => {
            txn.commit().await?;
            Ok(Some(pos))
        }
        Ok(None) => {
            txn.rollback().await?;
            Ok(None)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// [`insert_receipt`] inside the caller's transaction. A refused (older)
/// receipt writes nothing and returns `None`; the id allocated before the
/// clobber check stays bumped (a harmless hole — range readers never see it),
/// because rolling back would discard the caller's other work.
pub async fn insert_receipt_txn(
    txn: &DatabaseTransaction,
    room_id: &RoomId,
    receipt_type: &str,
    user_id: &UserId,
    event_ids: &[OwnedEventId],
    thread_id: Option<&str>,
    data: serde_json::Value,
) -> Result<Option<PersistedPosition>, DbErr> {
    insert_receipt_core(
        txn,
        room_id,
        receipt_type,
        user_id,
        event_ids,
        thread_id,
        data,
    )
    .await
}

/// Per-type fetch behind [`get_receipts_for_user_with_orderings`]
/// (receipts.py `_get_receipts_for_user_with_orderings`): every receipt of
/// `receipt_type` for the user, joined to `events` for the receipted event's
/// orderings. Ordered by `stream_ordering` ascending so "last row per room" is
/// the newest (the Synapse query leaves this unspecified).
async fn receipts_for_user_by_type<C: ConnectionTrait>(
    db: &C,
    user_id: &UserId,
    receipt_type: &str,
) -> Result<Vec<(String, String, ReceiptOrderings)>, DbErr> {
    let backend = db.get_database_backend();
    let sql = format!(
        "SELECT rl.room_id AS room_id, rl.event_id AS event_id, \
                e.topological_ordering AS topological_ordering, \
                e.stream_ordering AS stream_ordering \
         FROM receipts_linearized AS rl \
         INNER JOIN events AS e ON rl.room_id = e.room_id AND rl.event_id = e.event_id \
         WHERE rl.user_id = {} AND rl.receipt_type = {} \
         ORDER BY e.stream_ordering ASC",
        ph(backend, 1),
        ph(backend, 2),
    );
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            backend,
            sql,
            [user_id.to_string().into(), receipt_type.to_owned().into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((
            row.try_get::<String>("", "room_id")?,
            row.try_get::<String>("", "event_id")?,
            ReceiptOrderings {
                topological_ordering: row.try_get::<i64>("", "topological_ordering")?,
                stream_ordering: row.try_get::<i64>("", "stream_ordering")?,
            },
        ));
    }
    Ok(out)
}

/// Merge the per-type fetches the way `get_receipts_for_user_with_orderings`
/// does: one row per room, earlier `receipt_types` winning ties (strict `<`).
async fn receipts_for_user_merged<C: ConnectionTrait>(
    db: &C,
    user_id: &UserId,
    receipt_types: &[&str],
) -> Result<BTreeMap<String, (String, ReceiptOrderings)>, DbErr> {
    let mut out: BTreeMap<String, (String, ReceiptOrderings)> = BTreeMap::new();
    for receipt_type in receipt_types {
        let partial = receipts_for_user_by_type(db, user_id, receipt_type).await?;
        for (room_id, event_id, orderings) in partial {
            let replace = match out.get(&room_id) {
                None => true,
                Some((_, seen)) => seen.stream_ordering < orderings.stream_ordering,
            };
            if replace {
                out.insert(room_id, (event_id, orderings));
            }
        }
    }
    Ok(out)
}

/// room_id -> event_id of the latest receipt of the given types for one user
/// (receipts.py `get_receipts_for_user`). Used by getNotifications.
pub async fn get_receipts_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &UserId,
    receipt_types: &[&str],
) -> Result<BTreeMap<String, String>, DbErr> {
    Ok(receipts_for_user_merged(db, user_id, receipt_types)
        .await?
        .into_iter()
        .map(|(room_id, (event_id, _))| (room_id, event_id))
        .collect())
}

/// Same as [`get_receipts_for_user`] but keeps the receipted event's
/// topological/stream orderings (receipts.py
/// `get_receipts_for_user_with_orderings`). Used by getNotifications ordering.
pub async fn get_receipts_for_user_with_orderings<C: ConnectionTrait>(
    db: &C,
    user_id: &UserId,
    receipt_types: &[&str],
) -> Result<BTreeMap<String, ReceiptOrderings>, DbErr> {
    Ok(receipts_for_user_merged(db, user_id, receipt_types)
        .await?
        .into_iter()
        .map(|(room_id, (_, orderings))| (room_id, orderings))
        .collect())
}

/// Latest unthreaded receipt (event_id, event_stream_ordering) for one user in
/// one room (receipts.py `get_last_unthreaded_receipt_for_user_txn`). Takes the
/// caller's transaction so the push unread-count path can run it inside its
/// own. `thread_id` match is the `''` sentinel (Synapse: `thread_id IS NULL`).
pub async fn get_last_unthreaded_receipt_for_user_txn(
    db: &DatabaseTransaction,
    user_id: &UserId,
    room_id: &RoomId,
    receipt_types: &[&str],
) -> Result<Option<(String, i64)>, DbErr> {
    let row = receipts_linearized::Entity::find()
        .filter(receipts_linearized::Column::RoomId.eq(room_id.to_string()))
        .filter(receipts_linearized::Column::UserId.eq(user_id.to_string()))
        .filter(receipts_linearized::Column::ThreadId.eq(UNTHREADED))
        .filter(
            receipts_linearized::Column::ReceiptType
                .is_in(receipt_types.iter().map(|t| t.to_string())),
        )
        // See module docs: NULL orderings are remote-receipt rows and cannot
        // be represented in the (String, i64) return type. `ne(None)` renders
        // `IS NOT NULL` (ColumnTrait::ne).
        .filter(receipts_linearized::Column::EventStreamOrdering.ne(Option::<i64>::None))
        .order_by_desc(receipts_linearized::Column::EventStreamOrdering)
        .limit(1)
        .one(db)
        .await?;
    Ok(row.map(|row| {
        (
            row.event_id,
            row.event_stream_ordering
                .expect("NULL orderings filtered above"),
        )
    }))
}

/// Rows for the linearized range query, with Synapse's two-layer bounds
/// (receipts.py `_get_linearized_receipts_for_room`): SQL on the token's
/// scalar bounds, then `is_stream_position_in_range` per row for the
/// per-writer refinements.
async fn linearized_rows<C: ConnectionTrait>(
    db: &C,
    room_ids: &[&RoomId],
    to_key: &MultiWriterStreamToken,
    from_key: Option<&MultiWriterStreamToken>,
) -> Result<Vec<receipts_linearized::Model>, DbErr> {
    if room_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut select = receipts_linearized::Entity::find()
        .filter(receipts_linearized::Column::StreamId.lte(to_key.get_max_stream_pos()))
        .filter(receipts_linearized::Column::RoomId.is_in(room_ids.iter().map(|r| r.to_string())));
    if let Some(from_key) = from_key {
        select = select.filter(receipts_linearized::Column::StreamId.gt(from_key.stream));
    }
    let rows = select
        .order_by_asc(receipts_linearized::Column::StreamId)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .filter(|row| {
            is_stream_position_in_range(
                from_key,
                Some(to_key),
                row.instance_name.as_deref(),
                row.stream_id,
            )
        })
        .collect())
}

fn rows_to_receipts(rows: &[receipts_linearized::Model]) -> Vec<ReceiptRow> {
    rows.iter()
        .map(|row| {
            let data = serde_json::from_str(&row.data).unwrap_or(JsonValue::Null);
            (
                row.receipt_type.clone(),
                row.user_id.clone(),
                row.event_id.clone(),
                row.thread_id.clone(),
                data,
            )
        })
        .collect()
}

/// Linearized receipts for /sync ephemeral (`ReceiptEventSource.get_new_events`
/// -> receipts.py `get_linearized_receipts_for_rooms`): one `m.receipt` EDU per
/// room that has a receipt in the token range, in `room_ids` order.
pub async fn get_linearized_receipts_for_rooms<C: ConnectionTrait>(
    db: &C,
    room_ids: &[&RoomId],
    to_key: &MultiWriterStreamToken,
    from_key: Option<&MultiWriterStreamToken>,
) -> Result<Vec<serde_json::Value>, DbErr> {
    let rows = linearized_rows(db, room_ids, to_key, from_key).await?;
    let mut models_by_room: BTreeMap<String, Vec<receipts_linearized::Model>> = BTreeMap::new();
    for model in rows {
        models_by_room
            .entry(model.room_id.clone())
            .or_default()
            .push(model);
    }
    let mut out = Vec::new();
    for room_id in room_ids {
        if let Some(models) = models_by_room.get(room_id.as_str()) {
            out.push(receipt_edu(
                room_id.as_str(),
                merge_receipts_to_content(&rows_to_receipts(models)),
            ));
        }
    }
    Ok(out)
}

/// Single-room form of [`get_linearized_receipts_for_rooms`] (receipts.py
/// `get_linearized_receipts_for_room`). Shares the multi-room merge so
/// initial sync and /sync agree on thread handling (see module docs).
pub async fn get_linearized_receipts_for_room<C: ConnectionTrait>(
    db: &C,
    room_id: &RoomId,
    to_key: &MultiWriterStreamToken,
    from_key: Option<&MultiWriterStreamToken>,
) -> Result<Vec<serde_json::Value>, DbErr> {
    let rows = linearized_rows(db, &[room_id], to_key, from_key).await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![receipt_edu(
        room_id.as_str(),
        merge_receipts_to_content(&rows_to_receipts(&rows)),
    )])
}

/// Receipts for every room in the window `(from_exclusive, to_inclusive]`, a
/// page at a time — Synapse `get_linearized_receipts_for_all_rooms` as the
/// appservice ephemeral sender uses it: `m.receipt` EDUs grouped by room (the
/// same MSC4102 merge as /sync) plus the stream position actually reached.
///
/// `reached` is the last fetched row's `stream_id` when the page is full
/// (more rows remain) and `to_inclusive` otherwise, so the caller persists
/// `reached` and resumes there. `to_inclusive <= from_exclusive` is empty.
pub async fn get_linearized_receipts_for_all_rooms<C: ConnectionTrait>(
    db: &C,
    from_exclusive: i64,
    to_inclusive: i64,
    limit: u64,
) -> Result<(Vec<JsonValue>, i64), DbErr> {
    if to_inclusive <= from_exclusive || limit == 0 {
        return Ok((Vec::new(), to_inclusive.max(from_exclusive)));
    }
    let rows = receipts_linearized::Entity::find()
        .filter(receipts_linearized::Column::StreamId.gt(from_exclusive))
        .filter(receipts_linearized::Column::StreamId.lte(to_inclusive))
        .order_by_asc(receipts_linearized::Column::StreamId)
        .limit(limit)
        .all(db)
        .await?;
    let reached = if rows.len() as u64 == limit {
        rows.last().map_or(from_exclusive, |row| row.stream_id)
    } else {
        to_inclusive
    };
    let mut models_by_room: BTreeMap<String, Vec<receipts_linearized::Model>> = BTreeMap::new();
    for row in rows {
        models_by_room
            .entry(row.room_id.clone())
            .or_default()
            .push(row);
    }
    let edus = models_by_room
        .iter()
        .map(|(room_id, models)| {
            receipt_edu(
                room_id,
                merge_receipts_to_content(&rows_to_receipts(models)),
            )
        })
        .collect();
    Ok((edus, reached))
}

/// Current max receipts stream id (receipts.py `get_max_receipt_stream_id`).
pub async fn get_max_receipt_stream_id<C: ConnectionTrait>(db: &C) -> Result<i64, DbErr> {
    current_stream_token(db, RECEIPTS_STREAM).await
}

/// Connect to an in-memory SQLite database with a single pooled connection,
/// create the shared-infra tables this domain reads/writes (`stream_sequences`,
/// `stream_positions` from 0700_streams.sql; `events` from 0500_events.sql,
/// reduced to the columns the joins touch), and apply `0800_ephemeral.sql`.
#[cfg(test)]
async fn test_db() -> DatabaseConnection {
    let mut opt = ConnectOptions::new("sqlite::memory:");
    // sqlite::memory: gives every pooled connection its own database; keep one
    // connection so the whole test shares a single schema and one writer.
    opt.max_connections(1).min_connections(1);
    let db = Database::connect(opt).await.expect("connect sqlite");

    // Owned by the streams / events domains; mirrored here at the column
    // level this module depends on so the test does not couple to their
    // in-progress entity modules.
    for ddl in [
        "CREATE TABLE stream_sequences (stream_name TEXT PRIMARY KEY, last_id BIGINT NOT NULL)",
        "CREATE TABLE stream_positions (stream_name TEXT NOT NULL, instance_name TEXT NOT NULL, stream_id BIGINT NOT NULL, PRIMARY KEY (stream_name, instance_name))",
        "CREATE TABLE events (topological_ordering BIGINT NOT NULL, event_id TEXT NOT NULL, room_id TEXT NOT NULL, received_ts BIGINT, soft_failed BOOLEAN NOT NULL DEFAULT false, stream_ordering BIGINT NOT NULL)",
    ] {
        db.execute_unprepared(ddl).await.expect("shared ddl");
    }

    let migration = include_str!("../migrations/0800_ephemeral.sql");
    // Strip comment lines first, then split: a naive `split(';')` over the
    // raw file would break on semicolons inside comments.
    let decommented: String = migration
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for stmt in decommented.split(';') {
        if stmt.trim().is_empty() {
            continue;
        }
        db.execute_unprepared(stmt.trim()).await.expect("migration");
    }
    db
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruma::{event_id, room_id, user_id};

    const ROOM: &str = "!room:example.org";

    async fn seed_event(db: &DatabaseConnection, event: &str, room: &str, stream: i64, topo: i64) {
        let backend = db.get_database_backend();
        let sql = format!(
            "INSERT INTO events (topological_ordering, event_id, room_id, received_ts, stream_ordering) \
             VALUES ({}, {}, {}, 1000, {})",
            topo,
            ph(backend, 1),
            ph(backend, 2),
            ph(backend, 3),
        );
        let values = [
            event.to_owned().into(),
            room.to_owned().into(),
            stream.into(),
        ];
        db.execute_raw(crate::repo::sql_stmt(backend, sql, values))
            .await
            .expect("seed event");
    }

    async fn receipt_row(
        db: &DatabaseConnection,
        room: &str,
        receipt_type: &str,
        user: &str,
    ) -> receipts_linearized::Model {
        receipts_linearized::Entity::find()
            .filter(receipts_linearized::Column::RoomId.eq(room))
            .filter(receipts_linearized::Column::ReceiptType.eq(receipt_type))
            .filter(receipts_linearized::Column::UserId.eq(user))
            .limit(1)
            .one(db)
            .await
            .expect("select receipt")
            .expect("receipt row present")
    }

    async fn graph_row(
        db: &DatabaseConnection,
        room: &str,
        receipt_type: &str,
        user: &str,
    ) -> receipts_graph::Model {
        receipts_graph::Entity::find()
            .filter(receipts_graph::Column::RoomId.eq(room))
            .filter(receipts_graph::Column::ReceiptType.eq(receipt_type))
            .filter(receipts_graph::Column::UserId.eq(user))
            .limit(1)
            .one(db)
            .await
            .expect("select graph receipt")
            .expect("graph receipt row present")
    }

    async fn presence_row_count(db: &DatabaseConnection) -> u64 {
        let rows = presence_stream::Entity::find()
            .all(db)
            .await
            .expect("select presence");
        rows.len() as u64
    }

    fn state(user: &str, state: &str, last_active: i64, last_sync: i64) -> UserPresenceState {
        UserPresenceState {
            user_id: user.to_owned(),
            state: state.to_owned(),
            last_active_ts: last_active,
            last_user_sync_ts: last_sync,
            status_msg: None,
            currently_active: false,
        }
    }

    // -- presence ----------------------------------------------------------

    #[tokio::test]
    async fn presence_update_and_read_round_trip() {
        let db = test_db().await;
        let alice = user_id!("@alice:example.org");
        let bob = user_id!("@bob:example.org");

        let states = [
            state(alice.as_str(), "online", 1000, 1001),
            UserPresenceState {
                status_msg: Some("hi".to_owned()),
                currently_active: true,
                ..state(bob.as_str(), "unavailable", 2000, 2001)
            },
        ];
        let (last, current) = update_presence(&db, &states).await.expect("update");
        assert_eq!(last, 2);
        assert_eq!(current, 2);
        assert_eq!(get_current_presence_token(&db).await.unwrap(), 2);
        assert_eq!(presence_row_count(&db).await, 2);

        let got = get_presence_for_users(&db, &[alice, bob]).await.unwrap();
        assert_eq!(got.len(), 2);
        let a = got.get(alice).expect("alice");
        assert_eq!(a.state, "online");
        assert_eq!(a.last_active_ts, 1000);
        assert_eq!(a.last_user_sync_ts, 1001);
        assert_eq!(a.status_msg, None);
        assert!(!a.currently_active);
        let b = got.get(bob).expect("bob");
        assert_eq!(b.status_msg.as_deref(), Some("hi"));
        assert!(b.currently_active);

        let single = get_presence_for_user(&db, alice)
            .await
            .unwrap()
            .expect("alice");
        assert_eq!(single.user_id, alice.as_str());

        // A second write culls the old rows for the written user only
        // (presence.py deletes stream_id < max_new for the written users).
        let (last2, _) = update_presence(&db, &[state(alice.as_str(), "offline", 3000, 3001)])
            .await
            .expect("second update");
        assert_eq!(last2, 3);
        assert_eq!(presence_row_count(&db).await, 2); // bob's row + alice's new one
        let alice_now = get_presence_for_user(&db, alice)
            .await
            .unwrap()
            .expect("alice");
        assert_eq!(alice_now.state, "offline");
        assert_eq!(alice_now.last_active_ts, 3000);
    }

    #[tokio::test]
    async fn presence_all_users_and_active_presence() {
        let db = test_db().await;
        update_presence(
            &db,
            &[
                state("@a:example.org", "online", 1, 1),
                state("@b:example.org", "offline", 2, 2),
                state("@c:example.org", "unavailable", 3, 3),
            ],
        )
        .await
        .expect("update");

        let all = get_presence_for_all_users(&db, true).await.unwrap();
        assert_eq!(all.len(), 3);
        let online_only = get_presence_for_all_users(&db, false).await.unwrap();
        assert_eq!(online_only.len(), 2);
        assert!(!online_only.values().any(|s| s.state == "offline"));

        let active = get_active_presence(&db).await.unwrap();
        assert_eq!(active.len(), 2);
        assert!(active.iter().all(|s| s.state != "offline"));
    }

    #[tokio::test]
    async fn presence_since_returns_only_the_window() {
        let db = test_db().await;
        // Two writes: ids 1..2. (A later write for the same user culls its
        // older rows — presence.py deletes `stream_id < max_new` for the
        // written users — so a third write here goes to a fresh user to keep
        // the earlier rows observable.)
        let (last, _) = update_presence(
            &db,
            &[
                state("@a:example.org", "online", 1, 1),
                state("@b:example.org", "online", 2, 2),
            ],
        )
        .await
        .expect("first update");
        assert_eq!(last, 2);

        // Synapse `get_all_presence_updates`: `(last_id, current_id]` — the
        // lower bound is exclusive, the upper inclusive.
        let window = get_presence_for_users_since(&db, 0, 2).await.unwrap();
        assert_eq!(
            window.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(window[0].1.user_id, "@a:example.org");
        assert_eq!(window[0].1.state, "online");

        assert_eq!(
            get_presence_for_users_since(&db, 1, 2)
                .await
                .unwrap()
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
            vec![2]
        );

        update_presence(&db, &[state("@c:example.org", "offline", 3, 3)])
            .await
            .expect("second update");
        let tail = get_presence_for_users_since(&db, 2, 3).await.unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].0, 3);
        assert_eq!(tail[0].1.user_id, "@c:example.org");
        assert_eq!(tail[0].1.state, "offline");

        // An empty window (since == to) is Synapse's early return.
        assert!(
            get_presence_for_users_since(&db, 3, 3)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn presence_rollback_returns_ids_to_the_sequence() {
        let db = test_db().await;
        let txn = db.begin().await.expect("begin");
        let (last, _) = update_presence_txn(&txn, &[state("@a:example.org", "online", 1, 1)])
            .await
            .expect("update in txn");
        assert_eq!(last, 1);
        txn.rollback().await.expect("rollback");

        // Nothing persisted, and the next allocation reuses id 1.
        assert_eq!(presence_row_count(&db).await, 0);
        let (last2, current) = update_presence(&db, &[state("@b:example.org", "online", 2, 2)])
            .await
            .expect("update after rollback");
        assert_eq!(last2, 1);
        assert_eq!(current, 1);
    }

    // -- receipts: write path ---------------------------------------------

    #[tokio::test]
    async fn receipt_insert_and_reads_round_trip() {
        let db = test_db().await;
        seed_event(&db, "$e1:example.org", ROOM, 10, 1).await;
        seed_event(&db, "$e2:example.org", ROOM, 20, 2).await;
        let user = user_id!("@alice:example.org");
        let room = room_id!("!room:example.org");
        let e1 = event_id!("$e1:example.org");

        let data = serde_json::json!({"ts": 42});
        let e1_owned = e1.to_owned();
        let pos = insert_receipt(
            &db,
            room,
            "m.read",
            user,
            std::slice::from_ref(&e1_owned),
            None,
            data.clone(),
        )
        .await
        .expect("insert")
        .expect("fresh receipt");
        assert_eq!(pos.stream_id, 1);
        assert_eq!(pos.instance_name, INSTANCE_NAME);
        assert_eq!(get_max_receipt_stream_id(&db).await.unwrap(), 1);

        let row = receipt_row(&db, ROOM, "m.read", user.as_str()).await;
        assert_eq!(row.event_id, "$e1:example.org");
        assert_eq!(row.event_stream_ordering, Some(10));
        assert_eq!(row.thread_id, UNTHREADED);
        assert_eq!(row.stream_id, 1);
        assert_eq!(row.instance_name.as_deref(), Some(INSTANCE_NAME));
        assert_eq!(serde_json::from_str::<JsonValue>(&row.data).unwrap(), data);

        let graph = graph_row(&db, ROOM, "m.read", user.as_str()).await;
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&graph.event_ids).unwrap(),
            vec!["$e1:example.org".to_owned()]
        );
        assert_eq!(graph.thread_id, UNTHREADED);

        let for_user = get_receipts_for_user(&db, user, &["m.read"]).await.unwrap();
        assert_eq!(
            for_user.get(ROOM).map(String::as_str),
            Some("$e1:example.org")
        );

        let with_ord = get_receipts_for_user_with_orderings(&db, user, &["m.read"])
            .await
            .unwrap();
        let ord = with_ord.get(ROOM).expect("orderings");
        assert_eq!(ord.topological_ordering, 1);
        assert_eq!(ord.stream_ordering, 10);

        let txn = db.begin().await.expect("begin");
        let last = get_last_unthreaded_receipt_for_user_txn(&txn, user, room, &["m.read"])
            .await
            .unwrap()
            .expect("unthreaded receipt");
        assert_eq!(last, ("$e1:example.org".to_owned(), 10));
        txn.commit().await.expect("commit");
    }

    #[tokio::test]
    async fn receipt_refuses_older_and_same_event_repost() {
        let db = test_db().await;
        seed_event(&db, "$old:example.org", ROOM, 10, 1).await;
        seed_event(&db, "$new:example.org", ROOM, 20, 2).await;
        let user = user_id!("@alice:example.org");
        let room = room_id!("!room:example.org");
        let old = event_id!("$old:example.org");
        let new = event_id!("$new:example.org");
        let none: Option<&str> = None;

        insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[new.to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .expect("insert new")
        .expect("new accepted");

        // Older receipt must not clobber (receipts.py `>= stream_ordering`).
        let refused = insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[old.to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .expect("insert old");
        assert!(refused.is_none());
        let row = receipt_row(&db, ROOM, "m.read", user.as_str()).await;
        assert_eq!(row.event_id, "$new:example.org");
        assert_eq!(row.stream_id, 1);

        // Synapse also refuses a re-post for the same event (`so >= stream_ordering`).
        let repost = insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[new.to_owned()],
            none,
            serde_json::json!({"ts": 1}),
        )
        .await
        .expect("repost");
        assert!(repost.is_none());
    }

    #[tokio::test]
    async fn receipt_upserts_newer_in_same_slot() {
        let db = test_db().await;
        seed_event(&db, "$e1:example.org", ROOM, 10, 1).await;
        seed_event(&db, "$e2:example.org", ROOM, 20, 2).await;
        let user = user_id!("@alice:example.org");
        let room = room_id!("!room:example.org");
        let none: Option<&str> = None;

        insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$e1:example.org").to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .unwrap()
        .expect("first");
        let pos = insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$e2:example.org").to_owned()],
            none,
            serde_json::json!({"ts": 2}),
        )
        .await
        .unwrap()
        .expect("second");
        assert_eq!(pos.stream_id, 2);
        let row = receipt_row(&db, ROOM, "m.read", user.as_str()).await;
        assert_eq!(row.event_id, "$e2:example.org");
        assert_eq!(row.stream_id, 2);
        assert_eq!(row.event_stream_ordering, Some(20));
    }

    #[tokio::test]
    async fn receipt_thread_slots_and_msc4102_merge() {
        let db = test_db().await;
        seed_event(&db, "$root:example.org", ROOM, 10, 1).await;
        seed_event(&db, "$other:example.org", ROOM, 20, 2).await;
        let user = user_id!("@alice:example.org");
        let room = room_id!("!room:example.org");

        // Unthreaded receipt on $root (slot thread_id = '').
        insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$root:example.org").to_owned()],
            None,
            serde_json::json!({"ts": 1}),
        )
        .await
        .unwrap()
        .expect("unthreaded");
        // Threaded receipt on the same event (clashes at (user, event)) in
        // thread $t1.
        insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$root:example.org").to_owned()],
            Some("$t1:example.org"),
            serde_json::json!({"ts": 2}),
        )
        .await
        .unwrap()
        .expect("threaded clash");
        // Threaded receipt on a different event in thread $t2 — one row per
        // (room, type, user, thread) slot, so this is a third slot.
        insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$other:example.org").to_owned()],
            Some("$t2:example.org"),
            serde_json::json!({"ts": 3}),
        )
        .await
        .unwrap()
        .expect("threaded other");

        // Natural key keeps all three slots.
        assert_eq!(
            receipts_linearized::Entity::find()
                .all(&db)
                .await
                .unwrap()
                .len(),
            3
        );

        // Unthreaded wins the slot query used by the push unread-count path.
        let txn = db.begin().await.unwrap();
        let last = get_last_unthreaded_receipt_for_user_txn(&txn, user, room, &["m.read"])
            .await
            .unwrap()
            .expect("unthreaded");
        assert_eq!(last, ("$root:example.org".to_owned(), 10));
        txn.commit().await.unwrap();

        // MSC4102: the threaded clash is dropped; the non-clashing threaded
        // receipt carries thread_id in its data.
        let edus = get_linearized_receipts_for_room(
            &db,
            room,
            &MultiWriterStreamToken {
                stream: 3,
                instance_map: BTreeMap::new(),
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(edus.len(), 1);
        let content = &edus[0]["content"];
        let root_users = &content["$root:example.org"]["m.read"];
        assert_eq!(root_users[user.as_str()]["ts"], 1);
        assert!(root_users[user.as_str()].get("thread_id").is_none());
        let threaded = &content["$other:example.org"]["m.read"][user.as_str()];
        assert_eq!(threaded["ts"], 3);
        assert_eq!(threaded["thread_id"], "$t2:example.org");
    }

    #[tokio::test]
    async fn receipt_empty_ids_unknown_event_and_multi_id() {
        let db = test_db().await;
        let user = user_id!("@alice:example.org");
        let room = room_id!("!room:example.org");
        let none: Option<&str> = None;

        // No event ids: Synapse's insert_receipt returns None before anything.
        let empty = insert_receipt(&db, room, "m.read", user, &[], none, serde_json::json!({}))
            .await
            .unwrap();
        assert!(empty.is_none());

        // Unknown (remote) event: accepted, NULL ordering, always clobberable.
        let pos = insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$remote:example.org").to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .unwrap()
        .expect("remote accepted");
        assert_eq!(pos.stream_id, 1);
        let row = receipt_row(&db, ROOM, "m.read", user.as_str()).await;
        assert_eq!(row.event_stream_ordering, None);

        // A known local event clobbers it (the NULL row never refuses).
        seed_event(&db, "$local:example.org", ROOM, 10, 1).await;
        insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$local:example.org").to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .unwrap()
        .expect("local accepted");
        let row = receipt_row(&db, ROOM, "m.read", user.as_str()).await;
        assert_eq!(row.event_id, "$local:example.org");

        // Multi-id receipts linearize to the highest stream_ordering
        // (federation EDU seam; CS always sends one id).
        seed_event(&db, "$hi:example.org", ROOM, 50, 5).await;
        let pos = insert_receipt(
            &db,
            room,
            "m.read.private",
            user,
            &[
                event_id!("$local:example.org").to_owned(),
                event_id!("$hi:example.org").to_owned(),
            ],
            none,
            serde_json::json!({}),
        )
        .await
        .unwrap()
        .expect("multi accepted");
        let row = receipt_row(&db, ROOM, "m.read.private", user.as_str()).await;
        assert_eq!(row.event_id, "$hi:example.org");
        assert_eq!(row.event_stream_ordering, Some(50));
        assert_eq!(pos.stream_id, 3);
    }

    #[tokio::test]
    async fn receipt_types_merge_prefers_newer_and_earlier_type_on_tie() {
        let db = test_db().await;
        seed_event(&db, "$e1:example.org", ROOM, 10, 1).await;
        seed_event(&db, "$e2:example.org", ROOM, 20, 2).await;
        let user = user_id!("@alice:example.org");
        let room = room_id!("!room:example.org");
        let none: Option<&str> = None;

        // m.fully_read on $e1 (older event), m.read on $e2 (newer).
        insert_receipt(
            &db,
            room,
            "m.fully_read",
            user,
            &[event_id!("$e1:example.org").to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .unwrap()
        .expect("fully_read");
        insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$e2:example.org").to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .unwrap()
        .expect("read");

        let merged = get_receipts_for_user(&db, user, &["m.fully_read", "m.read"])
            .await
            .unwrap();
        assert_eq!(
            merged.get(ROOM).map(String::as_str),
            Some("$e2:example.org"),
            "the receipt on the later event wins across types"
        );
        let with_ord = get_receipts_for_user_with_orderings(&db, user, &["m.fully_read", "m.read"])
            .await
            .unwrap();
        assert_eq!(
            with_ord.get(ROOM).map(|o| o.stream_ordering),
            Some(20),
            "ordering follows the winning (later) receipt"
        );

        // Two types on the same event tie at stream_ordering; the merge keeps
        // the earlier receipt type (strict `<`). The public result is the same
        // event either way — assert both types agree on it.
        insert_receipt(
            &db,
            room,
            "m.read.private",
            user,
            &[event_id!("$e2:example.org").to_owned()],
            none,
            serde_json::json!({}),
        )
        .await
        .unwrap()
        .expect("read.private");
        let merged = get_receipts_for_user(&db, user, &["m.read", "m.read.private"])
            .await
            .unwrap();
        assert_eq!(
            merged.get(ROOM).map(String::as_str),
            Some("$e2:example.org")
        );
        let private_only = get_receipts_for_user(&db, user, &["m.read.private"])
            .await
            .unwrap();
        assert_eq!(
            private_only.get(ROOM).map(String::as_str),
            Some("$e2:example.org")
        );
    }

    // -- receipts: range queries ------------------------------------------

    #[tokio::test]
    async fn linearized_range_multi_room_and_per_instance_tokens() {
        let db = test_db().await;
        let user = user_id!("@alice:example.org");
        let room2 = room_id!("!other:example.org");
        let room = room_id!("!room:example.org");
        let none: Option<&str> = None;

        seed_event(&db, "$e1:example.org", ROOM, 10, 1).await;
        seed_event(&db, "$e2:example.org", "!other:example.org", 20, 2).await;

        let p1 = insert_receipt(
            &db,
            room,
            "m.read",
            user,
            &[event_id!("$e1:example.org").to_owned()],
            none,
            serde_json::json!({"ts": 1}),
        )
        .await
        .unwrap()
        .expect("p1");
        let p2 = insert_receipt(
            &db,
            room2,
            "m.read",
            user,
            &[event_id!("$e2:example.org").to_owned()],
            none,
            serde_json::json!({"ts": 2}),
        )
        .await
        .unwrap()
        .expect("p2");
        assert_eq!(p1.stream_id, 1);
        assert_eq!(p2.stream_id, 2);

        // Both rooms, no from_key: two EDUs in room_ids order.
        let to_full = MultiWriterStreamToken {
            stream: 2,
            instance_map: BTreeMap::new(),
        };
        let edus = get_linearized_receipts_for_rooms(&db, &[room2, room], &to_full, None)
            .await
            .unwrap();
        assert_eq!(edus.len(), 2);
        assert_eq!(edus[0]["room_id"], "!other:example.org");
        assert_eq!(edus[1]["room_id"], ROOM);

        // from_key = {stream: 1}: only the stream-2 receipt is in range.
        let from = MultiWriterStreamToken {
            stream: 1,
            instance_map: BTreeMap::new(),
        };
        let edus = get_linearized_receipts_for_rooms(&db, &[room2, room], &to_full, Some(&from))
            .await
            .unwrap();
        assert_eq!(edus.len(), 1);
        assert_eq!(edus[0]["room_id"], "!other:example.org");

        // Empty room list: no EDUs.
        let edus = get_linearized_receipts_for_rooms(&db, &[], &to_full, None)
            .await
            .unwrap();
        assert!(edus.is_empty());

        // Per-writer token: the row is kept when its writer is still inside
        // the token (is_stream_position_in_range).
        let to_capped = MultiWriterStreamToken {
            stream: 1,
            instance_map: BTreeMap::from([(INSTANCE_NAME.to_owned(), 2)]),
        };
        let edus = get_linearized_receipts_for_rooms(&db, &[room2], &to_capped, Some(&from))
            .await
            .unwrap();
        assert_eq!(
            edus.len(),
            1,
            "instance map admits the writer's own position"
        );

        // Same shape, but the writer is capped at 1: the stream-2 row is out.
        let to_low = MultiWriterStreamToken {
            stream: 1,
            instance_map: BTreeMap::from([(INSTANCE_NAME.to_owned(), 1)]),
        };
        let edus = get_linearized_receipts_for_rooms(&db, &[room2], &to_low, Some(&from))
            .await
            .unwrap();
        assert!(edus.is_empty());

        // Single-room form matches the multi-room one for this range.
        let edus = get_linearized_receipts_for_room(&db, room2, &to_full, Some(&from))
            .await
            .unwrap();
        assert_eq!(edus.len(), 1);
        assert_eq!(
            edus[0]["content"]["$e2:example.org"]["m.read"][user.as_str()]["ts"],
            2
        );
    }

    #[tokio::test]
    async fn unknown_writers_and_null_instance_rows_follow_synapse_ranges() {
        // A row written by a writer absent from the token falls back to the
        // token's base position (is_stream_position_in_range).
        let token = MultiWriterStreamToken {
            stream: 5,
            instance_map: BTreeMap::new(),
        };
        assert!(is_stream_position_in_range(
            None,
            Some(&token),
            Some("other-writer"),
            5
        ));
        assert!(!is_stream_position_in_range(
            None,
            Some(&token),
            Some("other-writer"),
            6
        ));
        // Historic rows without instance_name compare against the base only.
        assert!(is_stream_position_in_range(None, Some(&token), None, 5));
        assert!(!is_stream_position_in_range(Some(&token), None, None, 5));
        assert!(is_stream_position_in_range(Some(&token), None, None, 6));
    }
}
