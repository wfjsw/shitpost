//! Repository free functions for the `state` domain.
//!
//! Ports `synapse/storage/databases/state/{store,bg_updates}.py` (the state
//! database — its tables live in our main database) and
//! `storage/databases/main/state_deltas.py` to free functions over SeaORM
//! connections. No `&self`, no caches, no process-local state: Synapse's
//! `DictionaryCache` prefills and `StreamChangeCache` shortcuts are
//! process-local and forbidden — every query goes straight to SQL.
//!
//! `state_groups.id` is allocated by `streams::stream_id_alloc` on the
//! `state_group_id_seq` row of `stream_sequences` inside the caller's
//! transaction (the backend-neutral substitution for Synapse's
//! `state_group_id_seq` Postgres sequence). `current_state_delta_stream`
//! stream ids come from the **events** stream sequence (`events_stream_seq`)
//! — Synapse shares `_curr_state_delta_stream_id_gen` with the events stream,
//! and the shared id space is what makes `RoomStreamToken` windows see the
//! rows. Nothing here allocates from process memory.
//!
//! [`crate::repo::persist`] composes the multi-domain write; this module is
//! the state half of it.

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{
    current_state_delta_stream, current_state_events, event_to_state_groups, events,
    state_group_edges, state_groups, state_groups_state,
};
use crate::repo::streams::allocate_ids;
use ruma::{OwnedEventId, OwnedRoomId};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, EntityTrait,
    QueryFilter, Set, Statement, sea_query::OnConflict,
};
use shitpost_core::Result;
use shitpost_core::RoomStreamToken;
use shitpost_core::types::{MutableStateMap, StateDelta, StateFilter, StateMap};
use std::collections::{HashMap, HashSet};

/// Logical stream name of the current-state-delta stream — the
/// `stream_sequences` key (Synapse `_curr_state_delta_stream_id_gen` shares
/// the events stream ordering; we allocate from our own row so the write is
/// rollback-safe and backend-neutral).
pub const CURRENT_STATE_DELTA_STREAM: &str = "current_state_delta_stream";

/// Sequence row backing `state_groups.id` (Synapse `state_group_id_seq`).
pub const STATE_GROUP_SEQ: &str = "state_group_id_seq";

/// Synapse `MAX_STATE_DELTA_HOPS` (`databases/state/store.py`): once a delta
/// chain is this many groups deep, the next group is persisted as a full
/// snapshot instead of another delta.
pub const MAX_STATE_DELTA_HOPS: usize = 100;

/// Durable stream positions used by `StreamToken.un_partial_stated_rooms_key`.
pub const UN_PARTIAL_STATED_ROOM_STREAM: &str = "un_partial_stated_room_stream";
pub const UN_PARTIAL_STATED_EVENT_STREAM: &str = "un_partial_stated_event_stream";
pub const UN_PARTIAL_STATED_ROOM_SEQUENCE: &str = "un_partial_stated_room_stream_sequence";
pub const UN_PARTIAL_STATED_EVENT_SEQUENCE: &str = "un_partial_stated_event_stream_sequence";

/// Restart information for a room joined with omitted membership state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialStateRoom {
    pub room_id: String,
    pub device_lists_stream_id: i64,
    pub join_event_id: Option<String>,
    pub joined_via: String,
}

/// Record a faster join and the servers which may serve the omitted state.
/// Repeating a partial join replaces the server hint set atomically.
pub async fn stage_partial_state_room_txn(
    txn: &DatabaseTransaction,
    room_id: &str,
    joined_via: &str,
    join_event_id: &str,
    device_lists_stream_id: i64,
    servers: &[String],
) -> Result<(), DbErr> {
    txn.execute_raw(stmt(
        txn,
        "INSERT INTO partial_state_rooms \
         (room_id, device_lists_stream_id, join_event_id, joined_via) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT (room_id) DO UPDATE SET \
         device_lists_stream_id = excluded.device_lists_stream_id, \
         join_event_id = excluded.join_event_id, joined_via = excluded.joined_via",
        vec![
            room_id.into(),
            device_lists_stream_id.into(),
            join_event_id.into(),
            joined_via.into(),
        ],
    ))
    .await?;
    txn.execute_raw(stmt(
        txn,
        "DELETE FROM partial_state_rooms_servers WHERE room_id = ?",
        vec![room_id.into()],
    ))
    .await?;
    let mut servers: Vec<String> = servers
        .iter()
        .cloned()
        .chain(std::iter::once_with(|| joined_via.to_owned()))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    servers.sort();
    for server in servers {
        txn.execute_raw(stmt(
            txn,
            "INSERT INTO partial_state_rooms_servers (room_id, server_name) VALUES (?, ?)",
            vec![room_id.into(), server.into()],
        ))
        .await?;
    }
    Ok(())
}

/// Mark the state snapshots at these events as incomplete. Ids are durable so
/// a later full DAG can resolve exactly the snapshots which were staged.
pub async fn stage_partial_state_events_txn(
    txn: &DatabaseTransaction,
    room_id: &str,
    event_ids: &[String],
) -> Result<(), DbErr> {
    for event_id in event_ids {
        txn.execute_raw(stmt(
            txn,
            "INSERT INTO partial_state_events (room_id, event_id) VALUES (?, ?) \
             ON CONFLICT (room_id, event_id) DO NOTHING",
            vec![room_id.into(), event_id.into()],
        ))
        .await?;
    }
    Ok(())
}

pub async fn is_partial_state_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<bool, DbErr> {
    Ok(db
        .query_one_raw(stmt(
            db,
            "SELECT 1 FROM partial_state_rooms WHERE room_id = ?",
            vec![room_id.into()],
        ))
        .await?
        .is_some())
}

pub async fn is_partial_state_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<bool, DbErr> {
    Ok(db
        .query_one_raw(stmt(
            db,
            "SELECT 1 FROM partial_state_events WHERE event_id = ?",
            vec![event_id.into()],
        ))
        .await?
        .is_some())
}

pub async fn get_partial_state_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Option<PartialStateRoom>, DbErr> {
    let Some(row) = db
        .query_one_raw(stmt(
            db,
            "SELECT room_id, device_lists_stream_id, join_event_id, joined_via \
             FROM partial_state_rooms WHERE room_id = ?",
            vec![room_id.into()],
        ))
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(PartialStateRoom {
        room_id: row.try_get_by_index(0)?,
        device_lists_stream_id: row.try_get_by_index(1)?,
        join_event_id: row.try_get_by_index(2)?,
        joined_via: row.try_get_by_index(3)?,
    }))
}

pub async fn get_partial_state_servers_at_join(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT server_name FROM partial_state_rooms_servers \
             WHERE room_id = ? ORDER BY server_name",
            vec![room_id.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| row.try_get_by_index(0))
        .collect()
}

pub async fn get_partial_state_event_ids(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT event_id FROM partial_state_events WHERE room_id = ? ORDER BY event_id",
            vec![room_id.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| row.try_get_by_index(0))
        .collect()
}

/// Current committed token for sync's `un_partial_stated_rooms_key`.
pub async fn get_un_partial_stated_rooms_token(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    crate::repo::streams::stream_positions::get_current_token(db, UN_PARTIAL_STATED_ROOM_STREAM)
        .await
}

/// Rooms which became fully stated in `(last_id, current_id]`.
pub async fn get_un_partial_stated_rooms_between(
    db: &impl ConnectionTrait,
    last_id: i64,
    current_id: i64,
    room_ids: &[String],
) -> Result<HashSet<String>, DbErr> {
    if last_id == current_id || room_ids.is_empty() {
        return Ok(HashSet::new());
    }
    let marks = std::iter::repeat_n("?", room_ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let mut values = vec![last_id.into(), current_id.into()];
    values.extend(room_ids.iter().map(sea_orm::Value::from));
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!(
                "SELECT DISTINCT room_id FROM un_partial_stated_room_stream \
                 WHERE ? < stream_id AND stream_id <= ? AND room_id IN ({marks})"
            ),
            values,
        ))
        .await?;
    rows.into_iter()
        .map(|row| row.try_get_by_index(0))
        .collect::<Result<_, DbErr>>()
}

/// Resolve the partial snapshots covered by a newly arrived complete DAG.
/// Every resolved event gets an un-partial-stated event row. The room row is
/// cleared, and its sync stream advanced, only after no partial events remain.
/// Returns the new room stream id, or `None` while the room is still partial.
pub async fn advance_partial_state_room_txn(
    txn: &DatabaseTransaction,
    room_id: &str,
    full_state_event_ids: &[String],
) -> Result<Option<i64>, DbErr> {
    if !is_partial_state_room(txn, room_id).await? {
        return Ok(None);
    }
    let mut ids: Vec<String> = full_state_event_ids
        .iter()
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    ids.sort();
    let mut resolved = Vec::new();
    for event_id in ids {
        let row = txn
            .query_one_raw(stmt(
                txn,
                "SELECT 1 FROM partial_state_events AS p \
                 INNER JOIN events AS e ON e.event_id = p.event_id \
                 INNER JOIN event_to_state_groups AS g ON g.event_id = p.event_id \
                 WHERE p.room_id = ? AND p.event_id = ? AND NOT e.outlier",
                vec![room_id.into(), event_id.as_str().into()],
            ))
            .await?;
        if row.is_some() {
            resolved.push(event_id);
        }
    }
    if !resolved.is_empty() {
        let stream_ids = crate::repo::streams::stream_id_alloc::allocate_stream_ids(
            txn,
            UN_PARTIAL_STATED_EVENT_SEQUENCE,
            resolved.len() as u32,
        )
        .await?;
        for (event_id, stream_id) in resolved.iter().zip(&stream_ids) {
            txn.execute_raw(stmt(
                txn,
                "INSERT INTO un_partial_stated_event_stream \
                 (stream_id, instance_name, event_id, rejection_status_changed) \
                 VALUES (?, ?, ?, false)",
                vec![
                    (*stream_id).into(),
                    crate::repo::devices::DEFAULT_WRITER_INSTANCE.into(),
                    event_id.as_str().into(),
                ],
            ))
            .await?;
            txn.execute_raw(stmt(
                txn,
                "DELETE FROM partial_state_events WHERE event_id = ?",
                vec![event_id.as_str().into()],
            ))
            .await?;
        }
        if let Some(last) = stream_ids.last() {
            crate::repo::streams::stream_positions::advance_stream_position(
                txn,
                UN_PARTIAL_STATED_EVENT_STREAM,
                crate::repo::devices::DEFAULT_WRITER_INSTANCE,
                *last,
                true,
            )
            .await?;
        }
    }
    let remaining = txn
        .query_one_raw(stmt(
            txn,
            "SELECT 1 FROM partial_state_events WHERE room_id = ? LIMIT 1",
            vec![room_id.into()],
        ))
        .await?
        .is_some();
    if remaining {
        return Ok(None);
    }

    txn.execute_raw(stmt(
        txn,
        "DELETE FROM partial_state_rooms_servers WHERE room_id = ?",
        vec![room_id.into()],
    ))
    .await?;
    txn.execute_raw(stmt(
        txn,
        "DELETE FROM partial_state_rooms WHERE room_id = ?",
        vec![room_id.into()],
    ))
    .await?;
    let stream_id = crate::repo::streams::stream_id_alloc::allocate_stream_ids(
        txn,
        UN_PARTIAL_STATED_ROOM_SEQUENCE,
        1,
    )
    .await?[0];
    txn.execute_raw(stmt(
        txn,
        "INSERT INTO un_partial_stated_room_stream (stream_id, instance_name, room_id) \
         VALUES (?, ?, ?)",
        vec![
            stream_id.into(),
            crate::repo::devices::DEFAULT_WRITER_INSTANCE.into(),
            room_id.into(),
        ],
    ))
    .await?;
    crate::repo::streams::stream_positions::advance_stream_position(
        txn,
        UN_PARTIAL_STATED_ROOM_STREAM,
        crate::repo::devices::DEFAULT_WRITER_INSTANCE,
        stream_id,
        true,
    )
    .await?;
    Ok(Some(stream_id))
}

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// Whether `filter` wants the `(type, state_key)` entry. An empty filter
/// includes everything; each entry is `(type, state_key)` with `None` as a
/// wildcard in either slot, and a row is included when ANY entry matches.
fn filter_wants(filter: &StateFilter, event_type: &str, state_key: &str) -> bool {
    if filter.types.is_empty() {
        return true;
    }
    filter.types.iter().any(|(ty, key)| {
        ty.as_deref().is_none_or(|t| t == event_type)
            && key.as_deref().is_none_or(|k| k == state_key)
    })
}

/// The number of entries the filter can return when it names only concrete
/// keys (`None` when the filter has wildcards or includes everything) — the
/// `StateFilter.max_entries_returned` of Synapse, used to stop the chain walk
/// early.
fn filter_max_entries(filter: &StateFilter) -> Option<usize> {
    if filter.types.is_empty() {
        return None;
    }
    if filter
        .types
        .iter()
        .any(|(ty, key)| ty.is_none() || key.is_none())
    {
        return None;
    }
    Some(filter.types.len())
}

/// The state at one state group: walk the `state_group_edges` chain filling
/// missing keys from `state_groups_state` (the portable SQLite shape of
/// Synapse `_get_state_groups_from_groups_txn`). Newest deltas win; the walk
/// stops early when a concrete filter is satisfied.
async fn state_for_group(
    db: &impl ConnectionTrait,
    group: i64,
    filter: &StateFilter,
) -> Result<MutableStateMap<OwnedEventId>, DbErr> {
    let mut result: MutableStateMap<OwnedEventId> = StateMap::new();
    let max_entries = filter_max_entries(filter);
    let mut next_group = Some(group);
    while let Some(current) = next_group {
        let rows = state_groups_state::Entity::find()
            .filter(state_groups_state::Column::StateGroup.eq(current))
            .all(db)
            .await?;
        for row in rows {
            let key = (row.event_type.clone(), row.state_key.clone());
            if result.contains_key(&key) {
                continue;
            }
            if !filter_wants(filter, &row.event_type, &row.state_key) {
                continue;
            }
            result.insert(
                key,
                row.event_id.try_into().map_err(|e: ruma::IdParseError| {
                    DbErr::Custom(format!("state_groups_state.event_id: {e}"))
                })?,
            );
        }
        if let Some(max) = max_entries
            && result.len() >= max
        {
            break;
        }
        next_group = state_group_edges::Entity::find()
            .filter(state_group_edges::Column::StateGroup.eq(current))
            .one(db)
            .await?
            .map(|e| e.prev_state_group);
    }
    Ok(result)
}

/// Allocate the next `current_state_delta_stream` position.
///
/// The id comes from the **events** stream sequence (`events_stream_seq`):
/// Synapse's `_curr_state_delta_stream_id_gen` IS the events
/// `MultiWriterIdGenerator`, and `schema-state.json` requires
/// `current_state_delta_stream.stream_id` to live in the events stream id
/// space so `RoomStreamToken` windows (`from_token.room_key`) can see these
/// rows. A separate counter would drift below the events positions and make
/// every state/membership-delta window silently miss rows.
async fn next_delta_stream_id(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    let mut ids = allocate_ids(db, crate::repo::events::EVENTS_STREAM_SEQ, 1, true).await?;
    ids.pop()
        .ok_or_else(|| DbErr::Custom("current_state_delta_stream: no id".to_owned()))
}

/// Synapse `_filter_results_by_stream`: did this (instance, stream_id) row
/// fall in `(lower, upper]` of the multi-writer tokens? Rows without an
/// `instance_name` are treated as `"master"` (Synapse parity).
fn in_token_window(
    lower: Option<&RoomStreamToken>,
    upper: Option<&RoomStreamToken>,
    instance_name: Option<&str>,
    stream_id: i64,
) -> bool {
    let instance = instance_name.unwrap_or("master");
    let pos_for = |token: &RoomStreamToken| {
        token
            .instance_map
            .get(instance)
            .copied()
            .unwrap_or(token.stream)
    };
    if let Some(lower) = lower
        && stream_id <= pos_for(lower)
    {
        return false;
    }
    if let Some(upper) = upper
        && pos_for(upper) < stream_id
    {
        return false;
    }
    true
}

/// Full (type, state_key) -> event_id map of current state, optionally
/// filtered. CS getRoomState, create/membership helpers, push.
pub async fn get_current_state_ids(
    db: &impl ConnectionTrait,
    room_id: &str,
    filter: StateFilter,
) -> Result<MutableStateMap<OwnedEventId>, DbErr> {
    let rows = current_state_events::Entity::find()
        .filter(current_state_events::Column::RoomId.eq(room_id))
        .all(db)
        .await?;
    let mut out: MutableStateMap<OwnedEventId> = StateMap::new();
    for row in rows {
        if !filter_wants(&filter, &row.event_type, &row.state_key) {
            continue;
        }
        out.insert(
            (row.event_type, row.state_key),
            row.event_id.try_into().map_err(|e: ruma::IdParseError| {
                DbErr::Custom(format!("current_state_events.event_id: {e}"))
            })?,
        );
    }
    Ok(out)
}

/// Single current state entry. CS getRoomStateWithKey.
pub async fn get_current_state_event_id(
    db: &impl ConnectionTrait,
    room_id: &str,
    event_type: &str,
    state_key: &str,
) -> Result<Option<OwnedEventId>, DbErr> {
    let row = current_state_events::Entity::find()
        .filter(current_state_events::Column::RoomId.eq(room_id))
        .filter(current_state_events::Column::EventType.eq(event_type))
        .filter(current_state_events::Column::StateKey.eq(state_key))
        .one(db)
        .await?;
    row.map(|m| {
        m.event_id.try_into().map_err(|e: ruma::IdParseError| {
            DbErr::Custom(format!("current_state_events.event_id: {e}"))
        })
    })
    .transpose()
}

/// `current_state_delta_stream` rows in a stream window, grouped by
/// `stream_id` so a partial persist batch is never half-delivered (Synapse
/// `get_partial_current_state_deltas`: whole groups only, always at least the
/// first group; `has_more` says the window was clipped before `to_token`).
/// Multi-writer rows are filtered against the tokens' per-writer positions.
async fn state_deltas_in_window(
    db: &impl ConnectionTrait,
    room_ids: Option<&[String]>,
    from_token: Option<RoomStreamToken>,
    to_token: RoomStreamToken,
    limit: usize,
) -> Result<(Vec<StateDelta>, bool), DbErr> {
    let from_stream = from_token.as_ref().map(|t| t.stream).unwrap_or(i64::MIN);
    let to_max = to_token
        .instance_map
        .values()
        .copied()
        .max()
        .unwrap_or(to_token.stream);

    // 1) Group deltas by stream_id and pick the groups that fit the budget.
    let group_limit = limit.saturating_add(1) as i64;
    let grouped = {
        let mut sql = String::from(
            "SELECT stream_id, COUNT(*) AS c FROM current_state_delta_stream WHERE ? < stream_id AND stream_id <= ?",
        );
        let mut values = vec![from_stream.into(), to_max.into()];
        if let Some(room_ids) = room_ids {
            if room_ids.is_empty() {
                return Ok((Vec::new(), false));
            }
            sql.push_str(" AND room_id IN (");
            for (i, room_id) in room_ids.iter().enumerate() {
                if i > 0 {
                    sql.push_str(", ");
                }
                sql.push('?');
                values.push(room_id.as_str().into());
            }
            sql.push(')');
        }
        sql.push_str(" GROUP BY stream_id ORDER BY stream_id LIMIT ?");
        values.push(group_limit.into());
        let rows = db.query_all_raw(stmt(db, &sql, values)).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.try_get_by_index::<i64>(0)?,
                row.try_get_by_index::<i64>(1)?,
            ));
        }
        out
    };

    if grouped.is_empty() {
        return Ok((Vec::new(), false));
    }

    // Always retrieve the first group, at the bare minimum. This ensures the
    // caller always makes progress, even if a single group exceeds `limit`.
    let mut fetch_upto_stream_id = grouped[0].0;
    let mut included_rows = grouped[0].1;
    let mut included_all_groups = true;
    for (stream_id, count) in &grouped[1..] {
        if included_rows + *count > limit as i64 {
            included_all_groups = false;
            break;
        }
        included_rows += *count;
        fetch_upto_stream_id = *stream_id;
    }
    let caught_up = included_all_groups && (grouped.len() as i64) < group_limit;

    // 2) Fetch the rows of the included groups only.
    let mut sql = String::from(
        "SELECT instance_name, stream_id, room_id, type, state_key, event_id, prev_event_id
         FROM current_state_delta_stream
         WHERE ? < stream_id AND stream_id <= ?",
    );
    let mut values = vec![from_stream.into(), fetch_upto_stream_id.into()];
    if let Some(room_ids) = room_ids {
        sql.push_str(" AND room_id IN (");
        for (i, room_id) in room_ids.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push('?');
            values.push(room_id.as_str().into());
        }
        sql.push(')');
    }
    sql.push_str(" ORDER BY stream_id ASC");
    let rows = db.query_all_raw(stmt(db, &sql, values)).await?;

    let mut deltas = Vec::with_capacity(rows.len());
    for row in rows {
        let instance_name: Option<String> = row.try_get_by_index(0)?;
        let stream_id: i64 = row.try_get_by_index(1)?;
        if !in_token_window(
            from_token.as_ref(),
            Some(&to_token),
            instance_name.as_deref(),
            stream_id,
        ) {
            continue;
        }
        deltas.push(StateDelta {
            event_type: row.try_get_by_index(3)?,
            state_key: row.try_get_by_index(4)?,
            event_id: row.try_get_by_index(5)?,
            prev_event_id: row.try_get_by_index(6)?,
        });
    }
    let has_more = !caught_up;
    Ok((deltas, has_more))
}

/// `current_state_delta_stream` rows in a stream window (persist-batch
/// aware). Sync compute_state_delta and membership feeds. Groups rows by
/// `stream_id` so a partial batch is not half-delivered.
pub async fn get_current_state_deltas(
    db: &impl ConnectionTrait,
    room_id: &str,
    from_token: Option<RoomStreamToken>,
    to_token: RoomStreamToken,
    limit: usize,
) -> Result<(Vec<StateDelta>, bool /*has_more*/), DbErr> {
    let rooms = vec![room_id.to_owned()];
    state_deltas_in_window(db, Some(&rooms), from_token, to_token, limit).await
}

/// Per-room variant of [`get_current_state_deltas`] for /sync room-scoped
/// state. Groups by `stream_id` the same way; the `limit` clips whole groups
/// only.
pub async fn get_current_state_deltas_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    from_token: Option<RoomStreamToken>,
    to_token: RoomStreamToken,
    limit: usize,
) -> Result<Vec<StateDelta>, DbErr> {
    let rooms = vec![room_id.to_owned()];
    let (deltas, _) = state_deltas_in_window(db, Some(&rooms), from_token, to_token, limit).await?;
    Ok(deltas)
}

/// Cross-room state-delta feed used by sync to notice membership changes that
/// should wake a user. Same grouping as [`get_current_state_deltas`].
pub async fn get_current_state_deltas_for_rooms(
    db: &impl ConnectionTrait,
    room_ids: &[OwnedRoomId],
    from_token: Option<RoomStreamToken>,
    to_token: RoomStreamToken,
    limit: usize,
) -> Result<Vec<StateDelta>, DbErr> {
    let rooms: Vec<String> = room_ids.iter().map(|r| r.to_string()).collect();
    let (deltas, _) = state_deltas_in_window(db, Some(&rooms), from_token, to_token, limit).await?;
    Ok(deltas)
}

/// One `current_state_delta_stream` row as Synapse's `StateDelta`
/// (`storage/databases/main/state_deltas.py`) carries it: `room_id` and
/// `stream_id` included. The shared [`StateDelta`] drops both, and the
/// background stats consumer needs them to fold per-room counters and to
/// advance a durable cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamStateDelta {
    pub stream_id: i64,
    pub room_id: String,
    pub event_type: String,
    pub state_key: String,
    /// The new event at this key, or `None` when the state was deleted.
    pub event_id: Option<String>,
    /// The event this replaced, or `None` when the key is new state.
    pub prev_event_id: Option<String>,
}

/// Cross-room `current_state_delta_stream` window for background consumers —
/// Synapse `StateDeltasStore.get_partial_current_state_deltas`
/// (`storage/databases/main/state_deltas.py:80`), the feed
/// `StatsHandler._unsafe_process` reads as `get_current_state_deltas(pos,
/// max_stream)`.
///
/// Rows are grouped by `stream_id` so a partial persist batch is never
/// half-delivered: whole groups only, always at least the first group. The
/// returned position is the stream id the window is complete through (Synapse's
/// clipped stream id) — persisting it as the consumer cursor is what makes a
/// crash between the stats write and the cursor write re-deliver the same
/// whole groups rather than skip half of one.
pub async fn get_all_current_state_deltas(
    db: &impl ConnectionTrait,
    prev_stream_id: i64,
    max_stream_id: i64,
    limit: usize,
) -> Result<(i64, Vec<StreamStateDelta>), DbErr> {
    if limit == 0 {
        return Err(DbErr::Custom(
            "get_all_current_state_deltas: limit must be positive".to_owned(),
        ));
    }
    // 1) Group deltas by stream_id and pick the groups that fit the budget
    //    (Synapse `get_current_state_deltas_txn`).
    let group_limit = limit.saturating_add(1) as i64;
    let grouped = {
        let sql = "SELECT stream_id, COUNT(*) AS c FROM current_state_delta_stream \
                   WHERE ? < stream_id AND stream_id <= ? \
                   GROUP BY stream_id ORDER BY stream_id LIMIT ?";
        let rows = db
            .query_all_raw(stmt(
                db,
                sql,
                vec![
                    prev_stream_id.into(),
                    max_stream_id.into(),
                    group_limit.into(),
                ],
            ))
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.try_get_by_index::<i64>(0)?,
                row.try_get_by_index::<i64>(1)?,
            ));
        }
        out
    };
    if grouped.is_empty() {
        return Ok((max_stream_id, Vec::new()));
    }

    // Always retrieve the first group, at the bare minimum (progress even when
    // one group exceeds `limit`).
    let mut fetch_upto_stream_id = grouped[0].0;
    let mut included_rows = grouped[0].1;
    let mut included_all_groups = true;
    for (stream_id, count) in &grouped[1..] {
        if included_rows + *count > limit as i64 {
            included_all_groups = false;
            break;
        }
        included_rows += *count;
        fetch_upto_stream_id = *stream_id;
    }
    let caught_up = included_all_groups && (grouped.len() as i64) < group_limit;
    let clipped_stream_id = if caught_up {
        max_stream_id
    } else {
        fetch_upto_stream_id
    };

    // 2) Fetch the rows of the included groups only.
    let sql = "SELECT stream_id, room_id, type, state_key, event_id, prev_event_id \
               FROM current_state_delta_stream \
               WHERE ? < stream_id AND stream_id <= ? \
               ORDER BY stream_id ASC";
    let rows = db
        .query_all_raw(stmt(
            db,
            sql,
            vec![prev_stream_id.into(), fetch_upto_stream_id.into()],
        ))
        .await?;
    let mut deltas = Vec::with_capacity(rows.len());
    for row in rows {
        deltas.push(StreamStateDelta {
            stream_id: row.try_get_by_index(0)?,
            room_id: row.try_get_by_index(1)?,
            event_type: row.try_get_by_index(2)?,
            state_key: row.try_get_by_index(3)?,
            event_id: row.try_get_by_index(4)?,
            prev_event_id: row.try_get_by_index(5)?,
        });
    }
    Ok((clipped_stream_id, deltas))
}

/// One `current_state_delta_stream` membership row with its room. Synapse's
/// `StateDelta` carries `room_id`; the shared [`StateDelta`] type does not,
/// and the cross-room membership feeds (`/keys/changes`, sync device lists)
/// need to know which room a membership changed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipDelta {
    pub room_id: String,
    /// The membership event's state key — the affected user.
    pub state_key: String,
    pub event_id: Option<String>,
    pub prev_event_id: Option<String>,
}

/// Synapse `get_current_state_delta_membership_changes_for_user`: every
/// `m.room.member` delta whose `state_key` is `user_id` in
/// `(from_token, to_token]`, across all rooms — the caller's own
/// join/leave/knock history for `handlers/device.py:get_user_ids_changed`.
pub async fn get_current_state_delta_membership_changes_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    from_token: Option<RoomStreamToken>,
    to_token: RoomStreamToken,
) -> Result<Vec<MembershipDelta>, DbErr> {
    let keys = [user_id.to_owned()];
    membership_deltas_in_window(db, Some(&keys), None, from_token, to_token).await
}

/// Membership deltas (any user) in `room_ids` over the window — Synapse's
/// `get_current_state_deltas_for_rooms` filtered to `EventTypes.Member`
/// (`get_user_ids_changed` step 2: who joined/left a room we are in).
pub async fn get_current_state_membership_deltas_for_rooms(
    db: &impl ConnectionTrait,
    room_ids: &[String],
    from_token: Option<RoomStreamToken>,
    to_token: RoomStreamToken,
) -> Result<Vec<MembershipDelta>, DbErr> {
    membership_deltas_in_window(db, None, Some(room_ids), from_token, to_token).await
}

/// `m.room.member` rows of `current_state_delta_stream` in the window,
/// filtered to `state_keys` (when given) and/or `room_ids` (when given).
/// Whole-window read like Synapse's membership feeds — no limit, because a
/// clipped feed silently drops users from `/keys/changes`.
async fn membership_deltas_in_window(
    db: &impl ConnectionTrait,
    state_keys: Option<&[String]>,
    room_ids: Option<&[String]>,
    from_token: Option<RoomStreamToken>,
    to_token: RoomStreamToken,
) -> Result<Vec<MembershipDelta>, DbErr> {
    if let Some(rooms) = room_ids
        && rooms.is_empty()
    {
        return Ok(Vec::new());
    }
    if let Some(keys) = state_keys
        && keys.is_empty()
    {
        return Ok(Vec::new());
    }
    let from_stream = from_token.as_ref().map(|t| t.stream).unwrap_or(i64::MIN);
    let to_max = to_token
        .instance_map
        .values()
        .copied()
        .max()
        .unwrap_or(to_token.stream);

    // Backend-specific placeholders: `$n` on PostgreSQL, `?` elsewhere.
    let backend = db.get_database_backend();
    let mut slot = 0;
    let mut next_ph = || {
        let placeholder = match backend {
            sea_orm::DbBackend::Postgres => format!("${}", slot + 1),
            _ => "?".to_owned(),
        };
        slot += 1;
        placeholder
    };

    let (from_ph, to_ph) = (next_ph(), next_ph());
    let mut sql = format!(
        "SELECT instance_name, stream_id, room_id, state_key, event_id, prev_event_id \
         FROM current_state_delta_stream \
         WHERE type = 'm.room.member' AND {from_ph} < stream_id AND stream_id <= {to_ph}",
    );
    let mut values = vec![from_stream.into(), to_max.into()];
    if let Some(rooms) = room_ids {
        sql.push_str(" AND room_id IN (");
        for (i, room_id) in rooms.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&next_ph());
            values.push(room_id.as_str().into());
        }
        sql.push(')');
    }
    if let Some(keys) = state_keys {
        sql.push_str(" AND state_key IN (");
        for (i, key) in keys.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&next_ph());
            values.push(key.as_str().into());
        }
        sql.push(')');
    }
    sql.push_str(" ORDER BY stream_id ASC");

    let rows = db.query_all_raw(stmt(db, &sql, values)).await?;
    let mut deltas = Vec::with_capacity(rows.len());
    for row in rows {
        let instance_name: Option<String> = row.try_get_by_index(0)?;
        let stream_id: i64 = row.try_get_by_index(1)?;
        if !in_token_window(
            from_token.as_ref(),
            Some(&to_token),
            instance_name.as_deref(),
            stream_id,
        ) {
            continue;
        }
        deltas.push(MembershipDelta {
            room_id: row.try_get_by_index(2)?,
            state_key: row.try_get_by_index(3)?,
            event_id: row.try_get_by_index(4)?,
            prev_event_id: row.try_get_by_index(5)?,
        });
    }
    Ok(deltas)
}

/// Whether an event row exists and is an outlier. Unlike `get_event_json`,
/// this lets federation reprocess an outlier when its references arrive.
pub async fn event_outlier(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Option<bool>, DbErr> {
    let Some(row) = db
        .query_one_raw(stmt(
            db,
            "SELECT outlier FROM events WHERE event_id = ?",
            vec![event_id.into()],
        ))
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(row.try_get_by_index(0)?))
}

/// Persist an inbound event whose prev/auth/state references are not all in
/// the timeline yet. Outliers have no state group and do not move current
/// state or either DAG frontier; their edges remain available for the later
/// de-outliering pass. Returns the event stream ordering, or the existing one
/// when this was a duplicate delivery.
pub async fn persist_outlier_txn(
    txn: &DatabaseTransaction,
    item: &crate::repo::persist::EventToPersist,
) -> Result<i64, DbErr> {
    let event = &item.event;
    let for_update = matches!(
        txn.get_database_backend(),
        DatabaseBackend::Postgres | DatabaseBackend::MySql
    );
    txn.query_one_raw(stmt(
        txn,
        if for_update {
            "SELECT 1 FROM rooms WHERE room_id = ? FOR UPDATE"
        } else {
            "SELECT 1 FROM rooms WHERE room_id = ?"
        },
        vec![event.room_id.as_str().into()],
    ))
    .await?;
    if let Some(row) = txn
        .query_one_raw(stmt(
            txn,
            "SELECT stream_ordering FROM events WHERE event_id = ?",
            vec![event.event_id.as_str().into()],
        ))
        .await?
    {
        return row.try_get_by_index(0);
    }
    let stream_ordering = crate::repo::events::allocate_stream_ids_txn(
        txn,
        crate::repo::events::EVENTS_STREAM_SEQ,
        1,
    )
    .await?[0];
    txn.execute_raw(stmt(
        txn,
        "INSERT INTO events \
         (topological_ordering, event_id, type, room_id, outlier, depth, \
          origin_server_ts, received_ts, sender, contains_url, instance_name, \
          stream_ordering, state_key, rejection_reason, soft_failed) \
         VALUES (?, ?, ?, ?, true, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
        vec![
            item.depth.into(),
            event.event_id.as_str().into(),
            event.event_type.as_str().into(),
            event.room_id.as_str().into(),
            item.depth.into(),
            event.origin_server_ts.into(),
            crate::repo::auth::now_ms().into(),
            event.sender.as_str().into(),
            event.content.get("url").is_some().into(),
            crate::repo::devices::DEFAULT_WRITER_INSTANCE.into(),
            stream_ordering.into(),
            event.state_key.as_deref().map_or_else(
                || sea_orm::Value::from(None::<String>),
                sea_orm::Value::from,
            ),
            item.soft_failed.into(),
        ],
    ))
    .await?;
    let json = serde_json::to_string(&item.pdu_json)
        .map_err(|error| DbErr::Custom(format!("pdu_json: {error}")))?;
    txn.execute_raw(stmt(
        txn,
        "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
         VALUES (?, ?, '{}', ?, 2)",
        vec![
            event.event_id.as_str().into(),
            event.room_id.as_str().into(),
            json.into(),
        ],
    ))
    .await?;
    let edges: Vec<(String, String, Option<String>, bool)> = item
        .prev_events
        .iter()
        .map(|prev| {
            (
                event.event_id.clone(),
                prev.clone(),
                Some(event.room_id.clone()),
                false,
            )
        })
        .collect();
    crate::repo::rooms::insert_event_edges(txn, &edges).await?;
    if let Some(prev_state) = &item.prev_state_events {
        let state_edges: Vec<(String, String, String)> = prev_state
            .iter()
            .map(|prev| (event.event_id.clone(), event.room_id.clone(), prev.clone()))
            .collect();
        crate::repo::rooms::insert_event_prev_state(txn, &state_edges).await?;
    }
    let auth_edges: Vec<(String, String, String)> = item
        .auth_events
        .iter()
        .map(|auth| (event.event_id.clone(), event.room_id.clone(), auth.clone()))
        .collect();
    crate::repo::rooms::insert_event_auth_edges(txn, &auth_edges).await?;
    let inputs = [crate::repo::rooms::ChainCoverInput {
        event_id: event.event_id.clone(),
        event_type: event.event_type.clone(),
        state_key: event.state_key.clone().unwrap_or_default(),
        auth_event_ids: item.auth_events.clone(),
    }];
    let links =
        crate::repo::rooms::calculate_chain_cover_index_for_events(txn, &event.room_id, &inputs)
            .await?;
    crate::repo::rooms::persist_chain_cover_index(txn, &links).await?;
    Ok(stream_ordering)
}

/// Remove the two row representations which normal persist re-inserts when
/// an outlier's references become complete. Edges and chain cover are kept:
/// their inserts are idempotent and they describe the same signed PDU.
pub async fn prepare_outlier_for_repersist_txn(
    txn: &DatabaseTransaction,
    event_id: &str,
) -> Result<bool, DbErr> {
    let deleted = txn
        .execute_raw(stmt(
            txn,
            "DELETE FROM events WHERE event_id = ? AND outlier",
            vec![event_id.into()],
        ))
        .await?;
    if deleted.rows_affected() == 0 {
        return Ok(false);
    }
    txn.execute_raw(stmt(
        txn,
        "DELETE FROM event_json WHERE event_id = ?",
        vec![event_id.into()],
    ))
    .await?;
    Ok(true)
}

/// Persist a new state group (delta from `prev_group` or full
/// `current_state_ids`) and map `event_id` -> group. Used on event persist;
/// the caller supplies the transaction. Mirrors Synapse `store_state_group`:
/// a delta group is written only while the chain is shorter than
/// [`MAX_STATE_DELTA_HOPS`], else the state is snapshotted in full. The id
/// comes from the `state_group_id_seq` sequence row inside the transaction.
pub async fn store_state_group(
    db: &DatabaseTransaction,
    event_id: &str,
    room_id: &str,
    prev_group: Option<i64>,
    delta_ids: Option<StateMap<OwnedEventId>>,
    current_state_ids: Option<StateMap<OwnedEventId>>,
) -> Result<i64, DbErr> {
    if prev_group.is_none() && current_state_ids.is_none() {
        return Err(DbErr::Custom(
            "current_state_ids and prev_group can't both be None".to_owned(),
        ));
    }
    if prev_group.is_some() && delta_ids.is_none() {
        return Err(DbErr::Custom(
            "delta_ids is None when prev_group is not None".to_owned(),
        ));
    }

    // Delta path: only while the chain is short enough (Synapse
    // `insert_delta_group_txn` + `_count_state_group_hops_txn`).
    if let (Some(prev_group), Some(delta_ids)) = (prev_group, delta_ids.as_ref()) {
        let hops = count_state_group_hops(db, prev_group).await?;
        if hops < MAX_STATE_DELTA_HOPS {
            let state_group = allocate_state_group(db).await?;
            state_groups::Entity::insert(state_groups::ActiveModel {
                id: Set(state_group),
                room_id: Set(room_id.to_owned()),
                event_id: Set(event_id.to_owned()),
            })
            .exec(db)
            .await?;
            state_group_edges::Entity::insert(state_group_edges::ActiveModel {
                state_group: Set(state_group),
                prev_state_group: Set(prev_group),
            })
            .exec(db)
            .await?;
            insert_state_rows(db, state_group, room_id, delta_ids).await?;
            map_event_to_state_group(db, event_id, state_group).await?;
            return Ok(state_group);
        }
        // Chain too long: fall through and snapshot the full state below.
    }

    let current_state_ids = match current_state_ids {
        Some(ids) => ids,
        None => {
            // Reconstruct the full state from prev_group + delta.
            let prev_group = prev_group.ok_or_else(|| {
                DbErr::Custom("store_state_group: no prev_group to expand".to_owned())
            })?;
            let delta_ids = delta_ids.unwrap_or_default();
            let mut ids = state_for_group(db, prev_group, &StateFilter::default()).await?;
            for (key, value) in delta_ids {
                ids.insert(key, value);
            }
            ids
        }
    };

    let state_group = allocate_state_group(db).await?;
    state_groups::Entity::insert(state_groups::ActiveModel {
        id: Set(state_group),
        room_id: Set(room_id.to_owned()),
        event_id: Set(event_id.to_owned()),
    })
    .exec(db)
    .await?;
    insert_state_rows(db, state_group, room_id, &current_state_ids).await?;
    map_event_to_state_group(db, event_id, state_group).await?;
    Ok(state_group)
}

async fn allocate_state_group(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    let mut ids = allocate_ids(db, STATE_GROUP_SEQ, 1, true).await?;
    ids.pop()
        .ok_or_else(|| DbErr::Custom("state_group_id_seq: no id".to_owned()))
}

async fn insert_state_rows(
    db: &impl ConnectionTrait,
    state_group: i64,
    room_id: &str,
    ids: &StateMap<OwnedEventId>,
) -> Result<(), DbErr> {
    for ((event_type, state_key), event_id) in ids {
        state_groups_state::Entity::insert(state_groups_state::ActiveModel {
            state_group: Set(state_group),
            room_id: Set(room_id.to_owned()),
            event_type: Set(event_type.clone()),
            state_key: Set(state_key.clone()),
            event_id: Set(event_id.to_string()),
        })
        .exec(db)
        .await?;
    }
    Ok(())
}

async fn map_event_to_state_group(
    db: &impl ConnectionTrait,
    event_id: &str,
    state_group: i64,
) -> Result<(), DbErr> {
    event_to_state_groups::Entity::insert(event_to_state_groups::ActiveModel {
        event_id: Set(event_id.to_owned()),
        state_group: Set(state_group),
    })
    .on_conflict(
        OnConflict::column(event_to_state_groups::Column::EventId)
            .update_column(event_to_state_groups::Column::StateGroup)
            .to_owned(),
    )
    .exec(db)
    .await?;
    Ok(())
}

/// Synapse `_count_state_group_hops_txn`: how many groups the delta chain
/// from `state_group` has, including itself. A missing edge ends the walk.
async fn count_state_group_hops(
    db: &impl ConnectionTrait,
    state_group: i64,
) -> Result<usize, DbErr> {
    let mut count = 0usize;
    let mut next = Some(state_group);
    while let Some(current) = next {
        count += 1;
        if count > MAX_STATE_DELTA_HOPS {
            break;
        }
        next = state_group_edges::Entity::find()
            .filter(state_group_edges::Column::StateGroup.eq(current))
            .one(db)
            .await?
            .map(|e| e.prev_state_group);
    }
    Ok(count)
}

/// Apply a state delta to `current_state_events` and append
/// `current_state_delta_stream` rows (`event_id`/`prev_event_id` resolution
/// included). The only writer of `current_state_events`. Called from persist;
/// when the caller passes every current key in `to_delete` it emits the
/// delete-all deltas (Synapse `no_longer_in_room`).
///
/// `event_stream_ordering` is looked up from the `events` row written earlier
/// in the same persist transaction (write order is what makes the soft
/// reference safe); unknown events leave the column NULL, matching Synapse's
/// nullable `ADD COLUMN` DDL.
pub async fn update_current_state(
    db: &DatabaseTransaction,
    room_id: &str,
    to_insert: StateMap<OwnedEventId>,
    to_delete: StateMap<OwnedEventId>,
) -> Result<(), DbErr> {
    if to_insert.is_empty() && to_delete.is_empty() {
        return Ok(());
    }
    let stream_id = next_delta_stream_id(db).await?;

    // 1) Delta stream rows BEFORE the current-state rewrite, so the
    // subquery below resolves `prev_event_id` (Synapse's order).
    for (event_type, state_key) in to_delete.keys().chain(to_insert.keys()) {
        let new_event_id: Option<String> = to_insert
            .get(&(event_type.clone(), state_key.clone()))
            .map(|e| e.to_string());
        current_state_delta_stream::Entity::insert(current_state_delta_stream::ActiveModel {
            stream_id: Set(stream_id),
            room_id: Set(room_id.to_owned()),
            event_type: Set(event_type.clone()),
            state_key: Set(state_key.clone()),
            event_id: Set(new_event_id),
            prev_event_id: Set(
                current_state_event_id_of(db, room_id, event_type, state_key).await?,
            ),
            instance_name: Set(Some(
                crate::repo::devices::DEFAULT_WRITER_INSTANCE.to_owned(),
            )),
        })
        .exec(db)
        .await?;
    }

    // 2) Rewrite current_state_events for the touched keys.
    for (event_type, state_key) in to_delete.keys().chain(to_insert.keys()) {
        current_state_events::Entity::delete_many()
            .filter(current_state_events::Column::RoomId.eq(room_id))
            .filter(current_state_events::Column::EventType.eq(event_type.as_str()))
            .filter(current_state_events::Column::StateKey.eq(state_key.as_str()))
            .exec(db)
            .await?;
    }
    for ((event_type, state_key), event_id) in &to_insert {
        let membership = if event_type == "m.room.member" {
            Some(state_key.clone())
        } else {
            None
        };
        let event_stream_ordering = event_stream_ordering_of(db, event_id.as_str()).await?;
        current_state_events::Entity::insert(current_state_events::ActiveModel {
            event_id: Set(event_id.to_string()),
            room_id: Set(room_id.to_owned()),
            event_type: Set(event_type.clone()),
            state_key: Set(state_key.clone()),
            membership: Set(membership),
            event_stream_ordering: Set(event_stream_ordering),
        })
        .exec(db)
        .await?;
    }
    Ok(())
}

async fn current_state_event_id_of(
    db: &impl ConnectionTrait,
    room_id: &str,
    event_type: &str,
    state_key: &str,
) -> Result<Option<String>, DbErr> {
    let row = current_state_events::Entity::find()
        .filter(current_state_events::Column::RoomId.eq(room_id))
        .filter(current_state_events::Column::EventType.eq(event_type))
        .filter(current_state_events::Column::StateKey.eq(state_key))
        .one(db)
        .await?;
    Ok(row.map(|m| m.event_id))
}

async fn event_stream_ordering_of(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Option<i64>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT stream_ordering FROM events WHERE event_id = ?",
            vec![event_id.into()],
        ))
        .await?;
    match row {
        Some(row) => row.try_get_by_index(0),
        None => Ok(None),
    }
}

/// State map at a historical event via `event_to_state_groups` + the
/// state-group chain walk. Sync state-at-event, /messages, /context. Unknown
/// events have no state group and raise `RecordNotFound`.
pub async fn get_state_ids_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
    filter: StateFilter,
) -> Result<MutableStateMap<OwnedEventId>, DbErr> {
    let groups = get_state_group_for_events(
        db,
        &[event_id
            .try_into()
            .map_err(|e: ruma::IdParseError| DbErr::Custom(format!("event_id: {e}")))?],
    )
    .await?;
    let group = *groups
        .values()
        .next()
        .ok_or_else(|| DbErr::RecordNotFound(format!("event_to_state_groups: {event_id}")))?;
    state_for_group(db, group, &filter).await
}

/// State map after a historical event. State groups hold the state BEFORE
/// their event, so an unrejected state event must be overlaid onto its group
/// (Synapse `StateStorageController.get_state_after_event`).
pub async fn get_state_after_event(
    db: &impl ConnectionTrait,
    event_id: &str,
    filter: StateFilter,
) -> Result<MutableStateMap<OwnedEventId>, DbErr> {
    let mut state = get_state_ids_for_event(db, event_id, filter.clone()).await?;
    let event = events::Entity::find_by_id(event_id)
        .one(db)
        .await?
        .ok_or_else(|| DbErr::RecordNotFound(format!("events: {event_id}")))?;
    if event.rejection_reason.is_none()
        && let Some(state_key) = event.state_key
        && filter_wants(&filter, &event.event_type, &state_key)
    {
        let event_id = OwnedEventId::try_from(event_id)
            .map_err(|error| DbErr::Custom(format!("event_id: {error}")))?;
        state.insert((event.event_type, state_key), event_id);
    }
    Ok(state)
}

/// Batch variant of [`get_state_ids_for_event`] for timeline pagination.
pub async fn get_state_ids_for_events(
    db: &impl ConnectionTrait,
    event_ids: &[OwnedEventId],
    filter: StateFilter,
) -> Result<HashMap<OwnedEventId, MutableStateMap<OwnedEventId>>, DbErr> {
    let groups = get_state_group_for_events(db, event_ids).await?;
    let mut out = HashMap::new();
    for event_id in event_ids {
        let group = groups
            .get(event_id)
            .ok_or_else(|| DbErr::RecordNotFound(format!("event_to_state_groups: {event_id}")))?;
        out.insert(
            event_id.clone(),
            state_for_group(db, *group, &filter).await?,
        );
    }
    Ok(out)
}

/// Delta from the previous group plus `prev_group` id — the
/// `state_groups_state` + `state_group_edges` pair. `None` when the state
/// group does not exist; `Some((None, empty))` when it is a full snapshot.
/// (The chain-length guard [`MAX_STATE_DELTA_HOPS`] lives on the write side,
/// [`store_state_group`]; a read is a single hop, Synapse
/// `get_state_group_delta`.)
pub async fn get_state_group_delta(
    db: &impl ConnectionTrait,
    state_group: i64,
) -> Result<Option<(Option<i64>, StateMap<OwnedEventId>)>, DbErr> {
    let exists = state_groups::Entity::find_by_id(state_group)
        .one(db)
        .await?
        .is_some();
    if !exists {
        return Ok(None);
    }
    let edge = state_group_edges::Entity::find()
        .filter(state_group_edges::Column::StateGroup.eq(state_group))
        .one(db)
        .await?;
    let Some(prev_group) = edge.map(|e| e.prev_state_group) else {
        return Ok(Some((None, StateMap::new())));
    };
    let rows = state_groups_state::Entity::find()
        .filter(state_groups_state::Column::StateGroup.eq(state_group))
        .all(db)
        .await?;
    let mut delta = StateMap::new();
    for row in rows {
        delta.insert(
            (row.event_type, row.state_key),
            row.event_id.try_into().map_err(|e: ruma::IdParseError| {
                DbErr::Custom(format!("state_groups_state.event_id: {e}"))
            })?,
        );
    }
    Ok(Some((Some(prev_group), delta)))
}

/// event_id -> state_group. Raises `RecordNotFound` if any event is unknown /
/// outlier (no `event_to_state_groups` row).
pub async fn get_state_group_for_events(
    db: &impl ConnectionTrait,
    event_ids: &[OwnedEventId],
) -> Result<HashMap<OwnedEventId, i64>, DbErr> {
    let mut out = HashMap::with_capacity(event_ids.len());
    if event_ids.is_empty() {
        return Ok(out);
    }
    let names: Vec<String> = event_ids.iter().map(|e| e.to_string()).collect();
    let rows = event_to_state_groups::Entity::find()
        .filter(event_to_state_groups::Column::EventId.is_in(names))
        .all(db)
        .await?;
    for row in rows {
        let event_id: OwnedEventId = row.event_id.try_into().map_err(|e: ruma::IdParseError| {
            DbErr::Custom(format!("event_to_state_groups.event_id: {e}"))
        })?;
        out.insert(event_id, row.state_group);
    }
    for event_id in event_ids {
        if !out.contains_key(event_id) {
            return Err(DbErr::RecordNotFound(format!(
                "event_to_state_groups: {event_id}"
            )));
        }
    }
    Ok(out)
}

/// Whether each event_id is still in `current_state_events`. Redaction /
/// relation / visibility decisions.
pub async fn check_if_events_in_current_state(
    db: &impl ConnectionTrait,
    event_ids: &[OwnedEventId],
) -> Result<HashMap<OwnedEventId, bool>, DbErr> {
    let mut out = HashMap::with_capacity(event_ids.len());
    for event_id in event_ids {
        let found = current_state_events::Entity::find()
            .filter(current_state_events::Column::EventId.eq(event_id.as_str()))
            .one(db)
            .await?
            .is_some();
        out.insert(event_id.clone(), found);
    }
    Ok(out)
}

/// Subset of state groups still referenced by `event_to_state_groups`. Used
/// by state-group GC; kept because deletion is reachable from room-purge
/// paths that CS can trigger.
pub async fn get_referenced_state_groups(
    db: &impl ConnectionTrait,
    state_groups: &[i64],
) -> Result<HashSet<i64>, DbErr> {
    if state_groups.is_empty() {
        return Ok(HashSet::new());
    }
    let rows = event_to_state_groups::Entity::find()
        .filter(event_to_state_groups::Column::StateGroup.is_in(state_groups.to_vec()))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|m| m.state_group).collect())
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage against SQLite in-memory running the real
    //! 0400_rooms + 0500_events + 0600_state + 0700_streams DDL: current
    //! state, the delta stream grouping, and the state-group chain walk.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../migrations/0400_rooms.sql"),
            include_str!("../migrations/0500_events.sql"),
            include_str!("../migrations/0600_state.sql"),
            include_str!("../migrations/0700_state_dag.sql"),
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1900_membership_projection.sql"),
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

    fn eid(n: &str) -> OwnedEventId {
        format!("${n}").try_into().unwrap()
    }

    fn key(ty: &str, sk: &str) -> (String, String) {
        (ty.to_owned(), sk.to_owned())
    }

    async fn insert_event(db: &DatabaseConnection, event_id: &str, stream_ordering: i64) {
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             stream_ordering, state_key) VALUES ({stream_ordering}, '{event_id}', 'm.room.message', '!r:hs', false, 0, {stream_ordering}, NULL)"
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn current_state_round_trip() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        let mut to_insert = StateMap::new();
        to_insert.insert(key("m.room.member", "@a:hs"), eid("alice"));
        to_insert.insert(key("m.room.topic", ""), eid("topic"));
        update_current_state(&txn, "!r:hs", to_insert, StateMap::new())
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let all = get_current_state_ids(&db, "!r:hs", StateFilter::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[&key("m.room.member", "@a:hs")], eid("alice"));

        let one = get_current_state_event_id(&db, "!r:hs", "m.room.topic", "")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one, eid("topic"));
        assert!(
            get_current_state_event_id(&db, "!r:hs", "m.room.name", "")
                .await
                .unwrap()
                .is_none()
        );

        // Filter: members only.
        let filter = StateFilter {
            types: vec![(Some("m.room.member".to_owned()), None)],
        };
        let members = get_current_state_ids(&db, "!r:hs", filter).await.unwrap();
        assert_eq!(members.len(), 1);

        // Replace + delete.
        let txn = db.begin().await.unwrap();
        let mut to_insert = StateMap::new();
        to_insert.insert(key("m.room.topic", ""), eid("topic2"));
        let mut to_delete = StateMap::new();
        to_delete.insert(key("m.room.member", "@a:hs"), eid("alice"));
        update_current_state(&txn, "!r:hs", to_insert, to_delete)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let all = get_current_state_ids(&db, "!r:hs", StateFilter::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[&key("m.room.topic", "")], eid("topic2"));

        // Deltas: batch 1 wrote 2 rows on one stream id, batch 2 wrote 2 more.
        let (deltas, has_more) = get_current_state_deltas(
            &db,
            "!r:hs",
            Some(RoomStreamToken::live(0)),
            RoomStreamToken::live(2),
            100,
        )
        .await
        .unwrap();
        assert_eq!(deltas.len(), 4);
        assert!(!has_more);
        assert_eq!(deltas[0].event_id.as_deref(), Some("$alice"));
        assert_eq!(deltas[0].prev_event_id, None);
    }

    #[tokio::test]
    async fn delta_batches_are_never_half_delivered() {
        let db = test_db().await;
        // Two persist batches, two rows each (same stream id per batch).
        for n in 0..2 {
            let txn = db.begin().await.unwrap();
            let mut to_insert = StateMap::new();
            to_insert.insert(key("m.room.topic", ""), eid(&format!("t{n}")));
            to_insert.insert(key("m.room.name", ""), eid(&format!("n{n}")));
            update_current_state(&txn, "!r:hs", to_insert, StateMap::new())
                .await
                .unwrap();
            txn.commit().await.unwrap();
        }

        // A limit of 1 still returns the whole first batch (2 rows).
        let (deltas, has_more) = get_current_state_deltas(
            &db,
            "!r:hs",
            Some(RoomStreamToken::live(0)),
            RoomStreamToken::live(2),
            1,
        )
        .await
        .unwrap();
        assert_eq!(deltas.len(), 2, "first group always comes back whole");
        assert!(has_more, "second group was clipped");

        // Per-room variant groups the same way.
        let deltas = get_current_state_deltas_for_room(
            &db,
            "!r:hs",
            Some(RoomStreamToken::live(0)),
            RoomStreamToken::live(2),
            1,
        )
        .await
        .unwrap();
        assert_eq!(deltas.len(), 2);

        // Cross-room variant.
        let deltas = get_current_state_deltas_for_rooms(
            &db,
            &["!r:hs".try_into().unwrap()],
            Some(RoomStreamToken::live(0)),
            RoomStreamToken::live(2),
            100,
        )
        .await
        .unwrap();
        assert_eq!(deltas.len(), 4);
    }

    #[tokio::test]
    async fn state_groups_delta_chain_and_full_fallback() {
        let db = test_db().await;

        let txn = db.begin().await.unwrap();
        let mut base = StateMap::new();
        base.insert(key("m.room.create", ""), eid("create"));
        base.insert(key("m.room.member", "@a:hs"), eid("alice"));
        let g1 = store_state_group(&txn, "$s1", "!r:hs", None, None, Some(base.clone()))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Delta group: changes one key.
        let txn = db.begin().await.unwrap();
        let mut delta = StateMap::new();
        delta.insert(key("m.room.member", "@a:hs"), eid("alice2"));
        let g2 = store_state_group(&txn, "$s2", "!r:hs", Some(g1), Some(delta), None)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_ne!(g1, g2);

        // Chain walk resolves the merged state.
        let state = get_state_ids_for_event(&db, "$s2", StateFilter::default())
            .await
            .unwrap();
        assert_eq!(state.len(), 2);
        assert_eq!(state[&key("m.room.member", "@a:hs")], eid("alice2"));
        assert_eq!(state[&key("m.room.create", "")], eid("create"));

        // get_state_group_delta reports the single-level delta.
        let (prev, delta) = get_state_group_delta(&db, g2).await.unwrap().unwrap();
        assert_eq!(prev, Some(g1));
        assert_eq!(delta.len(), 1);
        let (prev, delta) = get_state_group_delta(&db, g1).await.unwrap().unwrap();
        assert_eq!(prev, None);
        assert!(delta.is_empty());
        assert!(get_state_group_delta(&db, 999).await.unwrap().is_none());

        // Batch lookups.
        let groups = get_state_group_for_events(&db, &["$s2".try_into().unwrap()])
            .await
            .unwrap();
        assert_eq!(groups[&eid("s2")], g2);
        let err = get_state_group_for_events(&db, &["$nope".try_into().unwrap()])
            .await
            .unwrap_err();
        assert!(matches!(err, DbErr::RecordNotFound(_)));

        let in_state = check_if_events_in_current_state(
            &db,
            &["$s2".try_into().unwrap(), "$nope".try_into().unwrap()],
        )
        .await
        .unwrap();
        assert!(!in_state[&eid("s2")], "not current state in this test");
        assert!(!in_state[&eid("nope")]);

        let referenced = get_referenced_state_groups(&db, &[g1, g2, 4242])
            .await
            .unwrap();
        assert_eq!(referenced, HashSet::from([g1, g2]));

        let batch = get_state_ids_for_events(
            &db,
            &["$s1".try_into().unwrap(), "$s2".try_into().unwrap()],
            StateFilter::default(),
        )
        .await
        .unwrap();
        assert_eq!(batch.len(), 2);
    }

    #[tokio::test]
    async fn state_after_event_overlays_only_unrejected_state() {
        let db = test_db().await;
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             stream_ordering, state_key) VALUES (1, '$name', 'm.room.name', '!r:hs', false, 0, \
             10, '')",
        )
        .await
        .unwrap();
        let txn = db.begin().await.unwrap();
        store_state_group(
            &txn,
            "$name",
            "!r:hs",
            None,
            None,
            Some(StateMap::from([(key("m.room.name", ""), eid("before"))])),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let before = get_state_ids_for_event(&db, "$name", StateFilter::default())
            .await
            .unwrap();
        assert_eq!(before[&key("m.room.name", "")], eid("before"));
        let after = get_state_after_event(&db, "$name", StateFilter::default())
            .await
            .unwrap();
        assert_eq!(after[&key("m.room.name", "")], eid("name"));

        db.execute_unprepared(
            "UPDATE events SET rejection_reason = 'rejected' WHERE event_id = '$name'",
        )
        .await
        .unwrap();
        let rejected = get_state_after_event(&db, "$name", StateFilter::default())
            .await
            .unwrap();
        assert_eq!(rejected[&key("m.room.name", "")], eid("before"));

        let filtered = get_state_after_event(
            &db,
            "$name",
            StateFilter {
                types: vec![(Some("m.room.topic".to_owned()), None)],
            },
        )
        .await
        .unwrap();
        assert!(filtered.is_empty());
    }

    #[tokio::test]
    async fn long_delta_chains_collapse_to_full_groups() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        let base = StateMap::from([(key("m.room.create", ""), eid("create"))]);
        let mut prev = store_state_group(&txn, "$g0", "!r:hs", None, None, Some(base))
            .await
            .unwrap();

        // Build a chain deeper than MAX_STATE_DELTA_HOPS; each delta group
        // adds one key, so the walk has something to merge.
        let mut groups = vec![prev];
        for i in 1..=(MAX_STATE_DELTA_HOPS as i64 + 2) {
            let mut delta = StateMap::new();
            delta.insert(key("m.room.topic", &format!("{i}")), eid(&format!("t{i}")));
            let g = store_state_group(
                &txn,
                &format!("$g{i}"),
                "!r:hs",
                Some(prev),
                Some(delta),
                None,
            )
            .await
            .unwrap();
            groups.push(g);
            prev = g;
        }
        txn.commit().await.unwrap();

        // The group written when the chain hit MAX_STATE_DELTA_HOPS is a full
        // snapshot (no edge); the ones after it re-delta from it.
        let collapsed = groups[MAX_STATE_DELTA_HOPS];
        let (prev_group, _) = get_state_group_delta(&db, collapsed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(prev_group, None, "chain collapsed to a full snapshot");
        let (prev_group, _) = get_state_group_delta(&db, prev).await.unwrap().unwrap();
        assert!(
            prev_group.is_some(),
            "later groups delta again from the snapshot"
        );

        // The merged state still resolves every key from the chain roots.
        let state = get_state_ids_for_event(
            &db,
            &format!("$g{}", MAX_STATE_DELTA_HOPS + 2),
            StateFilter::default(),
        )
        .await
        .unwrap();
        assert_eq!(state.len(), 1 + MAX_STATE_DELTA_HOPS + 2);
    }

    #[tokio::test]
    async fn stream_ordering_is_soft_referenced_from_events() {
        let db = test_db().await;
        insert_event(&db, "$alice", 7).await;
        insert_event(&db, "$topic", 8).await;

        let txn = db.begin().await.unwrap();
        let mut to_insert = StateMap::new();
        to_insert.insert(key("m.room.member", "@a:hs"), eid("alice"));
        update_current_state(&txn, "!r:hs", to_insert, StateMap::new())
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let row = current_state_events::Entity::find()
            .filter(current_state_events::Column::EventId.eq("$alice"))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.event_stream_ordering, Some(7), "looked up from events");
        assert_eq!(row.membership.as_deref(), Some("@a:hs"));
    }

    /// The stats consumer's window: whole `stream_id` groups only, and the
    /// returned position is where the window is complete (Synapse
    /// `get_partial_current_state_deltas`).
    #[tokio::test]
    async fn get_all_current_state_deltas_clips_whole_groups() {
        let db = test_db().await;
        let insert = |stream: i64, room: &str, event_id: &str| {
            let db = db.clone();
            let room = room.to_owned();
            let event_id = event_id.to_owned();
            async move {
                db.execute_unprepared(&format!(
                    "INSERT INTO current_state_delta_stream \
                     (stream_id, room_id, type, state_key, event_id, prev_event_id) \
                     VALUES ({stream}, '{room}', 'm.room.member', '@a:hs', '{event_id}', NULL)"
                ))
                .await
                .unwrap();
            }
        };
        // Two groups at stream 1 (a persist batch), one at 2, one at 3.
        insert(1, "!a:hs", "$a1").await;
        insert(1, "!b:hs", "$b1").await;
        insert(2, "!a:hs", "$a2").await;
        insert(3, "!a:hs", "$a3").await;

        // A budget of 1 row still returns the whole first group (2 rows) and
        // stops before the next group; the clipped position is stream 1.
        let (pos, deltas) = get_all_current_state_deltas(&db, 0, 3, 1).await.unwrap();
        assert_eq!(pos, 1);
        assert_eq!(deltas.len(), 2);
        assert_eq!(deltas[0].room_id, "!a:hs");
        assert_eq!(deltas[0].event_id.as_deref(), Some("$a1"));

        // A budget that fits every group returns the whole window and the
        // `max_stream_id` it is complete through.
        let (pos, deltas) = get_all_current_state_deltas(&db, 0, 3, 100).await.unwrap();
        assert_eq!(pos, 3);
        assert_eq!(deltas.len(), 4);

        // An empty window is complete through `max_stream_id` as well.
        let (pos, deltas) = get_all_current_state_deltas(&db, 3, 5, 100).await.unwrap();
        assert_eq!(pos, 5);
        assert!(deltas.is_empty());
    }

    #[tokio::test]
    async fn partial_state_is_durable_and_advances_per_event() {
        let db = test_db().await;
        for (id, ordering) in [("$one", 1), ("$two", 2)] {
            insert_event(&db, id, ordering).await;
            let txn = db.begin().await.unwrap();
            store_state_group(&txn, id, "!r:hs", None, None, Some(StateMap::new()))
                .await
                .unwrap();
            txn.commit().await.unwrap();
        }
        let txn = db.begin().await.unwrap();
        stage_partial_state_room_txn(
            &txn,
            "!r:hs",
            "remote.example",
            "$join",
            41,
            &["other.example".to_owned()],
        )
        .await
        .unwrap();
        stage_partial_state_events_txn(&txn, "!r:hs", &["$one".to_owned(), "$two".to_owned()])
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let staged = get_partial_state_room(&db, "!r:hs").await.unwrap().unwrap();
        assert_eq!(staged.device_lists_stream_id, 41);
        assert_eq!(staged.join_event_id.as_deref(), Some("$join"));
        assert_eq!(staged.joined_via, "remote.example");
        assert_eq!(
            get_partial_state_servers_at_join(&db, "!r:hs")
                .await
                .unwrap(),
            ["other.example", "remote.example"]
        );
        assert_eq!(get_un_partial_stated_rooms_token(&db).await.unwrap(), 0);

        let txn = db.begin().await.unwrap();
        assert_eq!(
            advance_partial_state_room_txn(&txn, "!r:hs", &["$one".to_owned()])
                .await
                .unwrap(),
            None
        );
        txn.commit().await.unwrap();
        assert!(is_partial_state_room(&db, "!r:hs").await.unwrap());
        assert!(!is_partial_state_event(&db, "$one").await.unwrap());
        assert!(is_partial_state_event(&db, "$two").await.unwrap());
        assert_eq!(get_un_partial_stated_rooms_token(&db).await.unwrap(), 0);

        let txn = db.begin().await.unwrap();
        assert_eq!(
            advance_partial_state_room_txn(&txn, "!r:hs", &["$two".to_owned()])
                .await
                .unwrap(),
            Some(1)
        );
        txn.commit().await.unwrap();
        assert!(!is_partial_state_room(&db, "!r:hs").await.unwrap());
        assert!(
            get_partial_state_servers_at_join(&db, "!r:hs")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(get_un_partial_stated_rooms_token(&db).await.unwrap(), 1);
        assert_eq!(
            get_un_partial_stated_rooms_between(
                &db,
                0,
                1,
                &["!r:hs".to_owned(), "!other:hs".to_owned()],
            )
            .await
            .unwrap(),
            HashSet::from(["!r:hs".to_owned()])
        );
        let event_streams = db
            .query_one_raw(stmt(
                &db,
                "SELECT COUNT(*) FROM un_partial_stated_event_stream",
                Vec::new(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event_streams.try_get_by_index::<i64>(0).unwrap(), 2);
    }
}
