//! Repository free functions for the `events` domain.
//!
//! Ports `synapse/storage/databases/main/{events_worker,stream}.py` to free
//! functions over SeaORM connections. No `&self`, no caches, no process-local
//! state: Synapse's `@cached` LRU and `StreamChangeCache` are process-local
//! and forbidden — every query goes straight to SQL.
//!
//! Multi-domain write composition lives in [`crate::repo::persist`]
//! (moved per `docs/design/placement.json` repo_layout): `persist_events_txn`.
//!
//! Stream ids come from the `events_stream_seq` row of `stream_sequences`
//! inside the persist transaction (RESOLVED.md multiwriter-gap-skip —
//! Synapse's MultiWriterIdGenerator keeps its unfinished sets in process
//! memory, which the architecture forbids).

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{event_labels, event_txn_id_device_id, events};
use crate::repo::streams::allocate_ids;
use ruma::api::Direction;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, QueryOrder,
    Set, Statement,
};
use shitpost_core::Result;
use shitpost_core::RoomStreamToken;
use shitpost_core::types::{StoredEvent, TimelineEvent};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Logical stream name of the events stream — the `stream_sequences` key
/// (Synapse `_stream_id_gen`, forward part of the MultiWriterIdGenerator).
pub const EVENTS_STREAM_SEQ: &str = "events_stream_seq";

/// Backfill counterpart of [`EVENTS_STREAM_SEQ`] (Synapse
/// `events_backfill_stream_seq`; ids decrease).
pub const EVENTS_BACKFILL_STREAM_SEQ: &str = "events_backfill_stream_seq";

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// `event_json.json` is the persisted PDU; parse it as a ruma timeline event.
///
/// Seam for the persist path (`persist_events_txn`, an open data gap) and any
/// batch reader that holds an `events` row in hand; `get_event` parses inline
/// from raw rows today.
#[allow(dead_code)]
pub(crate) fn parse_stored_event(row: &events::Model, json: &str) -> Result<StoredEvent, DbErr> {
    let event = parse_event_json(&row.event_id, json)?;
    Ok(StoredEvent {
        event: Arc::new(event),
        stream_ordering: row.stream_ordering.unwrap_or_default(),
        topological_ordering: row.topological_ordering,
        replaces_state: stored_replaces_state(json),
    })
}

/// `unsigned.replaces_state` from a stored `event_json.json` body.
fn stored_replaces_state(json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()?
        .get("unsigned")?
        .get("replaces_state")?
        .as_str()
        .map(str::to_owned)
}

/// Parse one stored `event_json.json` body as a wire-format timeline event.
///
/// The persisted body is the exact PDU the reference hash covered — Synapse
/// keeps `event_id` on the `events` row, out of the hashed body — so the
/// row's id is merged in before the parse (ruma's timeline event type
/// requires the field).
fn parse_event_json(event_id: &str, json: &str) -> Result<TimelineEvent, DbErr> {
    let mut value: serde_json::Value = serde_json::from_str(json).map_err(|e| {
        DbErr::Custom(format!(
            "event_json.json for {event_id} does not parse: {e}"
        ))
    })?;
    if let Some(object) = value.as_object_mut() {
        object
            .entry("event_id")
            .or_insert_with(|| serde_json::Value::String(event_id.to_owned()));
        // v12 stores the create PDU without `room_id`; the room ID is the
        // create event ID with the other sigil. ruma still requires the field
        // when deserializing, so restore it here.
        if object.get("type").and_then(serde_json::Value::as_str) == Some("m.room.create")
            && !object.contains_key("room_id")
            && let Some(hash) = event_id.strip_prefix('$')
        {
            object.insert(
                "room_id".to_owned(),
                serde_json::Value::String(format!("!{hash}")),
            );
        }
    }
    serde_json::from_value(value).map_err(|e| {
        DbErr::Custom(format!(
            "event_json.json for {event_id} does not parse: {e}"
        ))
    })
}

/// Fetch the `event_json.json` bodies for the given event ids (missing ids
/// map to `None`).
///
/// Batch-read seam (Synapse `_fetch_event_rows` pulls the JSON bodies in one
/// query); `get_events_as_list` goes through [`get_event`] per id today.
#[allow(dead_code)]
async fn event_json_bodies(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, Option<String>>, DbErr> {
    let mut out: HashMap<String, Option<String>> = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT event_id, json FROM event_json WHERE event_id IN (?)",
            event_ids
                .iter()
                .map(|e| sea_orm::Value::from(e.as_str()))
                .collect(),
        ))
        .await?;
    // sea-query expands a single placeholder into a list; keep the map keyed
    // by event_id either way.
    for row in rows {
        let event_id: String = row.try_get_by_index(0)?;
        let json: String = row.try_get_by_index(1)?;
        out.insert(event_id, Some(json));
    }
    for id in event_ids {
        out.entry(id.clone()).or_insert(None);
    }
    Ok(out)
}

/// Fetch one event (`events` JOIN `event_json`). May return rejected events;
/// callers filter on `rejection_reason`. Maps Synapse
/// `EventsWorkerStore.get_event`.
pub async fn get_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Option<StoredEvent>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT e.topological_ordering, e.stream_ordering, e.event_id, j.json
             FROM events e JOIN event_json j ON j.event_id = e.event_id
             WHERE e.event_id = ?",
            vec![event_id.into()],
        ))
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let topological_ordering: i64 = row.try_get_by_index(0)?;
    let stream_ordering: i64 = row.try_get_by_index(1)?;
    let json: String = row.try_get_by_index(3)?;
    let event = parse_event_json(event_id, &json)?;
    Ok(Some(StoredEvent {
        event: Arc::new(event),
        stream_ordering,
        topological_ordering,
        replaces_state: stored_replaces_state(&json),
    }))
}

/// The raw `event_json.json` body for one event (Synapse's read cut: the PDU
/// is served verbatim, unknown content keys and all). `None` when the event is
/// unknown.
pub async fn get_event_json(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Option<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT json FROM event_json WHERE event_id = ?",
            vec![event_id.into()],
        ))
        .await?;
    match rows.first() {
        Some(row) => Ok(Some(row.try_get_by_index(0)?)),
        None => Ok(None),
    }
}

/// Batch variant of [`get_event_json`]; missing ids map to `None`.
pub async fn get_event_json_bodies(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, Option<String>>, DbErr> {
    let mut out = HashMap::new();
    for id in event_ids {
        if out.contains_key(id) {
            continue;
        }
        out.insert(id.clone(), get_event_json(db, id).await?);
    }
    Ok(out)
}

/// The `m.room.redaction` event id that redacted `event_id`, if any (Synapse's
/// `get_redaction_info` half of `EventRedactBehaviour`).
pub async fn get_redaction_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Option<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT event_id FROM redactions WHERE redacts = ?",
            vec![event_id.into()],
        ))
        .await?;
    match rows.first() {
        Some(row) => Ok(Some(row.try_get_by_index(0)?)),
        None => Ok(None),
    }
}

/// Synapse `has_user_annotated_event` (events.py): has this sender already
/// annotated this parent with this aggregation key?
pub async fn has_user_annotated_event(
    db: &impl ConnectionTrait,
    relates_to_id: &str,
    event_type: &str,
    aggregation_key: &str,
    sender: &str,
) -> Result<bool, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT 1 FROM event_relations r
             INNER JOIN events e ON e.event_id = r.event_id
             WHERE r.relates_to_id = ? AND r.relation_type = 'm.annotation'
               AND r.aggregation_key = ? AND e.type = ? AND e.sender = ?
             LIMIT 1",
            vec![
                relates_to_id.into(),
                aggregation_key.into(),
                event_type.into(),
                sender.into(),
            ],
        ))
        .await?;
    Ok(!rows.is_empty())
}

/// Synapse `event_is_target_of_relation` (events.py): does any event relate to
/// this one? Used by the unknown-parent escape in relation validation.
pub async fn event_is_target_of_relation(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<bool, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT 1 FROM event_relations WHERE relates_to_id = ? LIMIT 1",
            vec![event_id.into()],
        ))
        .await?;
    Ok(!rows.is_empty())
}

/// Synapse `event_includes_relation` (events.py): is this event itself a
/// relation (so a thread cannot start from it)?
pub async fn event_includes_relation(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<bool, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT 1 FROM event_relations WHERE event_id = ? LIMIT 1",
            vec![event_id.into()],
        ))
        .await?;
    Ok(!rows.is_empty())
}

/// Synapse `insert_labels_for_event_txn` (events.py:3024): one `event_labels`
/// row per `(event_id, label)` from `content["org.matrix.labels"]`, with the
/// room id and topological ordering denormalized for the
/// `event_labels_room_id_label_idx` scan. Runs inside the persist transaction
/// ([`crate::repo::persist::persist_one`] calls it).
pub async fn insert_labels_for_event_txn(
    txn: &DatabaseTransaction,
    event_id: &str,
    labels: &[String],
    room_id: &str,
    topological_ordering: i64,
) -> Result<(), DbErr> {
    if labels.is_empty() {
        return Ok(());
    }
    let rows: Vec<event_labels::ActiveModel> = labels
        .iter()
        .map(|label| event_labels::ActiveModel {
            event_id: Set(event_id.to_owned()),
            label: Set(label.clone()),
            room_id: Set(room_id.to_owned()),
            topological_ordering: Set(topological_ordering),
        })
        .collect();
    event_labels::Entity::insert_many(rows).exec(txn).await?;
    Ok(())
}

/// Labels attached to one event (`event_labels` rows, ordered by label so the
/// answer is deterministic). The CS read half of the labels filter —
/// Synapse's `Filter.check_fields` applies `not_labels` against
/// `content.m.labels` after the SQL page, and this is the durable source for
/// that post-filter and for label aggregations.
pub async fn get_labels_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = event_labels::Entity::find()
        .filter(event_labels::Column::EventId.eq(event_id))
        .order_by_asc(event_labels::Column::Label)
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|row| row.label).collect())
}

/// Batch fetch preserving requested order; missing events are None. Maps
/// Synapse `get_events_as_list` / `_fetch_event_rows`.
pub async fn get_events_as_list(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<Vec<Option<StoredEvent>>, DbErr> {
    let mut by_id = HashMap::new();
    for id in event_ids {
        if by_id.contains_key(id) {
            continue;
        }
        by_id.insert(id.clone(), get_event(db, id).await?);
    }
    Ok(event_ids
        .iter()
        .map(|id| by_id.get(id).cloned().flatten())
        .collect())
}

/// Batch fetch as map (unknown ids omitted). Maps Synapse `get_events`.
pub async fn get_events(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, StoredEvent>, DbErr> {
    let list = get_events_as_list(db, event_ids).await?;
    let mut out = HashMap::new();
    for (id, event) in event_ids.iter().zip(list) {
        if let Some(event) = event {
            out.insert(id.clone(), event);
        }
    }
    Ok(out)
}

/// Return `(topological_ordering, stream_ordering)` for an event in a room;
/// `RecordNotFound` if absent (Synapse raises 404). Maps Synapse
/// `get_event_ordering`.
pub async fn get_event_ordering(
    db: &impl ConnectionTrait,
    event_id: &str,
    room_id: &str,
) -> Result<(i64, i64), DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT topological_ordering, stream_ordering FROM events
             WHERE event_id = ? AND room_id = ?",
            vec![event_id.into(), room_id.into()],
        ))
        .await?;
    let Some(row) = rows.first() else {
        return Err(DbErr::RecordNotFound(format!(
            "event {event_id} in room {room_id}"
        )));
    };
    Ok((row.try_get_by_index(0)?, row.try_get_by_index(1)?))
}

/// Closest non-outlier, non-rejected event to `timestamp` in `direction` (CS
/// `getEventByTimestamp`). Filters `rejection_reason IS NULL` (the reconciled
/// single rejection store; no `rejections` join). Maps Synapse
/// `get_event_id_for_timestamp`.
pub async fn get_event_id_for_timestamp(
    db: &impl ConnectionTrait,
    room_id: &str,
    timestamp: i64,
    direction: Direction,
) -> Result<Option<String>, DbErr> {
    let (comparison, order) = match direction {
        Direction::Backward => ("<=", "DESC"),
        Direction::Forward => (">=", "ASC"),
    };
    let sql = format!(
        "SELECT event_id FROM events
         WHERE room_id = ?
           AND origin_server_ts {comparison} ?
           AND NOT outlier
           AND rejection_reason IS NULL AND NOT soft_failed
         ORDER BY origin_server_ts {order}, depth {order}, stream_ordering {order}
         LIMIT 1"
    );
    let rows = db
        .query_all_raw(stmt(db, &sql, vec![room_id.into(), timestamp.into()]))
        .await?;
    match rows.first() {
        Some(row) => Ok(Some(row.try_get_by_index(0)?)),
        None => Ok(None),
    }
}

/// Send-idempotency lookup on `event_txn_id_device_id`. Maps Synapse
/// `get_event_id_from_transaction_id_and_device_id`.
pub async fn get_event_id_from_transaction_id_and_device_id(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_id: &str,
    device_id: &str,
    txn_id: &str,
) -> Result<Option<String>, DbErr> {
    let row = event_txn_id_device_id::Entity::find()
        .filter(event_txn_id_device_id::Column::RoomId.eq(room_id))
        .filter(event_txn_id_device_id::Column::UserId.eq(user_id))
        .filter(event_txn_id_device_id::Column::DeviceId.eq(device_id))
        .filter(event_txn_id_device_id::Column::TxnId.eq(txn_id))
        .one(db)
        .await?;
    Ok(row.map(|m| m.event_id))
}

/// Record the send-idempotency mapping `(room_id, user_id, device_id, txn_id)
/// -> event_id` (Synapse `_persist_transaction_ids_txn`, the write half of
/// the MSC3970 map). `inserted_ts` is unix milliseconds and drives the 24h
/// cleanup of `event_txn_id_device_id_ts`.
///
/// NOTE: this write seam is not in `docs/design/schema-events.json`'s repo
/// list — `persist_events_txn` cannot know the txn id from
/// [`shitpost_core::types::Event`], so the handler that does know it calls
/// this inside the same transaction. Reported as a data gap.
pub async fn store_event_txn_id_mapping(
    txn: &DatabaseTransaction,
    room_id: &str,
    user_id: &str,
    device_id: &str,
    txn_id: &str,
    event_id: &str,
    inserted_ts: i64,
) -> Result<(), DbErr> {
    event_txn_id_device_id::Entity::insert(event_txn_id_device_id::ActiveModel {
        event_id: Set(event_id.to_owned()),
        room_id: Set(room_id.to_owned()),
        user_id: Set(user_id.to_owned()),
        device_id: Set(device_id.to_owned()),
        txn_id: Set(txn_id.to_owned()),
        inserted_ts: Set(inserted_ts),
    })
    .exec(txn)
    .await?;
    Ok(())
}

/// Map candidate event_ids to already-persisted event_ids via the send
/// idempotency key. Each input row is `(event_id, room_id, device_id, txn_id)`
/// for one candidate; the result maps a candidate's `event_id` to the event id
/// already persisted for that key (in-batch duplicates map to the FIRST
/// candidate's target, Synapse `get_already_persisted_events`). The design's
/// 4-tuple cannot carry Synapse's full `(room_id, sender, device_id, txn_id)`
/// key, so the sender column is not filtered here — callers scope by user.
pub async fn get_already_persisted_events(
    db: &impl ConnectionTrait,
    events: &[(String, String, String, String)],
) -> Result<HashMap<String, String>, DbErr> {
    let mut mapping = HashMap::new();
    let mut key_to_event: HashMap<(String, String, String), String> = HashMap::new();
    for (event_id, room_id, device_id, txn_id) in events {
        let key = (room_id.clone(), device_id.clone(), txn_id.clone());
        if let Some(existing) = key_to_event.get(&key) {
            mapping.insert(event_id.clone(), existing.clone());
            continue;
        }
        let rows = db
            .query_all_raw(stmt(
                db,
                "SELECT event_id FROM event_txn_id_device_id
                 WHERE room_id = ? AND device_id = ? AND txn_id = ?
                 LIMIT 1",
                vec![
                    room_id.as_str().into(),
                    device_id.as_str().into(),
                    txn_id.as_str().into(),
                ],
            ))
            .await?;
        if let Some(row) = rows.first() {
            let existing: String = row.try_get_by_index(0)?;
            key_to_event.insert(key, existing.clone());
            mapping.insert(event_id.clone(), existing);
        }
    }
    Ok(mapping)
}

/// Flip `events.rejection_reason` (Synapse `mark_event_rejected_txn`, minus
/// the faster-join `rejections.last_check` mutation — that path is out of
/// scope). The local client path never calls this; it is the seam that keeps
/// RESOLVED.md `events-rejection-outlier` honest.
pub async fn mark_event_rejected_txn(
    txn: &DatabaseTransaction,
    event_id: &str,
    rejection_reason: Option<&str>,
) -> Result<(), DbErr> {
    events::Entity::update_many()
        .filter(events::Column::EventId.eq(event_id))
        .set(events::ActiveModel {
            event_id: Set(event_id.to_owned()),
            rejection_reason: Set(rejection_reason.map(str::to_owned)),
            ..Default::default()
        })
        .exec(txn)
        .await?;
    Ok(())
}

/// Return the subset of `event_ids` present with `outlier = false`. Maps
/// Synapse `have_events_in_timeline`.
pub async fn have_events_in_timeline(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashSet<String>, DbErr> {
    if event_ids.is_empty() {
        return Ok(HashSet::new());
    }
    let rows = events::Entity::find()
        .filter(events::Column::EventId.is_in(event_ids.to_vec()))
        .filter(events::Column::Outlier.eq(false))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|m| m.event_id).collect())
}

/// Presence of an event id (index-only on `events.event_id`). Maps Synapse
/// `have_seen_event`.
pub async fn have_seen_event(
    db: &impl ConnectionTrait,
    room_id: &str,
    event_id: &str,
) -> Result<bool, DbErr> {
    let row = events::Entity::find()
        .filter(events::Column::EventId.eq(event_id))
        .filter(events::Column::RoomId.eq(room_id))
        .one(db)
        .await?;
    Ok(row.is_some())
}

/// event_id -> sender for relation / bundled-aggregation paths. Maps Synapse
/// `get_senders_for_event_ids`.
pub async fn get_senders_for_event_ids(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, String>, DbErr> {
    if event_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = events::Entity::find()
        .filter(events::Column::EventId.is_in(event_ids.to_vec()))
        .all(db)
        .await?;
    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        if let Some(sender) = row.sender {
            out.insert(row.event_id, sender);
        }
    }
    Ok(out)
}

/// CS timeline pagination by `stream_ordering` across rooms (getRoomEvents /
/// getEventContext / sync). Maps Synapse
/// `StreamWorkerStore.get_room_events_stream_for_rooms` +
/// `paginate_room_events_by_stream_ordering`.
///
/// Returns per room `(events, next_key, limited)`:
///
/// * `Direction::Forward`: `from_key < x <= to_key`, ascending.
/// * `Direction::Backward`: `from_key >= x > to_key`, descending.
///
/// `next_key` points at the boundary after the chunk (Synapse
/// `generate_next_token`: backwards chunks subtract one from the last row's
/// stream position). Multi-writer rows are filtered against the tokens'
/// per-writer positions (`_filter_results_by_stream`), which is why the query
/// fetches up to `2 * limit` rows before trimming.
pub async fn get_room_events_stream_for_rooms(
    db: &impl ConnectionTrait,
    room_ids: &[String],
    from_key: RoomStreamToken,
    to_key: Option<RoomStreamToken>,
    direction: Direction,
    limit: i64,
) -> Result<HashMap<String, (Vec<StoredEvent>, RoomStreamToken, bool)>, DbErr> {
    let mut results = HashMap::new();
    for room_id in room_ids {
        let (events, next_key, limited) = paginate_room_events_by_stream_ordering(
            db,
            room_id,
            &from_key,
            to_key.as_ref(),
            direction,
            limit,
        )
        .await?;
        results.insert(room_id.clone(), (events, next_key, limited));
    }
    Ok(results)
}

/// Membership-change events for a user in `(from_key, to_key]`, ascending by
/// stream order (Synapse `StreamWorkerStore.get_membership_changes_for_user`,
/// stream.py:1335 — the `/events` stream merges these into the room pages so
/// invites/bans/leaves of rooms the user is not joined to still arrive).
pub async fn get_membership_changes_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    from_key: &RoomStreamToken,
    to_key: &RoomStreamToken,
) -> Result<Vec<StoredEvent>, DbErr> {
    if token_is_before_or_eq(to_key, from_key) {
        return Ok(Vec::new());
    }
    let min_from_id = from_key.stream;
    let max_to_id = to_key
        .instance_map
        .values()
        .copied()
        .max()
        .unwrap_or(to_key.stream);
    let sql = "SELECT e.event_id, e.instance_name, e.stream_ordering
         FROM events AS e, room_memberships AS m
         WHERE e.event_id = m.event_id
             AND m.user_id = ?
             AND e.stream_ordering > ? AND e.stream_ordering <= ?
         ORDER BY e.stream_ordering ASC";
    let rows = db
        .query_all_raw(stmt(
            db,
            sql,
            vec![
                sea_orm::Value::from(user_id),
                sea_orm::Value::from(min_from_id),
                sea_orm::Value::from(max_to_id),
            ],
        ))
        .await?;
    let mut ids: Vec<String> = Vec::new();
    for row in rows {
        let event_id: String = row.try_get_by_index(0)?;
        let instance_name: Option<String> = row.try_get_by_index(1)?;
        let stream_ordering: i64 = row.try_get_by_index(2)?;
        if !in_token_window(
            Some(from_key),
            Some(to_key),
            instance_name.as_deref(),
            stream_ordering,
        ) {
            continue;
        }
        ids.push(event_id);
    }
    Ok(get_events_as_list(db, &ids)
        .await?
        .into_iter()
        .flatten()
        .collect())
}

/// One room's half of [`get_room_events_stream_for_rooms`] (Synapse
/// `paginate_room_events_by_stream_ordering`).
pub async fn paginate_room_events_by_stream_ordering(
    db: &impl ConnectionTrait,
    room_id: &str,
    from_key: &RoomStreamToken,
    to_key: Option<&RoomStreamToken>,
    direction: Direction,
    limit: i64,
) -> Result<(Vec<StoredEvent>, RoomStreamToken, bool), DbErr> {
    // Bail when the tokens already cross (Synapse's early returns).
    if direction == Direction::Forward
        && let Some(to_key) = to_key
        && token_is_before_or_eq(to_key, from_key)
    {
        return Ok((Vec::new(), to_key.clone(), false));
    }
    if direction == Direction::Backward
        && let Some(to_key) = to_key
        && token_is_before_or_eq(from_key, to_key)
    {
        return Ok((Vec::new(), to_key.clone(), false));
    }

    let token_max = |token: &RoomStreamToken| {
        token
            .instance_map
            .values()
            .copied()
            .max()
            .unwrap_or(token.stream)
    };

    // Bounds on `stream_ordering` only (Synapse passes an empty first column
    // name so topological bounds are skipped here; this cut paginates live
    // tokens by stream).
    let (order, from_bound, to_bound) = match direction {
        Direction::Forward => ("ASC", Some(from_key.stream), to_key.map(token_max)),
        Direction::Backward => ("DESC", Some(token_max(from_key)), to_key.map(|t| t.stream)),
    };

    let mut where_clauses = vec![
        "room_id = ?".to_owned(),
        "NOT outlier".to_owned(),
        "NOT soft_failed".to_owned(),
    ];
    let mut values = vec![sea_orm::Value::from(room_id)];
    if let Some(from_bound) = from_bound {
        // Synapse `generate_pagination_where_clause`: the token is on the left
        // of the comparison (`token >= col` / `token < col`), i.e. backwards
        // includes the from row (`col <= from`) and forwards excludes it
        // (`col > from`).
        let op = if direction == Direction::Backward {
            "<="
        } else {
            ">"
        };
        where_clauses.push(format!("stream_ordering {op} ?"));
        values.push(from_bound.into());
    }
    if let Some(to_bound) = to_bound {
        // Backwards excludes the to row (`col > to`); forwards includes it
        // (`col <= to`).
        let op = if direction == Direction::Backward {
            ">"
        } else {
            "<="
        };
        where_clauses.push(format!("stream_ordering {op} ?"));
        values.push(to_bound.into());
    }
    let fetch_limit = limit.saturating_mul(2).max(1);
    values.push(fetch_limit.into());
    let sql = format!(
        "SELECT event_id, instance_name, stream_ordering FROM events
         WHERE {}
         ORDER BY stream_ordering {order} LIMIT ?",
        where_clauses.join(" AND ")
    );
    let rows = db.query_all_raw(stmt(db, &sql, values)).await?;
    let mut limited = rows.len() as i64 >= fetch_limit;

    let lower = if direction == Direction::Backward {
        to_key
    } else {
        Some(from_key)
    };
    let upper = if direction == Direction::Backward {
        Some(from_key)
    } else {
        to_key
    };

    let mut kept: Vec<(String, i64)> = Vec::new();
    for row in rows {
        let event_id: String = row.try_get_by_index(0)?;
        let instance_name: Option<String> = row.try_get_by_index(1)?;
        let stream_ordering: i64 = row.try_get_by_index(2)?;
        if !in_token_window(lower, upper, instance_name.as_deref(), stream_ordering) {
            continue;
        }
        kept.push((event_id, stream_ordering));
    }
    if kept.len() as i64 > limit {
        limited = true;
    }
    kept.truncate(limit.max(0) as usize);

    let next_key = if let Some((_, last_stream)) = kept.last() {
        let mut stream = *last_stream;
        if direction == Direction::Backward {
            stream -= 1;
        }
        RoomStreamToken::live(stream)
    } else {
        to_key.cloned().unwrap_or_else(|| from_key.clone())
    };

    let ids: Vec<String> = kept.iter().map(|(id, _)| id.clone()).collect();
    let mut out = Vec::with_capacity(ids.len());
    out.extend(get_events_as_list(db, &ids).await?.into_iter().flatten());
    Ok((out, next_key, limited))
}

/// Synapse `RoomStreamToken.is_before_or_eq` (inherited from
/// `AbstractMultiWriterStreamToken`): `this <= other` on the stream and
/// instance-map parts only — the topological part is not consulted, matching
/// Synapse. Note the asymmetry: `false` here does not imply `other` is before
/// `this`, because two vector clocks can be incomparable.
fn token_is_before_or_eq(this: &RoomStreamToken, other: &RoomStreamToken) -> bool {
    if this.stream > other.stream {
        return false;
    }
    for instance in this.instance_map.keys().chain(other.instance_map.keys()) {
        let ours = this
            .instance_map
            .get(instance)
            .copied()
            .unwrap_or(this.stream);
        let theirs = other
            .instance_map
            .get(instance)
            .copied()
            .unwrap_or(other.stream);
        if ours > theirs {
            return false;
        }
    }
    true
}

/// Synapse `_filter_results_by_stream`: did this (instance, stream_id) row
/// fall in `(lower, upper]` of the multi-writer tokens? Rows without an
/// `instance_name` are treated as `"master"`.
fn in_token_window(
    lower: Option<&RoomStreamToken>,
    upper: Option<&RoomStreamToken>,
    instance_name: Option<&str>,
    stream_ordering: i64,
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
        && stream_ordering <= pos_for(lower)
    {
        return false;
    }
    if let Some(upper) = upper
        && pos_for(upper) < stream_ordering
    {
        return false;
    }
    true
}

/// Highest `(topological, stream)` position — a HISTORIC token like Synapse
/// `get_current_room_stream_token_for_room_id`: the room's max topological
/// ordering paired with the current events-stream position.
pub async fn get_current_room_stream_token_for_room_id(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<RoomStreamToken, DbErr> {
    let topo: Option<i64> = {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT MAX(topological_ordering) FROM events WHERE room_id = ?",
                vec![room_id.into()],
            ))
            .await?;
        match row {
            Some(row) => row.try_get_by_index(0)?,
            None => None,
        }
    };
    let stream = current_events_stream_token(db).await?;
    Ok(RoomStreamToken {
        topological: Some(topo.unwrap_or(0)),
        stream,
        instance_map: Default::default(),
    })
}

/// Live room token for the whole stream (Synapse
/// `EventSources.get_current_token`'s `room_key` half): the current
/// events-stream position, no topological part. Used as the `to` half of
/// state/membership-delta windows.
pub async fn get_current_room_stream_token(
    db: &impl ConnectionTrait,
) -> Result<RoomStreamToken, DbErr> {
    Ok(RoomStreamToken::live(
        current_events_stream_token(db).await?,
    ))
}

/// Current events-stream position: the `events_stream_seq` watermark, which
/// is also the max persisted `stream_ordering` on the local-only path (the
/// allocator bumps inside the persist transaction).
pub async fn current_events_stream_token(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    let watermark =
        crate::repo::streams::stream_id_alloc::get_max_allocated(db, EVENTS_STREAM_SEQ).await?;
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT MAX(stream_ordering) FROM events",
            Vec::new(),
        ))
        .await?;
    let max_row: Option<i64> = match row {
        Some(row) => row.try_get_by_index(0)?,
        None => None,
    };
    Ok(watermark.max(max_row.unwrap_or(0)))
}

/// Allocate `n` stream ids from the named sequence
/// ([`EVENTS_STREAM_SEQ`] / [`EVENTS_BACKFILL_STREAM_SEQ`]) inside the
/// caller's transaction. Durable MultiWriterIdGenerator allocation; used by
/// `persist_events_txn`. Ids come back in allocation order — increasing for
/// the forward sequence, decreasing for backfill.
pub async fn allocate_stream_ids_txn(
    txn: &DatabaseTransaction,
    stream_name: &str,
    n: i64,
) -> Result<Vec<i64>, DbErr> {
    let positive = stream_name != EVENTS_BACKFILL_STREAM_SEQ;
    let count = n.clamp(0, i64::from(u32::MAX));
    allocate_ids(txn, stream_name, count, positive).await
}

// ---------------------------------------------------------------------------
// Full-text search (Synapse `SearchStore.search_msgs` / `search_rooms`)
// ---------------------------------------------------------------------------

/// One full-text hit: the loaded event plus Synapse's rank and cursor.
#[derive(Clone, Debug)]
pub struct SearchHit {
    pub event: StoredEvent,
    /// Native `ts_rank_cd` / FTS match rank when the backend provides one;
    /// otherwise the portable word-prefix score.
    pub rank: f64,
    /// Synapse's `"{origin_server_ts},{stream_ordering}"` pagination token.
    pub pagination_token: String,
}

/// What one `search_msgs` / `search_rooms` call returns (Synapse's `JsonDict`).
#[derive(Clone, Debug, Default)]
pub struct SearchIndexResult {
    pub results: Vec<SearchHit>,
    /// Words to highlight. The portable dialect reports the query tokens
    /// themselves (Synapse's SQLite `_parse_query_for_sqlite` highlights).
    pub highlights: Vec<String>,
    /// Total matching rows across the searched rooms (not just those returned).
    pub count: u32,
}

/// The searchable string stored in `event_search.value`: lowercased
/// alphanumeric tokens of the raw text, space-joined. Index and query share
/// this tokenizer (the portable equivalent of Synapse's fts4 `MATCH` /
/// `to_tsvector`).
pub fn searchable_value_for_index(text: &str) -> String {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Synapse `util/events.py:get_plain_text_topic_from_event_content`: prefer
/// the first `text/plain` (or mimetype-less) `m.topic.m.text` representation,
/// else the plain `topic` key.
///
/// This is the single shared extractor behind every store Synapse denormalises
/// the topic into: `room_stats_state.topic` (`handlers/stats.py:306` and
/// `storage/databases/main/stats.py:610`) and the `event_search` index
/// (`storage/databases/main/events.py:3358` and
/// `storage/databases/main/search.py:212`). It is defined once here and used
/// from both the stats fold and [`crate::repo::persist::search_entry_for_event`].
///
/// The `TopicContent` model is validated first (`util/events.py:85`):
/// `topic` is a required `StrictStr`, so content without a string `topic` key
/// fails validation and the function returns `None` (a NULL column) even when
/// `m.topic` carries a usable body. `m.topic` itself may be invalid (dropped
/// via `ignore_invalid_m_topic`), and a representation whose `mimetype` is
/// neither a string nor absent is dropped whole (`ignore_invalid_representations`)
/// rather than read as mimetype-less.
///
/// The wire key inside `m.topic` is `m.text` (DOT) — `util/events.py:56`
/// `Field(None, alias="m.text")` — never `m_text`.
pub fn plain_text_topic(event_content: &serde_json::Value) -> Option<String> {
    use serde_json::Value;

    let topic = event_content.get("topic").filter(|t| t.is_string())?;
    if let Some(representations) = event_content
        .get("m.topic")
        .filter(|m_topic| m_topic.is_object())
        .and_then(|topic| topic.get("m.text"))
        .and_then(Value::as_array)
    {
        for representation in representations {
            // `MTextRepresentation`: `body` is a required `StrictStr` and
            // `mimetype` a `StrictStr | None`; anything else drops this
            // representation only.
            let Some(body) = representation.get("body").filter(|b| b.is_string()) else {
                continue;
            };
            let mimetype_ok = match representation.get("mimetype") {
                None | Some(Value::Null) => true,
                Some(mimetype) => mimetype.is_string(),
            };
            if !mimetype_ok {
                continue;
            }
            let mimetype = representation.get("mimetype").and_then(Value::as_str);
            if mimetype.is_none_or(|mimetype| mimetype.is_empty() || mimetype == "text/plain") {
                return body.as_str().map(str::to_owned);
            }
        }
    }
    topic.as_str().map(str::to_owned)
}

/// The native index available on this connection. The plain `event_search`
/// table remains the portable fallback and the source of all non-FTS columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SearchDialect {
    Postgres,
    SqliteMatchInfo,
    SqliteBm25,
    Portable,
}

struct EventSearchQuery {
    from_sql: &'static str,
    where_sql: String,
    args: Vec<sea_orm::Value>,
    rank_sql: String,
    rank_args: Vec<sea_orm::Value>,
    words: Vec<String>,
}

/// Detect the optional native index on every call (the repositories keep no
/// process-local schema cache). Existing installations without the additive
/// FTS migration retain the portable LIKE path.
async fn event_search_dialect(db: &impl ConnectionTrait) -> Result<SearchDialect, DbErr> {
    match db.get_database_backend() {
        sea_orm::DbBackend::Postgres => {
            let row = db
                .query_one_raw(stmt(
                    db,
                    "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
                     WHERE table_schema = current_schema() AND table_name = 'event_search' \
                     AND column_name = 'vector')",
                    Vec::new(),
                ))
                .await?;
            let available = row
                .map(|row| row.try_get_by_index::<bool>(0))
                .transpose()?
                .unwrap_or(false);
            Ok(if available {
                SearchDialect::Postgres
            } else {
                SearchDialect::Portable
            })
        }
        sea_orm::DbBackend::Sqlite => {
            let row = db
                .query_one_raw(stmt(
                    db,
                    "SELECT sql FROM sqlite_master WHERE type = 'table' \
                     AND name = 'event_search_fts'",
                    Vec::new(),
                ))
                .await?;
            let Some(row) = row else {
                return Ok(SearchDialect::Portable);
            };
            let create_sql: String = row.try_get_by_index(0)?;
            // matchinfo is the FTS3/4 auxiliary function; FTS5 exposes bm25.
            // Both accept the same MATCH query and are ranked natively.
            Ok(if create_sql.to_ascii_lowercase().contains("fts5") {
                SearchDialect::SqliteBm25
            } else {
                SearchDialect::SqliteMatchInfo
            })
        }
        _ => Ok(SearchDialect::Portable),
    }
}

/// Query tokens for a search term, lowercased like [`searchable_value_for_index`].
fn search_query_words(search_term: &str) -> Vec<String> {
    search_term
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Shared `event_search` query builder: native match, room set, key set, word
/// prefixes, and the corresponding native or portable rank expression.
fn event_search_clauses(
    dialect: SearchDialect,
    room_ids: &[String],
    keys: &[String],
    search_term: &str,
) -> EventSearchQuery {
    let words = search_query_words(search_term);
    let mut where_parts: Vec<String> = Vec::new();
    let mut args: Vec<sea_orm::Value> = Vec::new();
    // Synapse skips the room filter past 500 rooms and filters afterwards.
    if !room_ids.is_empty() && room_ids.len() < 500 {
        let placeholders = room_ids.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
        where_parts.push(format!("s.room_id IN ({placeholders})"));
        for room_id in room_ids {
            args.push(sea_orm::Value::from(room_id.clone()));
        }
    }
    if !keys.is_empty() {
        // The portable `event_search.key` column is comma-joined when an event
        // carries more than one indexed field, so match it as a set.
        let placeholders = keys
            .iter()
            .map(|_| "s.key LIKE ?")
            .collect::<Vec<_>>()
            .join(" OR ");
        where_parts.push(format!("({placeholders})"));
        for key in keys {
            args.push(sea_orm::Value::from(format!("%{key}%")));
        }
    }

    let from_sql;
    let rank_sql;
    let mut rank_args = Vec::new();
    match dialect {
        SearchDialect::Postgres => {
            from_sql = "event_search AS s";
            // `websearch_to_tsquery` turns a hyphenated term into a phrase
            // (`needle-debug <-> needle <-> debug`), which is not the
            // portable all-word prefix behavior. Tokenize exactly as the
            // index does and make each word a prefix lexeme.
            let ts_query = words
                .iter()
                .map(|word| format!("{word}:*"))
                .collect::<Vec<_>>()
                .join(" & ");
            where_parts.push("s.vector @@ to_tsquery('english', ?)".to_owned());
            args.push(ts_query.clone().into());
            rank_sql = "ts_rank_cd(s.vector, to_tsquery('english', ?))".to_owned();
            rank_args.push(ts_query.into());
        }
        SearchDialect::SqliteMatchInfo | SearchDialect::SqliteBm25 => {
            from_sql = "event_search_fts \
                        CROSS JOIN event_search AS s ON s.event_id = event_search_fts.event_id";
            // Keep the existing all-word prefix semantics. Tokens contain only
            // alphanumeric characters, so quoting is sufficient on FTS4/5.
            let match_query = words
                .iter()
                .map(|word| format!("\"{word}\"*"))
                .collect::<Vec<_>>()
                .join(" ");
            where_parts.push("event_search_fts MATCH ?".to_owned());
            args.push(match_query.into());
            if dialect == SearchDialect::SqliteMatchInfo {
                rank_sql = "matchinfo(event_search_fts)".to_owned();
            } else {
                // bm25 is lower-is-better; SearchIndexResult is descending rank.
                rank_sql = "-bm25(event_search_fts)".to_owned();
            }
        }
        SearchDialect::Portable => {
            from_sql = "event_search AS s";
            // Every query word must prefix-match some token of the indexed value.
            // Tokens are alphanumeric and space-joined, so `word%` covers the first
            // token and `% word%` every later one.
            let mut rank_terms: Vec<String> = Vec::new();
            for word in &words {
                where_parts.push("(s.value LIKE ? OR s.value LIKE ?)".to_owned());
                args.push(sea_orm::Value::from(format!("{word}%")));
                args.push(sea_orm::Value::from(format!("% {word}%")));
                rank_terms.push("(CASE WHEN s.value LIKE ? THEN 1 ELSE 0 END)".to_owned());
                rank_terms.push("(CASE WHEN s.value LIKE ? THEN 1 ELSE 0 END)".to_owned());
                rank_args.push(sea_orm::Value::from(format!("{word}%")));
                rank_args.push(sea_orm::Value::from(format!("% {word}%")));
            }
            rank_sql = if rank_terms.is_empty() {
                "0".to_owned()
            } else {
                rank_terms.join(" + ")
            };
        }
    }
    if words.is_empty() {
        where_parts.push("1 = 0".to_owned());
    }
    let where_sql = if where_parts.is_empty() {
        "1 = 1".to_owned()
    } else {
        where_parts.join(" AND ")
    };
    EventSearchQuery {
        from_sql,
        where_sql,
        args,
        rank_sql,
        rank_args,
        words,
    }
}

/// Synapse's SQLite `rank(matchinfo(...))` helper (storage/engines/sqlite.py),
/// evaluated here so no connection-local UDF registration is required.
fn sqlite_matchinfo_rank(matchinfo: &[u8]) -> f64 {
    fn word(bytes: &[u8], index: usize) -> Option<u32> {
        let offset = index.checked_mul(4)?;
        Some(u32::from_ne_bytes(
            bytes.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }

    let Some(phrases) = word(matchinfo, 0).map(|value| value as usize) else {
        return 0.0;
    };
    let Some(columns) = word(matchinfo, 1).map(|value| value as usize) else {
        return 0.0;
    };
    let mut score = 0.0;
    for phrase in 0..phrases {
        for column in 0..columns {
            let base = 2usize.saturating_add((phrase * columns + column).saturating_mul(3));
            let hits = word(matchinfo, base).unwrap_or(0);
            let total = word(matchinfo, base + 1).unwrap_or(0);
            if hits > 0 && total > 0 {
                score += f64::from(hits) / f64::from(total);
            }
        }
    }
    score
}

fn search_hit_rank(row: &sea_orm::QueryResult, dialect: SearchDialect) -> Result<f64, DbErr> {
    if dialect == SearchDialect::SqliteMatchInfo {
        let matchinfo: Vec<u8> = row.try_get_by_index(0)?;
        return Ok(sqlite_matchinfo_rank(&matchinfo));
    }
    Ok(row
        .try_get_by_index::<i64>(0)
        .map(|rank| rank as f64)
        .or_else(|_| row.try_get_by_index::<f64>(0))
        .or_else(|_| row.try_get_by_index::<f32>(0).map(f64::from))
        .unwrap_or(0.0))
}

/// Load the hits' events, dropping redacted, missing, rejected, outlier and
/// soft-failed ones (Synapse `get_events_as_list` with `redact_behaviour=block`
/// and the `/messages` event filters).
async fn load_search_hits(
    db: &impl ConnectionTrait,
    rows: Vec<(f64, String, String, i64, i64)>,
) -> Result<Vec<SearchHit>, DbErr> {
    let mut out = Vec::with_capacity(rows.len());
    for (rank, _room_id, event_id, origin_server_ts, stream_ordering) in rows {
        if get_redaction_for_event(db, &event_id).await?.is_some() {
            continue;
        }
        let flags = db
            .query_all_raw(stmt(
                db,
                "SELECT outlier, rejection_reason, soft_failed FROM events WHERE event_id = ?",
                vec![event_id.clone().into()],
            ))
            .await?;
        let Some(flags) = flags.first() else {
            continue;
        };
        let outlier: bool = flags.try_get_by_index(0).unwrap_or(false);
        let rejection: Option<String> = flags.try_get_by_index(1).unwrap_or(None);
        let soft_failed: bool = flags.try_get_by_index(2).unwrap_or(false);
        if outlier || rejection.is_some() || soft_failed {
            continue;
        }
        let Some(event) = get_event(db, &event_id).await? else {
            continue;
        };
        out.push(SearchHit {
            event,
            rank,
            pagination_token: format!("{origin_server_ts},{stream_ordering}"),
        });
    }
    Ok(out)
}

/// The SQL room filter is skipped at 500+ rooms (SQLite placeholder limits),
/// so the caller drops other rooms from the fetched rows. Returns whether the
/// rows still need that post-filter.
fn needs_room_post_filter(room_ids: &[String]) -> bool {
    room_ids.len() >= 500
}

/// Count matching events. Past the SQL room-filter cutoff the count is grouped
/// by room and only searched rooms are summed (Synapse `count_clauses`).
async fn search_count(
    db: &impl ConnectionTrait,
    room_ids: &[String],
    query: &EventSearchQuery,
) -> Result<u32, DbErr> {
    if !needs_room_post_filter(room_ids) {
        let count_sql = format!(
            "SELECT COUNT(*) FROM {} WHERE {}",
            query.from_sql, query.where_sql
        );
        let rows = db
            .query_all_raw(stmt(db, &count_sql, query.args.clone()))
            .await?;
        let count: i64 = rows
            .first()
            .map(|row| row.try_get_by_index(0).unwrap_or(0))
            .unwrap_or(0);
        return Ok(count.max(0) as u32);
    }
    let count_sql = format!(
        "SELECT s.room_id, COUNT(*) FROM {} WHERE {} GROUP BY s.room_id",
        query.from_sql, query.where_sql
    );
    let rows = db
        .query_all_raw(stmt(db, &count_sql, query.args.clone()))
        .await?;
    let wanted: std::collections::HashSet<&str> = room_ids.iter().map(String::as_str).collect();
    let mut count: u64 = 0;
    for row in rows {
        let room_id: String = row.try_get_by_index(0)?;
        let room_count: i64 = row.try_get_by_index(1).unwrap_or(0);
        if wanted.contains(room_id.as_str()) {
            count = count.saturating_add(room_count.max(0) as u64);
        }
    }
    Ok(count.min(u64::from(u32::MAX)) as u32)
}

/// Synapse `SearchStore.search_msgs`: rank-ordered full-text hits across
/// `room_ids`, capped at 500 rows before the visibility gate (as in Synapse).
pub async fn search_msgs(
    db: &impl ConnectionTrait,
    room_ids: &[String],
    search_term: &str,
    keys: &[String],
) -> Result<SearchIndexResult, DbErr> {
    let dialect = event_search_dialect(db).await?;
    let query = event_search_clauses(dialect, room_ids, keys, search_term);

    // FTS4's matchinfo is a blob, so its Synapse-compatible numeric rank is
    // computed below and the 500-row cut is applied after that sort. The other
    // dialects rank numerically in SQL.
    let order_limit_sql = if dialect == SearchDialect::SqliteMatchInfo {
        ""
    } else {
        "ORDER BY rank DESC LIMIT 500"
    };
    let sql = format!(
        "SELECT {} AS rank, s.room_id, s.event_id, s.origin_server_ts, s.stream_ordering \
         FROM {} WHERE {} {order_limit_sql}",
        query.rank_sql, query.from_sql, query.where_sql
    );
    let mut query_args = query.rank_args.clone();
    query_args.extend(query.args.clone());
    let rows = db.query_all_raw(stmt(db, &sql, query_args)).await?;
    let wanted: HashSet<&str> = room_ids.iter().map(String::as_str).collect();
    let post_filter = needs_room_post_filter(room_ids);
    let mut hits = Vec::new();
    for row in rows {
        let rank = search_hit_rank(&row, dialect)?;
        let room_id: String = row.try_get_by_index(1)?;
        // FTS4 is capped after the native numeric sort below, exactly where
        // Synapse applies its SQL LIMIT (before the 500-room post-filter).
        if dialect != SearchDialect::SqliteMatchInfo
            && post_filter
            && !wanted.contains(room_id.as_str())
        {
            continue;
        }
        hits.push((
            rank,
            room_id,
            row.try_get_by_index::<String>(2)?,
            row.try_get_by_index::<i64>(3).unwrap_or(0),
            row.try_get_by_index::<i64>(4).unwrap_or(0),
        ));
    }
    if dialect == SearchDialect::SqliteMatchInfo {
        hits.sort_by(|left, right| {
            right
                .0
                .partial_cmp(&left.0)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        hits.truncate(500);
        if post_filter {
            hits.retain(|(_, room_id, _, _, _)| wanted.contains(room_id.as_str()));
        }
    }
    let results = load_search_hits(db, hits).await?;
    let count = search_count(db, room_ids, &query).await?;

    Ok(SearchIndexResult {
        results,
        highlights: query.words,
        count,
    })
}

/// Synapse `SearchStore.search_rooms`: recent-first full-text hits with a
/// `"{origin_server_ts},{stream_ordering}"` cursor. `limit` bounds the rows
/// fetched before the visibility gate (Synapse's callers pass `limit * 2`).
pub async fn search_rooms(
    db: &impl ConnectionTrait,
    room_ids: &[String],
    search_term: &str,
    keys: &[String],
    limit: u32,
    pagination_token: Option<&str>,
) -> Result<SearchIndexResult, DbErr> {
    let dialect = event_search_dialect(db).await?;
    let query = event_search_clauses(dialect, room_ids, keys, search_term);

    // The count clause keeps the base filter only (Synapse's `count_clauses`).
    let count = search_count(db, room_ids, &query).await?;

    let mut where_sql = query.where_sql.clone();
    let mut args = query.args.clone();
    if let Some(token) = pagination_token {
        let (ts, stream) = token
            .split_once(',')
            .and_then(|(ts, stream)| Some((ts.parse::<i64>().ok()?, stream.parse::<i64>().ok()?)))
            .ok_or_else(|| DbErr::Custom("Invalid pagination token".to_owned()))?;
        where_sql.push_str(
            " AND (s.origin_server_ts < ? OR (s.origin_server_ts = ? AND s.stream_ordering < ?))",
        );
        args.push(sea_orm::Value::from(ts));
        args.push(sea_orm::Value::from(ts));
        args.push(sea_orm::Value::from(stream));
    }

    let sql = format!(
        "SELECT {} AS rank, s.room_id, s.event_id, s.origin_server_ts, s.stream_ordering \
         FROM {} WHERE {} \
         ORDER BY s.origin_server_ts DESC, s.stream_ordering DESC LIMIT ?",
        query.rank_sql, query.from_sql, where_sql
    );
    let mut query_args = query.rank_args.clone();
    query_args.extend(args);
    query_args.push(sea_orm::Value::from(i64::from(limit)));
    let rows = db.query_all_raw(stmt(db, &sql, query_args)).await?;
    let wanted: HashSet<&str> = room_ids.iter().map(String::as_str).collect();
    let post_filter = needs_room_post_filter(room_ids);
    let mut hits = Vec::new();
    for row in rows {
        let rank = search_hit_rank(&row, dialect)?;
        let room_id: String = row.try_get_by_index(1)?;
        if post_filter && !wanted.contains(room_id.as_str()) {
            continue;
        }
        hits.push((
            rank,
            room_id,
            row.try_get_by_index::<String>(2)?,
            row.try_get_by_index::<i64>(3).unwrap_or(0),
            row.try_get_by_index::<i64>(4).unwrap_or(0),
        ));
    }
    let results = load_search_hits(db, hits).await?;

    Ok(SearchIndexResult {
        results,
        highlights: query.words,
        count,
    })
}

/// Newest-first event ids in a room, for the console timeline. Offset paging
/// is enough at console scale; `/messages` keeps its stream tokens.
pub async fn admin_room_events(
    db: &impl ConnectionTrait,
    room_id: &str,
    offset: u64,
    limit: u64,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT event_id FROM events WHERE room_id = ? AND NOT outlier \
             AND rejection_reason IS NULL AND NOT soft_failed ORDER BY stream_ordering DESC LIMIT ? OFFSET ?",
            vec![
                room_id.into(),
                (limit as i64).into(),
                (offset as i64).into(),
            ],
        ))
        .await?;
    rows.iter()
        .map(|row| row.try_get::<String>("", "event_id"))
        .collect()
}

/// Every state event body ever stored in a room, oldest first (MSC4242
/// `/send_join`'s `state_dag`).
pub async fn get_state_event_jsons_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT j.json FROM event_json AS j INNER JOIN events AS e USING (event_id) \
             WHERE e.room_id = ? AND e.state_key IS NOT NULL \
             ORDER BY e.depth, e.event_id",
            vec![room_id.into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

/// The most recent event bodies in a room, newest first.
pub async fn get_recent_event_jsons_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    limit: usize,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT j.json FROM event_json AS j INNER JOIN events AS e USING (event_id) \
             WHERE e.room_id = ? AND e.soft_failed = FALSE \
             ORDER BY e.depth DESC, e.event_id DESC LIMIT ?",
            vec![room_id.into(), sea_orm::Value::from(limit as i64)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

/// The calculated auth events of one event (direct rows, no chain walk).
pub async fn get_auth_events_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT auth_id FROM event_auth WHERE event_id = ? ORDER BY auth_id",
            vec![event_id.into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage against SQLite in-memory running the real
    //! 0500_events DDL: event reads, the timestamp walk, send idempotency,
    //! and stream pagination (including the backwards next-token quirk).

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../migrations/0500_events.sql"),
            include_str!("../migrations/2400_event_soft_failed.sql"),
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

    /// Apply the optional SQLite FTS migration. The repository tests' usual
    /// semicolon splitter is extended to keep each trigger body intact.
    async fn apply_native_search(db: &DatabaseConnection, fts5: bool) {
        let migration = include_str!("../migrations/0520_events_fts.sql.sqlite");
        let migration = if fts5 {
            migration.replacen("USING fts4", "USING fts5", 1)
        } else {
            migration.to_owned()
        };
        let body = migration
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut statements = Vec::new();
        let mut current = String::new();
        let mut trigger = false;
        for part in body.split(';') {
            current.push_str(part);
            current.push(';');
            let trimmed = current.trim();
            if trimmed.trim_matches(';').trim().is_empty() {
                current.clear();
                continue;
            }
            if !trigger && trimmed.starts_with("CREATE TRIGGER") {
                trigger = true;
            }
            if !trigger || trimmed.ends_with("END;") {
                statements.push(trimmed.to_owned());
                current.clear();
                trigger = false;
            }
        }
        for statement in statements {
            db.execute_unprepared(&statement)
                .await
                .expect("FTS migration");
        }
    }

    /// One persisted timeline event, written straight to `events` +
    /// `event_json`. `repo::persist::persist_events_txn` is an unimplemented
    /// seam (open data gap), and the handler tests seed the same way — what is
    /// under test here is the read path. The `json` body carries the full wire
    /// shape so `parse_stored_event` can fold it back to a timeline event.
    async fn seed_event(db: &DatabaseConnection, n: &str, ts: i64, topo: i64, stream: i64) {
        seed_event_ex(
            db,
            n,
            "m.room.message",
            ts,
            topo,
            stream,
            false,
            None,
            Some("@a:hs"),
            None,
        )
        .await;
    }

    /// Seeding with the decision-case knobs: event type, outlier, rejection
    /// reason, nullable sender, and a verbatim `event_json` body.
    #[allow(clippy::too_many_arguments)]
    async fn seed_event_ex(
        db: &DatabaseConnection,
        n: &str,
        event_type: &str,
        ts: i64,
        topo: i64,
        stream: i64,
        outlier: bool,
        rejection_reason: Option<&str>,
        sender: Option<&str>,
        json: Option<&str>,
    ) {
        let outlier_sql = if outlier { "1" } else { "0" };
        let sender_sql = sender
            .map(|s| format!("'{s}'"))
            .unwrap_or_else(|| "NULL".to_owned());
        let rejection_sql = rejection_reason
            .map(|r| format!("'{r}'"))
            .unwrap_or_else(|| "NULL".to_owned());
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key, rejection_reason) \
             VALUES ({topo}, '${n}', '{event_type}', '!r:hs', {outlier_sql}, {topo}, {ts}, \
             {sender_sql}, {stream}, NULL, {rejection_sql})"
        ))
        .await
        .expect("events row");
        let json_text = match json {
            Some(body) => body.to_owned(),
            None => serde_json::json!({
                "event_id": format!("${n}"),
                "room_id": "!r:hs",
                "sender": "@a:hs",
                "type": event_type,
                "origin_server_ts": ts,
                "content": {"msgtype": "m.text", "body": format!("m{n}")},
            })
            .to_string(),
        };
        let json_text = json_text.replace('\'', "''");
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('${n}', '!r:hs', '{{}}', '{json_text}')"
        ))
        .await
        .expect("event_json row");
    }

    async fn seed_search_event(
        db: &DatabaseConnection,
        n: &str,
        ts: i64,
        topo: i64,
        stream: i64,
        text: &str,
    ) {
        seed_event(db, n, ts, topo, stream).await;
        let value = searchable_value_for_index(text).replace('\'', "''");
        db.execute_unprepared(&format!(
            "INSERT INTO event_search (event_id, room_id, sender, key, value, \
             origin_server_ts, stream_ordering) \
             VALUES ('${n}', '!r:hs', '@a:hs', 'content.body', '{value}', {ts}, {stream})"
        ))
        .await
        .expect("event_search row");
    }

    async fn insert_redaction(db: &DatabaseConnection, redaction_id: &str, redacts: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO redactions (event_id, redacts, have_censored, received_ts) \
             VALUES ('{redaction_id}', '{redacts}', 0, 0)"
        ))
        .await
        .expect("redactions row");
    }

    async fn insert_relation(
        db: &DatabaseConnection,
        event_id: &str,
        relates_to_id: &str,
        relation_type: &str,
        aggregation_key: Option<&str>,
    ) {
        let key_sql = aggregation_key
            .map(|k| format!("'{k}'"))
            .unwrap_or_else(|| "NULL".to_owned());
        db.execute_unprepared(&format!(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type, aggregation_key) \
             VALUES ('{event_id}', '{relates_to_id}', '{relation_type}', {key_sql})"
        ))
        .await
        .expect("event_relations row");
    }

    #[tokio::test]
    async fn reads_and_ordering() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;

        let one = get_event(&db, "$a").await.unwrap().unwrap();
        assert_eq!(one.stream_ordering, 1);
        assert_eq!(one.topological_ordering, 1);
        assert!(get_event(&db, "$missing").await.unwrap().is_none());

        let list = get_events_as_list(&db, &["$a".to_owned(), "$missing".to_owned()])
            .await
            .unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].is_some() && list[1].is_none());

        let map = get_events(&db, &["$a".to_owned()]).await.unwrap();
        assert_eq!(map.len(), 1);

        assert_eq!(
            get_event_ordering(&db, "$a", "!r:hs").await.unwrap(),
            (1, 1)
        );
        let err = get_event_ordering(&db, "$a", "!other:hs")
            .await
            .unwrap_err();
        assert!(matches!(err, DbErr::RecordNotFound(_)));

        assert!(have_seen_event(&db, "!r:hs", "$a").await.unwrap());
        assert!(!have_seen_event(&db, "!r:hs", "$b").await.unwrap());
        let in_timeline = have_events_in_timeline(&db, &["$a".to_owned(), "$b".to_owned()])
            .await
            .unwrap();
        assert_eq!(in_timeline, HashSet::from(["$a".to_owned()]));

        let senders = get_senders_for_event_ids(&db, &["$a".to_owned()])
            .await
            .unwrap();
        assert_eq!(senders["$a"], "@a:hs");

        let by_ts = get_event_id_for_timestamp(&db, "!r:hs", 1000, Direction::Backward)
            .await
            .unwrap();
        assert_eq!(by_ts.as_deref(), Some("$a"));
        let by_ts = get_event_id_for_timestamp(&db, "!r:hs", 999, Direction::Forward)
            .await
            .unwrap();
        assert_eq!(by_ts.as_deref(), Some("$a"));
        let by_ts = get_event_id_for_timestamp(&db, "!r:hs", 999, Direction::Backward)
            .await
            .unwrap();
        assert_eq!(by_ts, None);

        let token = get_current_room_stream_token_for_room_id(&db, "!r:hs")
            .await
            .unwrap();
        assert_eq!(token.topological, Some(1));
        assert_eq!(token.stream, 1);
    }

    #[tokio::test]
    async fn send_idempotency_map() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;

        let txn = db.begin().await.unwrap();
        store_event_txn_id_mapping(&txn, "!r:hs", "@a:hs", "D1", "txn1", "$a", 1234)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let found =
            get_event_id_from_transaction_id_and_device_id(&db, "!r:hs", "@a:hs", "D1", "txn1")
                .await
                .unwrap();
        assert_eq!(found.as_deref(), Some("$a"));
        assert!(
            get_event_id_from_transaction_id_and_device_id(&db, "!r:hs", "@a:hs", "D1", "txn2")
                .await
                .unwrap()
                .is_none()
        );

        let mapping = get_already_persisted_events(
            &db,
            &[
                (
                    "$b".to_owned(),
                    "!r:hs".to_owned(),
                    "D1".to_owned(),
                    "txn1".to_owned(),
                ),
                (
                    "$c".to_owned(),
                    "!r:hs".to_owned(),
                    "D1".to_owned(),
                    "txn1".to_owned(),
                ),
                (
                    "$d".to_owned(),
                    "!r:hs".to_owned(),
                    "D9".to_owned(),
                    "txn1".to_owned(),
                ),
            ],
        )
        .await
        .unwrap();
        assert_eq!(mapping["$b"], "$a");
        assert_eq!(mapping["$c"], "$a", "in-batch duplicate maps to the first");
        assert!(!mapping.contains_key("$d"));
    }

    #[tokio::test]
    async fn pagination_tokens_match_synapse() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1001, 2, 2).await;
        seed_event(&db, "c", 1002, 3, 3).await;

        // Backwards from the head: two events, next_key is (last - 1).
        let (events, next_key, limited) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(100),
            None,
            Direction::Backward,
            2,
        )
        .await
        .unwrap();
        let ids: Vec<String> = events
            .iter()
            .map(|e| e.event.event_id().to_string())
            .collect();
        assert_eq!(ids, vec!["$c".to_owned(), "$b".to_owned()]);
        assert_eq!(next_key.stream, 1);
        // Synapse sets `limited` when the filtered rows exceed `limit`
        // (`len(rows) > limit`): three events exist and two were returned.
        assert!(limited);

        // Continue backwards from next_key.
        let (events, next_key, _) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &next_key,
            None,
            Direction::Backward,
            2,
        )
        .await
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(next_key.stream, 0);

        // Forwards from the start.
        let (events, _, _) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(0),
            None,
            Direction::Forward,
            10,
        )
        .await
        .unwrap();
        assert_eq!(events.len(), 3);

        // Cross-room entry point.
        let all = get_room_events_stream_for_rooms(
            &db,
            &["!r:hs".to_owned(), "!empty:hs".to_owned()],
            RoomStreamToken::live(0),
            None,
            Direction::Forward,
            10,
        )
        .await
        .unwrap();
        assert_eq!(all["!r:hs"].0.len(), 3);
        assert!(all["!empty:hs"].0.is_empty());
    }

    #[tokio::test]
    async fn mark_event_rejected_flips_the_column() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;

        let txn = db.begin().await.unwrap();
        mark_event_rejected_txn(&txn, "$a", Some("auth_error"))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let by_ts = get_event_id_for_timestamp(&db, "!r:hs", 1000, Direction::Backward)
            .await
            .unwrap();
        assert_eq!(by_ts, None, "rejected events are filtered");

        let txn = db.begin().await.unwrap();
        mark_event_rejected_txn(&txn, "$a", None).await.unwrap();
        txn.commit().await.unwrap();
        let by_ts = get_event_id_for_timestamp(&db, "!r:hs", 1000, Direction::Backward)
            .await
            .unwrap();
        assert_eq!(by_ts.as_deref(), Some("$a"));
    }

    #[tokio::test]
    async fn event_json_body_is_served_verbatim_including_unparseable_bodies() {
        let db = test_db().await;
        let body = r#"{"event_id":"$x","room_id":"!r:hs","sender":"@a:hs","type":"m.room.message","origin_server_ts":1000,"content":{"msgtype":"m.text","body":"hi"},"com.example.extra":{"k":1}}"#;
        seed_event_ex(
            &db,
            "x",
            "m.room.message",
            1000,
            1,
            1,
            false,
            None,
            Some("@a:hs"),
            Some(body),
        )
        .await;

        assert_eq!(
            get_event_json(&db, "$x").await.unwrap().as_deref(),
            Some(body),
            "the raw PDU body is served exactly as persisted, unknown keys and all"
        );
        assert!(get_event_json(&db, "$missing").await.unwrap().is_none());

        // The raw cut does not care whether the body parses; `get_event` does.
        seed_event_ex(
            &db,
            "y",
            "m.room.message",
            1001,
            2,
            2,
            false,
            None,
            Some("@a:hs"),
            Some("not json"),
        )
        .await;
        assert_eq!(
            get_event_json(&db, "$y").await.unwrap().as_deref(),
            Some("not json")
        );
        assert!(matches!(get_event(&db, "$y").await, Err(DbErr::Custom(_))));
    }

    #[tokio::test]
    async fn batch_json_reads_map_every_requested_id_including_repeats() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;

        let out = get_event_json_bodies(
            &db,
            &["$a".to_owned(), "$missing".to_owned(), "$a".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(out.len(), 2, "a repeated id is looked up once");
        assert!(out["$a"].is_some());
        assert!(out["$missing"].is_none());
        assert!(get_event_json_bodies(&db, &[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn redaction_lookup_fires_only_for_the_redacted_event() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1001, 2, 2).await;
        insert_redaction(&db, "$red", "$a").await;

        assert_eq!(
            get_redaction_for_event(&db, "$a").await.unwrap().as_deref(),
            Some("$red"),
            "the redaction that applies"
        );
        assert!(
            get_redaction_for_event(&db, "$b").await.unwrap().is_none(),
            "the redaction does not apply to a sibling event"
        );
        assert!(
            get_redaction_for_event(&db, "$missing")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn annotation_duplication_is_scoped_by_sender_key_and_type() {
        let db = test_db().await;
        seed_event(&db, "parent", 1000, 1, 1).await;
        seed_event_ex(
            &db,
            "ann",
            "m.reaction",
            1001,
            2,
            2,
            false,
            None,
            Some("@a:hs"),
            None,
        )
        .await;
        insert_relation(&db, "$ann", "$parent", "m.annotation", Some("+1")).await;

        assert!(
            has_user_annotated_event(&db, "$parent", "m.reaction", "+1", "@a:hs")
                .await
                .unwrap()
        );
        assert!(
            !has_user_annotated_event(&db, "$parent", "m.reaction", "+1", "@b:hs")
                .await
                .unwrap(),
            "another sender's annotation is not a duplicate"
        );
        assert!(
            !has_user_annotated_event(&db, "$parent", "m.reaction", "-1", "@a:hs")
                .await
                .unwrap(),
            "another aggregation key is not a duplicate"
        );
        assert!(
            !has_user_annotated_event(&db, "$parent", "m.room.message", "+1", "@a:hs")
                .await
                .unwrap(),
            "another event type is not a duplicate"
        );
        assert!(
            !has_user_annotated_event(&db, "$other", "m.reaction", "+1", "@a:hs")
                .await
                .unwrap(),
            "another parent is not a duplicate"
        );

        // A relation whose own event is missing does not count: the lookup
        // joins `events`, matching Synapse's INNER JOIN.
        insert_relation(&db, "$ghost", "$parent", "m.annotation", Some("ghost")).await;
        assert!(
            !has_user_annotated_event(&db, "$parent", "m.reaction", "ghost", "@ghost:hs")
                .await
                .unwrap()
        );

        // Only `m.annotation` rows are duplicates.
        insert_relation(&db, "$ref", "$parent", "m.reference", None).await;
        assert!(
            !has_user_annotated_event(&db, "$parent", "m.room.message", "+1", "@a:hs")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn relation_lookups_see_targets_even_when_the_target_event_is_missing() {
        let db = test_db().await;
        seed_event(&db, "parent", 1000, 1, 1).await;
        seed_event(&db, "ann", 1001, 2, 2).await;
        insert_relation(&db, "$ann", "$parent", "m.annotation", Some("+1")).await;

        assert!(event_is_target_of_relation(&db, "$parent").await.unwrap());
        assert!(
            !event_is_target_of_relation(&db, "$ann").await.unwrap(),
            "the relating event is not itself a target"
        );
        assert!(!event_is_target_of_relation(&db, "$missing").await.unwrap());

        // A relation pointing at a missing event still marks that id as a
        // target (the unknown-parent escape in relation validation).
        insert_relation(&db, "$orphan", "$ghost", "m.reference", None).await;
        assert!(event_is_target_of_relation(&db, "$ghost").await.unwrap());

        assert!(event_includes_relation(&db, "$ann").await.unwrap());
        assert!(event_includes_relation(&db, "$orphan").await.unwrap());
        assert!(!event_includes_relation(&db, "$parent").await.unwrap());
        assert!(!event_includes_relation(&db, "$missing").await.unwrap());
    }

    #[tokio::test]
    async fn batch_reads_preserve_order_and_treat_requested_repeats_once() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1001, 2, 2).await;

        let list = get_events_as_list(
            &db,
            &[
                "$b".to_owned(),
                "$missing".to_owned(),
                "$b".to_owned(),
                "$a".to_owned(),
            ],
        )
        .await
        .unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(
            list[0].as_ref().unwrap().event.event_id().as_str(),
            "$b",
            "request order is preserved"
        );
        assert!(list[1].is_none(), "an event that does not exist");
        assert_eq!(list[2].as_ref().unwrap().event.event_id().as_str(), "$b");
        assert_eq!(list[3].as_ref().unwrap().event.event_id().as_str(), "$a");
        assert_eq!(list[0].as_ref().unwrap().stream_ordering, 2);
        assert_eq!(list[2].as_ref().unwrap().stream_ordering, 2);

        let map = get_events(&db, &["$a".to_owned(), "$missing".to_owned()])
            .await
            .unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map["$a"].event.event_id().as_str(), "$a");

        assert!(get_events(&db, &[]).await.unwrap().is_empty());
        assert!(get_events_as_list(&db, &[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn timestamp_walk_skips_outliers_and_rejected_and_breaks_ties_by_depth() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1000, 2, 2).await;
        seed_event_ex(
            &db,
            "out",
            "m.room.message",
            1200,
            5,
            3,
            true,
            None,
            None,
            None,
        )
        .await;
        seed_event_ex(
            &db,
            "rej",
            "m.room.message",
            1300,
            6,
            4,
            false,
            Some("auth_error"),
            None,
            None,
        )
        .await;

        // Same origin_server_ts: depth breaks the tie in the walk direction
        // (Synapse orders by ts, depth, stream_ordering).
        assert_eq!(
            get_event_id_for_timestamp(&db, "!r:hs", 1000, Direction::Backward)
                .await
                .unwrap()
                .as_deref(),
            Some("$b")
        );
        assert_eq!(
            get_event_id_for_timestamp(&db, "!r:hs", 1000, Direction::Forward)
                .await
                .unwrap()
                .as_deref(),
            Some("$a")
        );

        // Backwards from 1250 would land on the outlier at 1200 if outliers
        // were not filtered.
        assert_eq!(
            get_event_id_for_timestamp(&db, "!r:hs", 1250, Direction::Backward)
                .await
                .unwrap()
                .as_deref(),
            Some("$b")
        );
        // Forwards from 1100 only sees the outlier and the rejected event.
        assert_eq!(
            get_event_id_for_timestamp(&db, "!r:hs", 1100, Direction::Forward)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            get_event_id_for_timestamp(&db, "!other:hs", 1000, Direction::Backward)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn transaction_id_reuse_is_rejected_by_the_unique_key_and_reads_stay_idempotent() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1001, 2, 2).await;

        let txn = db.begin().await.unwrap();
        store_event_txn_id_mapping(&txn, "!r:hs", "@a:hs", "D1", "txn1", "$a", 1000)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Reusing the key is what two racing senders do; the unique index is
        // the durable idempotency guard, so the second mapping is rejected and
        // the first event id survives.
        let txn = db.begin().await.unwrap();
        assert!(
            store_event_txn_id_mapping(&txn, "!r:hs", "@a:hs", "D1", "txn1", "$b", 2000)
                .await
                .is_err()
        );
        txn.rollback().await.unwrap();
        assert_eq!(
            get_event_id_from_transaction_id_and_device_id(&db, "!r:hs", "@a:hs", "D1", "txn1")
                .await
                .unwrap()
                .as_deref(),
            Some("$a")
        );

        // The whole 4-tuple is the key: device, user, room and txn scope it.
        for (room, user, device, txn_id) in [
            ("!r:hs", "@a:hs", "D2", "txn1"),
            ("!r:hs", "@b:hs", "D1", "txn1"),
            ("!other:hs", "@a:hs", "D1", "txn1"),
            ("!r:hs", "@a:hs", "D1", "txn2"),
        ] {
            assert!(
                get_event_id_from_transaction_id_and_device_id(&db, room, user, device, txn_id)
                    .await
                    .unwrap()
                    .is_none(),
                "{room}/{user}/{device}/{txn_id} is a different key"
            );
        }
    }

    #[tokio::test]
    async fn pagination_bounds_include_the_to_row_only_when_going_forwards() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1001, 2, 2).await;
        seed_event(&db, "c", 1002, 3, 3).await;

        let ids = |events: &[StoredEvent]| -> Vec<String> {
            events
                .iter()
                .map(|e| e.event.event_id().to_string())
                .collect()
        };

        // Forwards is `from < x <= to`.
        let (events, _, _) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(1),
            Some(&RoomStreamToken::live(2)),
            Direction::Forward,
            10,
        )
        .await
        .unwrap();
        assert_eq!(ids(&events), vec!["$b".to_owned()]);

        let (events, _, _) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(0),
            Some(&RoomStreamToken::live(1)),
            Direction::Forward,
            10,
        )
        .await
        .unwrap();
        assert_eq!(ids(&events), vec!["$a".to_owned()]);

        // Backwards is `from >= x > to`: the from row is kept, the to row is not.
        let (events, _, _) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(3),
            Some(&RoomStreamToken::live(2)),
            Direction::Backward,
            10,
        )
        .await
        .unwrap();
        assert_eq!(ids(&events), vec!["$c".to_owned()]);

        let (events, _, _) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(3),
            Some(&RoomStreamToken::live(1)),
            Direction::Backward,
            10,
        )
        .await
        .unwrap();
        assert_eq!(ids(&events), vec!["$c".to_owned(), "$b".to_owned()]);
    }

    #[tokio::test]
    async fn pagination_window_that_is_empty_returns_the_boundary_token() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1001, 2, 2).await;
        seed_event(&db, "c", 1002, 3, 3).await;

        // Crossed tokens bail before touching the table and hand back the
        // to-bound (Synapse's early return).
        let (events, next_key, limited) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(2),
            Some(&RoomStreamToken::live(2)),
            Direction::Forward,
            10,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
        assert_eq!(next_key.stream, 2);
        assert!(!limited);

        let (events, next_key, limited) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(2),
            Some(&RoomStreamToken::live(2)),
            Direction::Backward,
            10,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
        assert_eq!(next_key.stream, 2);
        assert!(!limited);

        // A window that simply holds no rows: next_key is the to-bound when
        // one was given.
        let (events, next_key, limited) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(5),
            Some(&RoomStreamToken::live(10)),
            Direction::Forward,
            10,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
        assert_eq!(next_key.stream, 10);
        assert!(!limited);

        // ...and the from-bound when the window is open-ended.
        let (events, next_key, limited) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(5),
            None,
            Direction::Forward,
            10,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
        assert_eq!(next_key.stream, 5);
        assert!(!limited);

        let (events, next_key, _) = paginate_room_events_by_stream_ordering(
            &db,
            "!r:hs",
            &RoomStreamToken::live(0),
            None,
            Direction::Backward,
            10,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
        assert_eq!(next_key.stream, 0);
    }

    #[tokio::test]
    async fn stream_id_allocations_are_monotone_and_disjoint_across_calls() {
        let db = test_db().await;

        // Two callers in sequence get non-overlapping, increasing ranges.
        let txn = db.begin().await.unwrap();
        let first = allocate_stream_ids_txn(&txn, EVENTS_STREAM_SEQ, 3)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let txn = db.begin().await.unwrap();
        let second = allocate_stream_ids_txn(&txn, EVENTS_STREAM_SEQ, 2)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(first, vec![1, 2, 3]);
        assert_eq!(second, vec![4, 5]);
        assert!(first.windows(2).all(|w| w[0] < w[1]));
        assert!(second.windows(2).all(|w| w[0] < w[1]));
        assert!(
            first.iter().all(|id| *id < second[0]),
            "the second caller's ids never overlap the first caller's"
        );

        // Backfill hands out decreasing ids, still in allocation order and
        // still disjoint across calls.
        let txn = db.begin().await.unwrap();
        let backfill_first = allocate_stream_ids_txn(&txn, EVENTS_BACKFILL_STREAM_SEQ, 3)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let txn = db.begin().await.unwrap();
        let backfill_second = allocate_stream_ids_txn(&txn, EVENTS_BACKFILL_STREAM_SEQ, 2)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(backfill_first, vec![-1, -2, -3]);
        assert_eq!(backfill_second, vec![-4, -5]);

        // A zero or negative request allocates nothing.
        let txn = db.begin().await.unwrap();
        assert!(
            allocate_stream_ids_txn(&txn, EVENTS_STREAM_SEQ, 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            allocate_stream_ids_txn(&txn, EVENTS_STREAM_SEQ, -5)
                .await
                .unwrap()
                .is_empty()
        );
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn searchable_value_splits_on_non_alphanumeric_boundaries() {
        assert_eq!(
            searchable_value_for_index("Hello, World! 42"),
            "hello world 42"
        );
        assert_eq!(searchable_value_for_index("MiXeD CaSe"), "mixed case");
        assert_eq!(
            searchable_value_for_index("a--b"),
            "a b",
            "empty runs between separators collapse to a single gap"
        );
        assert_eq!(searchable_value_for_index(""), "");
        assert_eq!(searchable_value_for_index("  \t...  "), "");
    }

    #[tokio::test]
    async fn sqlite_fts4_uses_native_rank_and_recent_cursors() {
        let db = test_db().await;
        apply_native_search(&db, false).await;
        seed_search_event(&db, "repeat", 1000, 1, 1, "needle needle").await;
        seed_search_event(&db, "single", 2000, 2, 2, "needle elsewhere").await;
        let rooms = vec!["!r:hs".to_owned()];
        let keys = vec!["content.body".to_owned()];

        let ranked = search_msgs(&db, &rooms, "needle", &keys).await.unwrap();
        assert_eq!(ranked.count, 2);
        assert_eq!(ranked.highlights, ["needle"]);
        assert_eq!(ranked.results.len(), 2);
        assert_eq!(ranked.results[0].event.event.event_id().as_str(), "$repeat");
        assert!(
            ranked.results[0].rank > ranked.results[1].rank,
            "matchinfo rewards the repeated term: {:?}",
            ranked
                .results
                .iter()
                .map(|hit| hit.rank)
                .collect::<Vec<_>>()
        );

        let first = search_rooms(&db, &rooms, "needle", &keys, 1, None)
            .await
            .unwrap();
        assert_eq!(first.count, 2);
        assert_eq!(first.results[0].event.event.event_id().as_str(), "$single");
        let second = search_rooms(
            &db,
            &rooms,
            "needle",
            &keys,
            1,
            Some(&first.results[0].pagination_token),
        )
        .await
        .unwrap();
        assert_eq!(second.results[0].event.event.event_id().as_str(), "$repeat");

        // The canonical-table triggers keep the native index aligned with the
        // same updates/deletes used by persistence and retention.
        db.execute_unprepared(
            "UPDATE event_search SET value = 'needle needle needle' WHERE event_id = '$single'",
        )
        .await
        .unwrap();
        let updated = search_msgs(&db, &rooms, "needle", &keys).await.unwrap();
        assert_eq!(
            updated.results[0].event.event.event_id().as_str(),
            "$single"
        );
        db.execute_unprepared("DELETE FROM event_search WHERE event_id = '$repeat'")
            .await
            .unwrap();
        let deleted = search_msgs(&db, &rooms, "needle", &keys).await.unwrap();
        assert_eq!(deleted.count, 1);
        assert_eq!(deleted.results.len(), 1);
    }

    #[tokio::test]
    async fn sqlite_fts5_uses_native_bm25_rank() {
        let db = test_db().await;
        apply_native_search(&db, true).await;
        seed_search_event(&db, "repeat", 1000, 1, 1, "needle needle").await;
        seed_search_event(&db, "single", 2000, 2, 2, "needle elsewhere").await;

        let ranked = search_msgs(
            &db,
            &["!r:hs".to_owned()],
            "needle",
            &["content.body".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(ranked.results.len(), 2);
        assert_eq!(ranked.results[0].event.event.event_id().as_str(), "$repeat");
        assert!(ranked.results[0].rank > ranked.results[1].rank);
    }

    #[tokio::test]
    async fn portable_like_fallback_keeps_search_response_shape() {
        let db = test_db().await;
        seed_search_event(&db, "hit", 1000, 1, 1, "Needle elsewhere").await;
        let result = search_msgs(
            &db,
            &["!r:hs".to_owned()],
            "need",
            &["content.body".to_owned()],
        )
        .await
        .unwrap();

        assert_eq!(result.count, 1);
        assert_eq!(result.highlights, ["need"]);
        assert_eq!(result.results.len(), 1);
        assert!(result.results[0].rank > 0.0);
        assert_eq!(result.results[0].pagination_token, "1000,1");
        assert_eq!(result.results[0].event.event.event_id().as_str(), "$hit");
    }

    #[tokio::test]
    async fn live_stream_token_is_the_max_of_watermark_and_rows() {
        let db = test_db().await;
        assert_eq!(get_current_room_stream_token(&db).await.unwrap().stream, 0);

        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event(&db, "b", 1001, 2, 2).await;
        let token = get_current_room_stream_token(&db).await.unwrap();
        assert_eq!(token.stream, 2);
        assert!(
            token.topological.is_none(),
            "live tokens carry no topological part"
        );

        // An allocation past the last row advances the watermark and the token
        // follows it even though no event carries those stream ids yet.
        let txn = db.begin().await.unwrap();
        allocate_stream_ids_txn(&txn, EVENTS_STREAM_SEQ, 5)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(get_current_room_stream_token(&db).await.unwrap().stream, 5);

        // The per-room token is the room's max topological ordering against the
        // global stream position; an empty room tops out at 0.
        let empty = get_current_room_stream_token_for_room_id(&db, "!empty:hs")
            .await
            .unwrap();
        assert_eq!(empty.topological, Some(0));
        assert_eq!(empty.stream, 5);
    }

    #[tokio::test]
    async fn timeline_membership_excludes_outliers_while_have_seen_does_not() {
        let db = test_db().await;
        seed_event(&db, "in", 1000, 1, 1).await;
        seed_event_ex(
            &db,
            "out",
            "m.room.message",
            1001,
            2,
            2,
            true,
            None,
            None,
            None,
        )
        .await;

        let in_timeline = have_events_in_timeline(
            &db,
            &["$in".to_owned(), "$out".to_owned(), "$missing".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(
            in_timeline,
            HashSet::from(["$in".to_owned()]),
            "outliers are not in the timeline"
        );
        assert!(have_events_in_timeline(&db, &[]).await.unwrap().is_empty());

        assert!(
            have_seen_event(&db, "!r:hs", "$out").await.unwrap(),
            "have_seen_event only asks whether the row exists"
        );
        assert!(!have_seen_event(&db, "!r:hs", "$missing").await.unwrap());
        assert!(
            !have_seen_event(&db, "!other:hs", "$in").await.unwrap(),
            "the lookup is room-scoped"
        );
    }

    #[tokio::test]
    async fn sender_lookup_drops_null_senders_and_unknown_ids() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;
        seed_event_ex(
            &db,
            "nul",
            "m.room.message",
            1001,
            2,
            2,
            false,
            None,
            None,
            None,
        )
        .await;

        let senders = get_senders_for_event_ids(
            &db,
            &["$a".to_owned(), "$nul".to_owned(), "$missing".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(senders.len(), 1);
        assert_eq!(senders["$a"], "@a:hs");
        assert!(
            get_senders_for_event_ids(&db, &[])
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn labels_write_and_read_round_trip() {
        let db = test_db().await;
        seed_event(&db, "a", 1000, 1, 1).await;

        // Synapse `insert_labels_for_event_txn`: one row per (event_id, label),
        // room + topological ordering denormalized. The read side sorts by
        // label so the answer is deterministic.
        let txn = db.begin().await.unwrap();
        insert_labels_for_event_txn(&txn, "$a", &["y".to_owned(), "x".to_owned()], "!r:hs", 1)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            get_labels_for_event(&db, "$a").await.unwrap(),
            vec!["x".to_owned(), "y".to_owned()]
        );
        assert!(
            get_labels_for_event(&db, "$missing")
                .await
                .unwrap()
                .is_empty()
        );

        // An empty label list inserts nothing (Synapse only writes when the
        // content carries labels).
        let txn = db.begin().await.unwrap();
        insert_labels_for_event_txn(&txn, "$a", &[], "!r:hs", 1)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(get_labels_for_event(&db, "$a").await.unwrap().len(), 2);
    }
}
