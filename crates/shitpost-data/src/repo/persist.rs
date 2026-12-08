//! Multi-domain write composition — the persist controller.
//!
//! These free functions take the CALLER's `&DatabaseTransaction`: there is no
//! hidden linearizer and no controller object (Synapse's `persist_events.py`
//! cut). Stream ids are allocated inside the same transaction via
//! `streams::allocate_stream_ids`, so a crash can never leave a hole the other
//! writers have already passed.
//!
//! The per-room race (RESOLVED.md `per-room-persist-race`) is settled with a
//! room row lock taken first for every room in the batch, rooms sorted by
//! `room_id` to avoid deadlock: `SELECT 1 FROM rooms WHERE room_id = ? FOR
//! UPDATE` on PostgreSQL/MySQL, a plain read on SQLite (whose single-writer
//! transactions already serialize). That lock covers DAG tip replacement,
//! chain-cover assignment, current-state updates, thread tips, and the
//! redaction/relation bookkeeping below. Unique constraints backstop
//! duplicates.
//!
//! Functions here compose the working primitives from the schema domains
//! (`repo::rooms`, `repo::state`, `repo::events`, `repo::threads`); nothing is
//! reimplemented.

#![allow(clippy::too_many_arguments)] // signatures match the design

use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, EntityTrait,
    QueryFilter, Set, Statement, Value,
};
use shitpost_core::types::{EventBase, UnpersistedEventContext};
use std::collections::HashSet;

use crate::entity::{event_json, event_push_actions_staging, event_relations, redactions};
use crate::repo::events::EVENTS_STREAM_SEQ;

/// One event moving through the persist transaction: the half-built record
/// plus the PDU fields [`EventBase`] cannot carry (`prev_events`,
/// `auth_events`, `depth`, top-level `redacts`) and the exact `event_json.json`
/// body the reference hash covered.
///
/// The handler builds this; persist writes it verbatim so what is hashed is
/// what is stored (Synapse `EventsStore._persist_events_and_state_updates`).
#[derive(Clone, Debug)]
pub struct EventToPersist {
    pub event: EventBase,
    pub context: UnpersistedEventContext,
    pub prev_events: Vec<String>,
    pub auth_events: Vec<String>,
    /// MSC4242 `prev_state_events`: `Some` exactly for state-DAG rooms, the
    /// list (empty for create) the state DAG and the derived auth state are
    /// built from. `None` leaves versions 1-12 on the `auth_events` path.
    pub prev_state_events: Option<Vec<String>>,
    pub depth: i64,
    /// Top-level `redacts` (room versions before 11). v11+ carries the target
    /// in `content.redacts` instead; both are on the PDU JSON regardless.
    pub redacts: Option<String>,
    /// The full PDU body to store in `event_json.json`.
    pub pdu_json: serde_json::Value,
    /// Stored but not relayed/visible until a valid successor arrives.
    pub soft_failed: bool,
    /// MSC4354 sticky duration, already clamped by the builder.
    pub sticky_duration_ms: Option<u32>,
}

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// Take the per-room persist lock for every room in the batch, in `room_id`
/// order (deadlock avoidance). On SQLite this is a no-op read: the backend's
/// transaction already serializes writers.
async fn lock_rooms_for_update(
    txn: &DatabaseTransaction,
    room_ids: &[String],
) -> Result<(), DbErr> {
    let for_update = matches!(
        txn.get_database_backend(),
        DatabaseBackend::Postgres | DatabaseBackend::MySql
    );
    for room_id in room_ids {
        let sql = if for_update {
            "SELECT 1 FROM rooms WHERE room_id = ? FOR UPDATE"
        } else {
            "SELECT 1 FROM rooms WHERE room_id = ?"
        };
        txn.query_one_raw(stmt(txn, sql, vec![room_id.as_str().into()]))
            .await?;
    }
    Ok(())
}

/// Replace a room's forward-extremity tips and write
/// `stream_ordering_to_exterm` (Synapse `_update_forward_extremities_txn`).
pub async fn update_forward_extremities(
    txn: &DatabaseTransaction,
    room_id: &str,
    new_extremities: &HashSet<String>,
) -> Result<(), DbErr> {
    crate::repo::rooms::update_forward_extremities(txn, room_id, new_extremities).await
}

/// Room purge: drop the room's tips. Returns the number of rows removed.
pub async fn delete_forward_extremities_for_room(
    txn: &DatabaseTransaction,
    room_id: &str,
) -> Result<u64, DbErr> {
    crate::repo::rooms::delete_forward_extremities_for_room(txn, room_id).await
}

/// Persist `event_auth` rows during event persist. Each tuple is
/// `(event_id, room_id, auth_id)`.
pub async fn insert_event_auth_edges(
    txn: &DatabaseTransaction,
    edges: &[(String, String, String)],
) -> Result<(), DbErr> {
    crate::repo::rooms::insert_event_auth_edges(txn, edges).await
}

/// Maintain `event_auth_chains` + `event_auth_chain_links` for one event
/// (Synapse `_add_chain_cover_index`).
pub async fn insert_auth_chain_cover(
    txn: &DatabaseTransaction,
    room_id: &str,
    event_id: &str,
    auth_event_ids: &[String],
) -> Result<(), DbErr> {
    crate::repo::rooms::insert_auth_chain_cover(txn, room_id, event_id, auth_event_ids).await
}

/// Persist a batch of locally created events in one transaction.
///
/// Composes Synapse's `_persist_events_and_state_updates_txn`:
///
/// 1. per-room row lock (`RESOLVED.md` per-room-persist-race);
/// 2. stream id allocation from `stream_sequences` (durable, in-txn);
/// 3. `events` + `event_json` rows;
/// 4. `event_edges` (prev) + `event_auth` (auth) + chain cover;
/// 5. forward-extremity replacement (tips not referenced by the batch);
/// 6. state groups + `current_state_events` + `current_state_delta_stream`
///    for state events (and `local_current_membership` /
///    `room_memberships` for `m.room.member`);
/// 7. `event_relations` + `threads` tips for relating events;
/// 8. `redactions` bookkeeping and the target's censoring for
///    `m.room.redaction`;
/// 9. `event_labels` rows for `content["org.matrix.labels"]` and
///    `room_retention` for `m.room.retention` state events
///    (Synapse `_update_metadata_tables_txn`);
/// 10. `room_depth.min_depth` per room (Synapse `_update_room_depths_txn`
///     → `_update_min_depth_for_room_txn`, which keeps the MINIMUM depth
///     seen).
///
/// Returns the stream ordering allocated to each input event, in input order.
pub async fn persist_events_txn(
    txn: &DatabaseTransaction,
    events_and_contexts: &[EventToPersist],
) -> Result<Vec<i64>, DbErr> {
    persist_events_txn_region(txn, events_and_contexts, None).await
}

/// Persist with a projection-region stamp. A clustered placement passes its
/// region so member events also enter the projection stream in this txn.
pub async fn persist_events_txn_region(
    txn: &DatabaseTransaction,
    events_and_contexts: &[EventToPersist],
    projection_region: Option<&str>,
) -> Result<Vec<i64>, DbErr> {
    if events_and_contexts.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Per-room lock, rooms sorted.
    let mut room_ids: Vec<String> = events_and_contexts
        .iter()
        .map(|e| e.event.room_id.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    room_ids.sort();
    lock_rooms_for_update(txn, &room_ids).await?;

    // 2. Stream ids, in batch order.
    let stream_orderings = crate::repo::events::allocate_stream_ids_txn(
        txn,
        EVENTS_STREAM_SEQ,
        events_and_contexts.len() as i64,
    )
    .await?;
    let stream_orderings: Vec<i64> = stream_orderings;
    if stream_orderings.len() != events_and_contexts.len() {
        return Err(DbErr::Custom(format!(
            "stream allocator returned {} ids for {} events",
            stream_orderings.len(),
            events_and_contexts.len()
        )));
    }

    let received_ts = crate::repo::auth::now_ms();

    // 3..8. One pass per event.
    for (item, stream_ordering) in events_and_contexts.iter().zip(&stream_orderings) {
        persist_one(txn, item, *stream_ordering, received_ts, projection_region).await?;
    }
    // Capture the soft set before release: released predecessors must still
    // be treated as soft while rebuilding extremities.
    let mut soft_before: std::collections::HashMap<String, HashSet<String>> =
        std::collections::HashMap::new();
    for room_id in &room_ids {
        let set = txn
            .query_all_raw(stmt(
                txn,
                "SELECT event_id FROM events WHERE room_id = ? AND soft_failed",
                vec![room_id.into()],
            ))
            .await?
            .into_iter()
            .filter_map(|row| row.try_get_by_index::<String>(0).ok())
            .collect();
        soft_before.insert(room_id.clone(), set);
    }
    // A valid event proves its soft-failed predecessors can be released.
    let mut released: Vec<String> = events_and_contexts
        .iter()
        .filter(|item| !item.soft_failed)
        .flat_map(|item| item.prev_events.iter().cloned())
        .collect();
    released.sort();
    released.dedup();
    for chunk in released.chunks(500) {
        let marks = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        txn.execute_raw(stmt(
            txn,
            &format!("UPDATE events SET soft_failed = FALSE WHERE event_id IN ({marks})"),
            chunk.iter().map(Value::from).collect(),
        ))
        .await?;
    }

    // Chain cover is calculated per room over the whole batch so links
    // between batched events resolve (Synapse batches the same way).
    for room_id in &room_ids {
        let inputs: Vec<crate::repo::rooms::ChainCoverInput> = events_and_contexts
            .iter()
            .filter(|e| e.event.room_id == *room_id)
            .map(|e| crate::repo::rooms::ChainCoverInput {
                event_id: e.event.event_id.clone(),
                event_type: e.event.event_type.clone(),
                state_key: e.event.state_key.clone().unwrap_or_default(),
                auth_event_ids: e.auth_events.clone(),
            })
            .collect();
        let links =
            crate::repo::rooms::calculate_chain_cover_index_for_events(txn, room_id, &inputs)
                .await?;
        crate::repo::rooms::persist_chain_cover_index(txn, &links).await?;
    }

    // Forward extremities per room: keep existing tips the batch did not
    // consume, drop tips the batch references as prev, add batch events that
    // nothing else in the batch references (Synapse
    // `_calculate_new_forward_extremities`).
    for room_id in &room_ids {
        let existing: HashSet<String> =
            crate::repo::rooms::get_forward_extremities_for_room(txn, room_id)
                .await?
                .into_iter()
                .collect();
        let batch_ids: HashSet<String> = events_and_contexts
            .iter()
            .filter(|e| e.event.room_id == *room_id)
            .map(|e| e.event.event_id.clone())
            .collect();
        // A room is on the state-DAG path when its events carry the field.
        let state_dag = events_and_contexts
            .iter()
            .any(|e| e.event.room_id == *room_id && e.prev_state_events.is_some());
        // State events are always tips in a state DAG (MSC4242 soft failure);
        // elsewhere every soft event stays off the tips.
        let mut state_ids: HashSet<String> = events_and_contexts
            .iter()
            .filter(|e| e.event.room_id == *room_id && e.event.state_key.is_some())
            .map(|e| e.event.event_id.clone())
            .collect();
        if state_dag {
            state_ids.extend(
                txn.query_all_raw(stmt(
                    txn,
                    "SELECT event_id FROM events WHERE room_id = ? AND state_key IS NOT NULL",
                    vec![room_id.into()],
                ))
                .await?
                .into_iter()
                .filter_map(|row| row.try_get_by_index::<String>(0).ok()),
            );
        }
        let holds_tip = |item: &EventToPersist| {
            if item.soft_failed {
                state_dag && item.event.state_key.is_some()
            } else {
                true
            }
        };
        // A soft-failed event is not a tip and does not consume one; its
        // predecessors stay current until a valid successor arrives.
        let soft_ids = soft_before.get(room_id).cloned().unwrap_or_default();
        let is_soft_tip = |id: &String| soft_ids.contains(id) && !state_ids.contains(id);
        let mut referenced: HashSet<String> = HashSet::new();
        for item in events_and_contexts
            .iter()
            .filter(|e| e.event.room_id == *room_id && holds_tip(e))
        {
            for prev in &item.prev_events {
                referenced.insert(prev.clone());
            }
        }
        // A released soft chain replaced its pre-soft ancestors: walk past
        // every soft event and drop the first non-soft boundary too.
        let mut superseded: HashSet<String> = HashSet::new();
        let mut stack: Vec<String> = referenced
            .iter()
            .filter(|prev| is_soft_tip(prev))
            .cloned()
            .collect();
        while let Some(id) = stack.pop() {
            if !superseded.insert(id.clone()) {
                continue;
            }
            let prevs: Vec<String> = txn
                .query_all_raw(stmt(
                    txn,
                    "SELECT prev_event_id FROM event_edges WHERE event_id = ?",
                    vec![id.into()],
                ))
                .await?
                .into_iter()
                .filter_map(|row| row.try_get_by_index::<String>(0).ok())
                .collect();
            for prev in prevs {
                if is_soft_tip(&prev) {
                    stack.push(prev);
                } else {
                    superseded.insert(prev);
                }
            }
        }
        let mut new_tips: HashSet<String> = existing
            .into_iter()
            .filter(|id| {
                !batch_ids.contains(id)
                    && !referenced.contains(id)
                    && !is_soft_tip(id)
                    && !superseded.contains(id)
            })
            .collect();
        for item in events_and_contexts
            .iter()
            .filter(|e| e.event.room_id == *room_id)
        {
            let id = &item.event.event_id;
            if holds_tip(item) && !referenced.contains(id) && !is_soft_tip(id) {
                new_tips.insert(id.clone());
            }
        }
        update_forward_extremities(txn, room_id, &new_tips).await?;
    }

    // `room_depth.min_depth` per room (Synapse `_update_room_depths_txn` →
    // `_update_min_depth_for_room_txn`): the max depth of the batch's
    // non-outlier, non-rejected events, then kept only when it LOWERS the
    // stored minimum. Local persist always writes `outlier = false` and
    // `rejection_reason = NULL`, so every batched event counts.
    for room_id in &room_ids {
        let depth_update = events_and_contexts
            .iter()
            .filter(|e| e.event.room_id == *room_id)
            .map(|e| e.depth)
            .max()
            .unwrap_or(0);
        crate::repo::rooms::upsert_min_depth(txn, room_id, depth_update).await?;
    }

    Ok(stream_orderings)
}

/// Project one MSC4354 event into the sticky delivery index. The start is the
/// earlier of receipt and origin (future origin timestamps cannot extend it).
async fn store_sticky(
    txn: &DatabaseTransaction,
    item: &EventToPersist,
    stream_ordering: i64,
    received_ts: i64,
) -> Result<(), DbErr> {
    let Some(duration) = item.sticky_duration_ms else {
        return Ok(());
    };
    let start = received_ts.min(item.event.origin_server_ts);
    let expires = start.saturating_add(i64::from(duration.min(3_600_000)));
    txn.execute_raw(stmt(
        txn,
        "INSERT INTO sticky_events (event_id, room_id, stream_ordering, start_ts, expires_ts) \
         VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (event_id) DO UPDATE SET stream_ordering = excluded.stream_ordering, \
         start_ts = excluded.start_ts, expires_ts = excluded.expires_ts",
        vec![
            Value::from(item.event.event_id.as_str()),
            Value::from(item.event.room_id.as_str()),
            Value::from(stream_ordering),
            Value::from(start),
            Value::from(expires),
        ],
    ))
    .await?;
    Ok(())
}

async fn persist_one(
    txn: &DatabaseTransaction,
    item: &EventToPersist,
    stream_ordering: i64,
    received_ts: i64,
    projection_region: Option<&str>,
) -> Result<(), DbErr> {
    let event = &item.event;
    let is_state = event.state_key.is_some();
    let contains_url = event.content.get("url").is_some();

    // events row (Synapse `_store_event_row`).
    let sql = "INSERT INTO events \
         (topological_ordering, event_id, type, room_id, outlier, depth, \
          origin_server_ts, received_ts, sender, contains_url, instance_name, \
          stream_ordering, state_key, rejection_reason, soft_failed) \
         VALUES (?, ?, ?, ?, false, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)";
    txn.execute_raw(stmt(
        txn,
        sql,
        vec![
            Value::from(item.depth),
            Value::from(event.event_id.as_str()),
            Value::from(event.event_type.as_str()),
            Value::from(event.room_id.as_str()),
            Value::from(item.depth),
            Value::from(event.origin_server_ts),
            Value::from(received_ts),
            Value::from(event.sender.as_str()),
            Value::from(contains_url),
            Value::from(crate::repo::devices::DEFAULT_WRITER_INSTANCE),
            Value::from(stream_ordering),
            event
                .state_key
                .as_deref()
                .map_or_else(|| Value::from(None::<String>), Value::from),
            Value::from(item.soft_failed),
        ],
    ))
    .await?;
    store_sticky(txn, item, stream_ordering, received_ts).await?;

    // event_json row: the exact PDU body the hash covered. A state event
    // that replaces an existing `(type, state_key)` entry names the previous
    // event under `unsigned.replaces_state`. `unsigned` is not part of the
    // signed PDU (signatures ignore it), and the read side exposes the field
    // to clients.
    let replaces_state = match &event.state_key {
        Some(state_key) => {
            crate::repo::state::get_current_state_event_id(
                txn,
                &event.room_id,
                &event.event_type,
                state_key,
            )
            .await?
        }
        None => None,
    };
    let json = match replaces_state {
        Some(previous) => {
            let mut body = item.pdu_json.clone();
            let object = body.as_object_mut().ok_or_else(|| {
                DbErr::Custom(format!("pdu_json for {} is not an object", event.event_id))
            })?;
            let unsigned = object
                .entry("unsigned")
                .or_insert_with(|| serde_json::Value::Object(Default::default()));
            if let Some(unsigned) = unsigned.as_object_mut() {
                unsigned.insert(
                    "replaces_state".to_owned(),
                    serde_json::Value::String(previous.to_string()),
                );
            }
            serde_json::to_string(&body)
        }
        None => serde_json::to_string(&item.pdu_json),
    }
    .map_err(|e| {
        DbErr::Custom(format!(
            "pdu_json for {} does not encode: {e}",
            event.event_id
        ))
    })?;
    event_json::Entity::insert(event_json::ActiveModel {
        event_id: Set(event.event_id.clone()),
        room_id: Set(event.room_id.clone()),
        internal_metadata: Set("{}".to_owned()),
        json: Set(json),
        format_version: Set(Some(2)),
    })
    .exec(txn)
    .await?;

    // DAG edges from the prev events.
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

    // MSC4242 state-DAG edges. The event JSON also carries
    // `prev_state_events`; this table is the walkable form.
    if let Some(prev_state) = &item.prev_state_events {
        let state_edges: Vec<(String, String, String)> = prev_state
            .iter()
            .map(|prev| (event.event_id.clone(), event.room_id.clone(), prev.clone()))
            .collect();
        crate::repo::rooms::insert_event_prev_state(txn, &state_edges).await?;
        // A state event supersedes the extremities it names; a non-state
        // event leaves the state DAG where it is.
        if is_state {
            crate::repo::rooms::update_state_extremities(
                txn,
                &event.room_id,
                prev_state,
                Some(&event.event_id),
            )
            .await?;
        }
    }

    // Auth edges.
    let auth_edges: Vec<(String, String, String)> = item
        .auth_events
        .iter()
        .map(|auth| (event.event_id.clone(), event.room_id.clone(), auth.clone()))
        .collect();
    crate::repo::rooms::insert_event_auth_edges(txn, &auth_edges).await?;

    // State: new group for state events, map others onto the before-group.
    if is_state {
        let mut delta: shitpost_core::types::StateMap<ruma::OwnedEventId> = Default::default();
        if let Some(state_key) = &event.state_key {
            let key = (event.event_type.clone(), state_key.clone());
            if let Ok(event_id) = event.event_id.parse::<ruma::OwnedEventId>() {
                delta.insert(key, event_id);
            }
        }
        let full: shitpost_core::types::StateMap<ruma::OwnedEventId> = item
            .context
            .state_before
            .iter()
            .filter_map(|((ty, key), id)| {
                id.parse::<ruma::OwnedEventId>()
                    .ok()
                    .map(|id| ((ty.clone(), key.clone()), id))
            })
            .chain(delta.iter().map(|(k, v)| (k.clone(), v.clone())))
            .collect();
        crate::repo::state::store_state_group(
            txn,
            &event.event_id,
            &event.room_id,
            item.context.state_group,
            Some(delta),
            Some(full),
        )
        .await?;
    } else if let Some(group) = item.context.state_group {
        crate::repo::rooms::upsert_event_to_state_group(txn, &event.event_id, group).await?;
    }

    // Current-state rewrite for state events (and membership bookkeeping).
    if let Some(state_key) = &event.state_key {
        let key = (event.event_type.clone(), state_key.clone());
        let mut to_insert: shitpost_core::types::StateMap<ruma::OwnedEventId> = Default::default();
        if let Ok(event_id) = event.event_id.parse::<ruma::OwnedEventId>() {
            to_insert.insert(key, event_id);
        }
        crate::repo::state::update_current_state(
            txn,
            &event.room_id,
            to_insert,
            Default::default(),
        )
        .await?;

        if event.event_type == "m.room.member" {
            let membership = event
                .content
                .get("membership")
                .and_then(|v| v.as_str())
                .unwrap_or("leave");
            let display_name = event
                .content
                .get("displayname")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            let avatar_url = event
                .content
                .get("avatar_url")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            crate::repo::rooms::store_room_memberships_txn(
                txn,
                &[crate::repo::rooms::RoomMembershipRow {
                    event_id: event.event_id.clone(),
                    user_id: state_key.clone(),
                    sender: event.sender.clone(),
                    room_id: event.room_id.clone(),
                    membership: membership.to_owned(),
                    display_name,
                    avatar_url,
                    event_stream_ordering: Some(stream_ordering),
                }],
            )
            .await?;
            // Local-only server: every member is local (no federation).
            crate::repo::rooms::upsert_local_current_membership(
                txn,
                &event.room_id,
                state_key,
                &event.event_id,
                membership,
                Some(stream_ordering),
            )
            .await?;
            if let Some(region) = projection_region {
                let json = serde_json::to_string(&item.pdu_json)
                    .map_err(|error| DbErr::Json(error.to_string()))?;
                crate::repo::membership_projection::record(
                    txn,
                    &event.event_id,
                    &event.room_id,
                    state_key,
                    membership,
                    stream_ordering,
                    &json,
                    region,
                )
                .await?;
            }
        }
    }

    // Relations: `event_relations` + `threads` tip (Synapse
    // `_handle_event_relations`).
    if let Some((relates_to, rel_type, aggregation_key)) = relation_fields(&event.content) {
        event_relations::Entity::insert(event_relations::ActiveModel {
            event_id: Set(event.event_id.clone()),
            relates_to_id: Set(relates_to.clone()),
            relation_type: Set(rel_type.clone()),
            aggregation_key: Set(aggregation_key.clone()),
        })
        .exec(txn)
        .await?;
        if rel_type == "m.thread" {
            crate::repo::threads::upsert_thread_on_thread_relation(
                txn,
                &event.room_id,
                &relates_to,
                &event.event_id,
                item.depth,
                stream_ordering,
            )
            .await?;
        }
    }

    // Redactions: record the target and censor it in the same transaction
    // (Synapse `_handle_redact` + `EventRedactBehaviour.redact`).
    if event.event_type == "m.room.redaction"
        && let Some(redacts) = item
            .redacts
            .as_deref()
            .or_else(|| event.content.get("redacts").and_then(|v| v.as_str()))
    {
        apply_redaction(txn, &event.event_id, redacts, event, received_ts).await?;
    }

    // Labels (Synapse `_update_metadata_tables_txn` →
    // `insert_labels_for_event_txn`): one `event_labels` row per
    // `content["org.matrix.labels"]` entry, room + topological ordering
    // denormalized. `EventContentFields.LABELS` is `"org.matrix.labels"`.
    let labels: Vec<String> = event
        .content
        .get("org.matrix.labels")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    crate::repo::events::insert_labels_for_event_txn(
        txn,
        &event.event_id,
        &labels,
        &event.room_id,
        item.depth,
    )
    .await?;

    // Retention policy (Synapse `_store_retention_policy_for_room_txn`):
    // state `m.room.retention` only, and only when at least one lifetime is
    // present; a non-integer lifetime voids the event (Synapse's guard).
    if event.event_type == "m.room.retention" && is_state {
        let min = event.content.get("min_lifetime");
        let max = event.content.get("max_lifetime");
        let min_ok = min.is_none_or(|v| v.as_i64().is_some());
        let max_ok = max.is_none_or(|v| v.as_i64().is_some());
        if (min.is_some() || max.is_some()) && min_ok && max_ok {
            crate::repo::rooms::upsert_room_retention(
                txn,
                &event.room_id,
                &event.event_id,
                min.and_then(|v| v.as_i64()),
                max.and_then(|v| v.as_i64()),
            )
            .await?;
        }
    }

    Ok(())
}

/// Store one rejected event as an outlier and record why (Synapse
/// `_store_rejected_events_txn` + `mark_event_rejected_txn`). The row keeps
/// the event reachable for `/event` and auth-chain walks, but it contributes
/// neither current state nor forward extremities; the caller still surfaces
/// the original auth/signature failure and status.
pub async fn persist_rejected_event_txn(
    txn: &DatabaseTransaction,
    item: &EventToPersist,
    reason: &str,
) -> Result<(), DbErr> {
    let event = &item.event;
    let received_ts = crate::repo::auth::now_ms();
    let stream_ordering = crate::repo::events::allocate_stream_ids_txn(txn, EVENTS_STREAM_SEQ, 1)
        .await?
        .first()
        .copied()
        .unwrap_or(0);

    txn.execute_raw(stmt(
        txn,
        "INSERT INTO events \
         (topological_ordering, event_id, type, room_id, outlier, depth, \
          origin_server_ts, received_ts, sender, contains_url, instance_name, \
          stream_ordering, state_key, rejection_reason, soft_failed) \
         VALUES (?, ?, ?, ?, true, ?, ?, ?, ?, ?, ?, ?, ?, NULL, false)",
        vec![
            Value::from(item.depth),
            Value::from(event.event_id.as_str()),
            Value::from(event.event_type.as_str()),
            Value::from(event.room_id.as_str()),
            Value::from(item.depth),
            Value::from(event.origin_server_ts),
            Value::from(received_ts),
            Value::from(event.sender.as_str()),
            Value::from(event.content.get("url").is_some()),
            Value::from(crate::repo::devices::DEFAULT_WRITER_INSTANCE),
            Value::from(stream_ordering),
            event
                .state_key
                .as_deref()
                .map_or_else(|| Value::from(None::<String>), Value::from),
        ],
    ))
    .await?;
    store_sticky(txn, item, stream_ordering, received_ts).await?;

    let json = serde_json::to_string(&item.pdu_json)
        .map_err(|error| DbErr::Custom(format!("pdu_json: {error}")))?;
    event_json::Entity::insert(event_json::ActiveModel {
        event_id: Set(event.event_id.clone()),
        room_id: Set(event.room_id.clone()),
        internal_metadata: Set("{}".to_owned()),
        json: Set(json),
        format_version: Set(Some(2)),
    })
    .exec(txn)
    .await?;

    crate::repo::events::mark_event_rejected_txn(txn, &event.event_id, Some(reason)).await?;
    Ok(())
}

fn relation_fields(content: &serde_json::Value) -> Option<(String, String, Option<String>)> {
    let relates = content.get("m.relates_to")?;
    let relates_to = relates.get("event_id")?.as_str()?.to_owned();
    let rel_type = relates.get("rel_type")?.as_str()?.to_owned();
    let aggregation_key = relates
        .get("key")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    Some((relates_to, rel_type, aggregation_key))
}

/// Record `redactions(event_id, redacts, have_censored)` and rewrite the
/// target's `event_json.json` to its redacted form (Synapse
/// `_handle_redact_relations` + `prune_event_dict`).
async fn apply_redaction(
    txn: &DatabaseTransaction,
    redaction_event_id: &str,
    redacts: &str,
    redaction_event: &EventBase,
    received_ts: i64,
) -> Result<(), DbErr> {
    redactions::Entity::insert(redactions::ActiveModel {
        event_id: Set(redaction_event_id.to_owned()),
        redacts: Set(redacts.to_owned()),
        have_censored: Set(true),
        received_ts: Set(Some(received_ts)),
    })
    .exec(txn)
    .await?;

    // Censor the target's stored JSON through the room-version redaction
    // algorithm; `redact` records `unsigned.redacted_because` itself.
    if let Some(row) = event_json::Entity::find_by_id(redacts.to_owned())
        .one(txn)
        .await?
        && let Ok(pdu) = serde_json::from_str::<serde_json::Value>(&row.json)
    {
        let redaction_stub = serde_json::json!({
            "event_id": redaction_event.event_id,
            "sender": redaction_event.sender,
            "origin_server_ts": redaction_event.origin_server_ts,
        });
        let room_version = crate::repo::rooms::get_room_version(txn, &redaction_event.room_id)
            .await?
            .unwrap_or_else(|| "10".to_owned());
        if let Some(censored) = redact_event_json(&pdu, &redaction_stub, &room_version) {
            event_json::Entity::update_many()
                .filter(event_json::Column::EventId.eq(redacts))
                .set(event_json::ActiveModel {
                    event_id: Set(redacts.to_owned()),
                    json: Set(censored),
                    ..Default::default()
                })
                .exec(txn)
                .await?;
        }
    }

    // Drop the target's relation rows and repair the thread tip (Synapse
    // `_handle_redact_relations`).
    if let Some(relation) = event_relations::Entity::find_by_id(redacts.to_owned())
        .one(txn)
        .await?
    {
        let thread_id = relation.relates_to_id.clone();
        let was_thread = relation.relation_type == "m.thread";
        event_relations::Entity::delete_by_id(redacts.to_owned())
            .exec(txn)
            .await?;
        if was_thread {
            let room_id = redaction_event.room_id.clone();
            crate::repo::threads::recompute_thread_latest_after_redact(txn, &room_id, &thread_id)
                .await?;
        }
    }

    Ok(())
}

/// Apply the room-version redaction algorithm to a PDU JSON body, returning
/// the serialised censored form. `redaction_stub` is the `unsigned.redacted_because`
/// payload (Synapse's `{event_id, sender, origin_server_ts}` shape).
pub fn redact_event_json(
    pdu: &serde_json::Value,
    redaction_stub: &serde_json::Value,
    room_version: &str,
) -> Option<String> {
    let canonical: ruma::canonical_json::CanonicalJsonObject =
        serde_json::from_value(pdu.clone()).ok()?;
    let stub: ruma::canonical_json::CanonicalJsonObject =
        serde_json::from_value(redaction_stub.clone()).ok()?;
    let redacted_because = ruma::canonical_json::RedactedBecause::from_json(stub);
    let rules = redaction_rules(room_version);
    let keep_state = pdu.get("prev_state_events").cloned();
    let mut censored =
        ruma::canonical_json::redact(canonical, &rules, Some(redacted_because)).ok()?;
    if let Some(keep) = keep_state
        && let Ok(keep) = serde_json::from_value::<ruma::canonical_json::CanonicalJsonValue>(keep)
    {
        censored.insert("prev_state_events".to_owned(), keep);
    }
    // MSC2716: the historical content keys survive redaction on every room
    // version: ruma's redaction rules strip them like any other content key.
    // That is `historical` on every event (including the `power_levels`
    // `historical` level) plus the insertion/batch references.
    if let Some(source) = pdu.get("content") {
        for key in [
            "historical",
            "next_batch_id",
            "batch_id",
            "insertion_event_reference",
        ] {
            let Some(value) = source.get(key) else {
                continue;
            };
            let Ok(value) =
                serde_json::from_value::<ruma::canonical_json::CanonicalJsonValue>(value.clone())
            else {
                continue;
            };
            let content = censored.entry("content".to_owned()).or_insert_with(|| {
                ruma::canonical_json::CanonicalJsonValue::Object(Default::default())
            });
            if let ruma::canonical_json::CanonicalJsonValue::Object(content) = content {
                content.insert(key.to_owned(), value);
            }
        }
    }
    serde_json::to_string(&censored).ok()
}

/// The redaction half of a room version's rule set.
pub fn redaction_rules(room_version: &str) -> ruma::room_version_rules::RedactionRules {
    use ruma::room_version_rules::RoomVersionRules as V;
    match room_version {
        "1" | "2" => V::V1.redaction,
        "3" => V::V3.redaction,
        "4" => V::V4.redaction,
        "5" => V::V5.redaction,
        "6" => V::V6.redaction,
        "7" => V::V7.redaction,
        "8" => V::V8.redaction,
        "9" => V::V9.redaction,
        "11" => V::V11.redaction,
        "12" | "org.matrix.msc4242" => V::V12.redaction,
        // 10 and anything unknown: the current stable rules.
        _ => V::V10.redaction,
    }
}

/// Apply a state delta for one room as part of a batched persist
/// (Synapse `_calculate_new_forward_extremities_and_state_delta`'s state half).
pub async fn store_state_deltas_for_batched(
    db: &DatabaseTransaction,
    events_and_context: &mut [(EventBase, UnpersistedEventContext)],
    room_id: &str,
    prev_group: i64,
) -> Result<Vec<(EventBase, UnpersistedEventContext)>, DbErr> {
    let _ = room_id;
    let mut out = Vec::with_capacity(events_and_context.len());
    for (event, context) in events_and_context.iter_mut() {
        if event.state_key.is_some() {
            let mut delta: shitpost_core::types::StateMap<ruma::OwnedEventId> = Default::default();
            if let (Some(state_key), Ok(event_id)) = (
                event.state_key.as_deref(),
                event.event_id.parse::<ruma::OwnedEventId>(),
            ) {
                delta.insert((event.event_type.clone(), state_key.to_owned()), event_id);
            }
            let group = crate::repo::state::store_state_group(
                db,
                &event.event_id,
                &event.room_id,
                Some(prev_group),
                Some(delta),
                None,
            )
            .await?;
            context.state_group = Some(group);
        } else {
            context.state_group = Some(prev_group);
        }
        out.push((event.clone(), context.clone()));
    }
    Ok(out)
}

/// Stage one event's push actions (Synapse
/// `event_push_actions_staging` insert).
pub async fn add_push_actions_to_staging<C: ConnectionTrait>(
    db: &C,
    event_id: &str,
    user_id_actions: &[(String, Vec<serde_json::Value>, bool)],
    count_as_unread: bool,
    thread_id: &str,
    inserted_ts: i64,
) -> Result<(), DbErr> {
    for (user_id, actions, user_count_as_unread) in user_id_actions {
        let actions_json = serde_json::to_string(actions)
            .map_err(|e| DbErr::Custom(format!("push actions: {e}")))?;
        // Synapse `add_push_actions_to_staging._gen_entry`
        // (storage/databases/main/event_push_actions.py:1176-1185):
        // `notif = 1 if "notify" in actions else 0` — the literal `"notify"`
        // action; `"dont_notify"` and a pure tweak list are not notifs.
        let notif = actions.iter().any(|a| a.as_str() == Some("notify"));
        // Synapse `_action_has_highlight` (same file:1957-1965): the first
        // dict action whose `set_tweak` is the string `"highlight"` decides,
        // via its `value` key (default true; `{"set_tweak": "highlight",
        // "value": false}` explicitly opts out).
        let highlight = actions
            .iter()
            .find_map(|a| {
                (a.get("set_tweak").and_then(serde_json::Value::as_str) == Some("highlight")).then(
                    || {
                        a.get("value")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(true)
                    },
                )
            })
            .unwrap_or(false);
        event_push_actions_staging::Entity::insert(event_push_actions_staging::ActiveModel {
            event_id: Set(event_id.to_owned()),
            user_id: Set(user_id.clone()),
            actions: Set(actions_json),
            thread_id: Set(thread_id.to_owned()),
            notif: Set(i16::from(notif)),
            highlight: Set(i16::from(highlight)),
            unread: Set(Some(i16::from(count_as_unread && *user_count_as_unread))),
            inserted_ts: Set(Some(inserted_ts)),
        })
        .exec(db)
        .await?;
    }
    Ok(())
}

/// Drop the staging rows for an event that will not be persisted
/// (Synapse's failure cleanup).
pub async fn remove_push_actions_from_staging<C: ConnectionTrait>(
    db: &C,
    event_id: &str,
) -> Result<(), DbErr> {
    event_push_actions_staging::Entity::delete_many()
        .filter(event_push_actions_staging::Column::EventId.eq(event_id))
        .exec(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Full-text search index (Synapse `SearchWorkerStore.store_search_entries_txn`)
// ---------------------------------------------------------------------------

/// One `event_search` row to persist (Synapse `SearchEntry`).
///
/// Synapse writes one row per `(event, key)`; this port's `event_search` has
/// `UNIQUE(event_id)` (`migrations/0500_events.sql`), so at most one row per
/// event holds the merged key list and the merged searchable text. The persist
/// path dispatches by event type exactly as Synapse's
/// `storage/databases/main/events.py:2884-2892` does, which is one key per
/// event in practice (`m.room.name` → `content.name`, `m.room.topic` →
/// `content.topic`, `m.room.message` → `content.body`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchEntry {
    pub event_id: String,
    pub room_id: String,
    pub sender: String,
    /// Indexed field name(s), comma-joined when an event carries more than one.
    pub key: String,
    /// Searchable text: lowercased alphanumeric tokens, space-joined.
    pub value: String,
    pub stream_ordering: i64,
    pub origin_server_ts: i64,
}

/// Synapse `store_event_search_txn`'s key selection
/// (`storage/databases/main/events.py:2884-2892` + `3352-3373`): only
/// `m.room.name` / `m.room.topic` / `m.room.message` are indexed, and only when
/// the matching content key is a string. Returns `None` when nothing is
/// searchable.
///
/// For `m.room.topic` the indexed text is the plain-text extraction
/// (`m.topic.m.text` body, `topic` fallback) — Synapse
/// `storage/databases/main/events.py:3352-3359` `_store_room_topic_txn` gates
/// on `isinstance(content.get("topic"), str)` but stores
/// `get_plain_text_topic_from_event_content(content) or ""`, matching the
/// `room_stats_state.topic` column (`handlers/stats.py:306`) via the shared
/// [`crate::repo::events::plain_text_topic`].
pub fn search_entry_for_event(
    event_id: &str,
    room_id: &str,
    sender: &str,
    event_type: &str,
    content: &serde_json::Value,
    stream_ordering: i64,
    origin_server_ts: i64,
) -> Option<SearchEntry> {
    let (key, text) = match event_type {
        "m.room.name" => ("content.name", content.get("name")?.as_str()?.to_owned()),
        // Synapse `storage/databases/main/events.py:3352-3359`
        // `_store_room_topic_txn`: the gate is
        // `isinstance(event.content.get("topic"), str)` and the indexed value is
        // `get_plain_text_topic_from_event_content(event.content) or ""`. The
        // shared extractor returns `None` for exactly that gate's complement
        // (absent / non-string `topic`), so `?` reproduces both halves: no row
        // when the gate fails, the `m.topic.m.text` body (else the `topic`
        // fallback) otherwise. Never the raw `m.topic` blob.
        "m.room.topic" => (
            "content.topic",
            crate::repo::events::plain_text_topic(content)?,
        ),
        "m.room.message" => ("content.body", content.get("body")?.as_str()?.to_owned()),
        _ => return None,
    };
    Some(SearchEntry {
        event_id: event_id.to_owned(),
        room_id: room_id.to_owned(),
        sender: sender.to_owned(),
        key: key.to_owned(),
        value: crate::repo::events::searchable_value_for_index(&text),
        stream_ordering,
        origin_server_ts,
    })
}

/// Synapse `SearchWorkerStore.store_search_entries_txn`: insert the rows in the
/// caller's transaction, right after `event_json`. The portable `event_search`
/// is a plain table with `UNIQUE(event_id)`, so a re-persist of the same event
/// refreshes its row rather than duplicating it (`ON CONFLICT DO UPDATE`).
pub async fn store_search_entries_txn(
    txn: &DatabaseTransaction,
    entries: &[SearchEntry],
) -> Result<(), DbErr> {
    use sea_orm::sea_query::OnConflict;
    use sea_orm::{EntityTrait, Set};

    for entry in entries {
        crate::entity::event_search::Entity::insert(crate::entity::event_search::ActiveModel {
            event_id: Set(entry.event_id.clone()),
            room_id: Set(Some(entry.room_id.clone())),
            sender: Set(Some(entry.sender.clone())),
            key: Set(Some(entry.key.clone())),
            value: Set(Some(entry.value.clone())),
            origin_server_ts: Set(Some(entry.origin_server_ts)),
            stream_ordering: Set(Some(entry.stream_ordering)),
        })
        .on_conflict(
            OnConflict::column(crate::entity::event_search::Column::EventId)
                .update_columns([
                    crate::entity::event_search::Column::RoomId,
                    crate::entity::event_search::Column::Key,
                    crate::entity::event_search::Column::Value,
                    crate::entity::event_search::Column::OriginServerTs,
                    crate::entity::event_search::Column::StreamOrdering,
                ])
                .to_owned(),
        )
        .exec(txn)
        .await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests: SQLite in-memory coverage of the multi-domain write composition.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! Round-trip coverage of the persist write set against in-memory SQLite
    //! running the real migration DDL (0400 rooms, 0500 events, 0600 state,
    //! 0700 streams, 1300 push, 1700 threads). The Synapse source each
    //! assertion settles is cited beside it.

    use super::*;
    use crate::repo::{events as events_repo, rooms as rooms_repo, state as state_repo};
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};
    use serde_json::json;
    use shitpost_core::types::StateMap;
    use std::time::Instant;

    /// Strip `--` line comments and split on `;` (same helper as the other
    /// domain suites).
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

    /// In-memory SQLite (one connection so every statement shares the same
    /// scratch database) with the real DDL for every table the persist write
    /// set touches.
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for file in [
            include_str!("../migrations/0400_rooms.sql"),
            include_str!("../migrations/0500_events.sql"),
            include_str!("../migrations/2400_event_soft_failed.sql"),
            include_str!("../migrations/0600_state.sql"),
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1900_membership_projection.sql"),
            include_str!("../migrations/1300_push.sql"),
            include_str!("../migrations/1700_threads.sql"),
            include_str!("../migrations/3000_state_dags.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    async fn one_i64(db: &impl ConnectionTrait, sql: &str) -> i64 {
        let row = db
            .query_one_raw(stmt(db, sql, Vec::new()))
            .await
            .expect("query")
            .expect("row");
        row.try_get_by_index(0).expect("column")
    }

    async fn one_str(db: &impl ConnectionTrait, sql: &str) -> String {
        let row = db
            .query_one_raw(stmt(db, sql, Vec::new()))
            .await
            .expect("query")
            .expect("row");
        row.try_get_by_index(0).expect("column")
    }

    /// Fixture `events` row (tips and prev-event targets need one for
    /// `stream_ordering_to_exterm`'s max-stream-order derivation).
    async fn insert_event_row(db: &DatabaseConnection, event_id: &str, room_id: &str, stream: i64) {
        let sql = format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, depth, stream_ordering) \
             VALUES ({stream}, '{event_id}', 'm.room.message', '{room_id}', {stream}, {stream})"
        );
        db.execute_unprepared(&sql).await.expect("events row");
    }

    fn event_base(
        event_id: &str,
        room_id: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: serde_json::Value,
    ) -> EventBase {
        EventBase {
            event_id: event_id.to_owned(),
            room_id: room_id.to_owned(),
            sender: "@alice:test".to_owned(),
            event_type: event_type.to_owned(),
            state_key: state_key.map(str::to_owned),
            content,
            origin_server_ts: 1_700_000_000_000,
        }
    }

    fn fresh_context() -> UnpersistedEventContext {
        UnpersistedEventContext {
            state_group: None,
            state_before: StateMap::new(),
            app_service_requests: Vec::new(),
        }
    }

    fn to_persist(event: EventBase, depth: i64) -> EventToPersist {
        let pdu_json = json!({
            "event_id": event.event_id,
            "room_id": event.room_id,
            "sender": event.sender,
            "type": event.event_type,
            "origin_server_ts": event.origin_server_ts,
            "content": event.content,
        });
        EventToPersist {
            event,
            context: fresh_context(),
            prev_events: Vec::new(),
            auth_events: Vec::new(),
            prev_state_events: None,
            depth,
            redacts: None,
            sticky_duration_ms: None,
            pdu_json,
            soft_failed: false,
        }
    }

    fn state_dag_item(event: EventBase, prev_state: Vec<String>, depth: i64) -> EventToPersist {
        let mut item = to_persist(event, depth);
        item.prev_state_events = Some(prev_state);
        item
    }

    /// MSC4242: state events move the state DAG, messages do not; a
    /// soft-failed state event stays a tip while a soft-failed message does
    /// not.
    #[tokio::test]
    async fn state_dag_extremities_follow_state_events_only() {
        let db = test_db().await;
        // One connection: commit between batches so the reads below do not
        // queue behind the transaction.
        let txn = db.begin().await.unwrap();
        persist_events_txn(
            &txn,
            &[state_dag_item(
                event_base("$create", "!r:test", "m.room.create", Some(""), json!({})),
                Vec::new(),
                1,
            )],
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        let txn = db.begin().await.unwrap();
        persist_events_txn(
            &txn,
            &[state_dag_item(
                event_base("$topic", "!r:test", "m.room.topic", Some(""), json!({})),
                vec!["$create".to_owned()],
                2,
            )],
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        let state_tips = rooms_repo::get_state_forward_extremities_for_room(&db, "!r:test")
            .await
            .unwrap();
        assert_eq!(state_tips, vec!["$topic".to_owned()]);
        assert!(
            rooms_repo::get_prev_state_events_for_event(&db, "$topic")
                .await
                .unwrap()
                .contains(&"$create".to_owned())
        );

        // A soft-failed message names the state tip but does not move it.
        let mut msg = state_dag_item(
            event_base("$msg", "!r:test", "m.room.message", None, json!({})),
            vec!["$topic".to_owned()],
            3,
        );
        msg.soft_failed = true;
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, &[msg]).await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            rooms_repo::get_state_forward_extremities_for_room(&db, "!r:test")
                .await
                .unwrap(),
            vec!["$topic".to_owned()]
        );
        let forward = rooms_repo::get_forward_extremities_for_room(&db, "!r:test")
            .await
            .unwrap();
        assert!(!forward.contains(&"$msg".to_owned()));

        // A soft-failed state event supersedes the tip and stays one.
        let mut soft_state = state_dag_item(
            event_base("$name", "!r:test", "m.room.name", Some(""), json!({})),
            vec!["$topic".to_owned()],
            4,
        );
        soft_state.soft_failed = true;
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, &[soft_state]).await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            rooms_repo::get_state_forward_extremities_for_room(&db, "!r:test")
                .await
                .unwrap(),
            vec!["$name".to_owned()]
        );
        assert!(
            rooms_repo::get_forward_extremities_for_room(&db, "!r:test")
                .await
                .unwrap()
                .contains(&"$name".to_owned())
        );
    }

    #[tokio::test]
    async fn forward_extremity_update_replaces_the_room_tips() {
        // Synapse `_update_forward_extremities_txn` (events.py:2464-2493):
        // DELETE every tip of the room, INSERT the new set, and record
        // `stream_ordering_to_exterm` at the batch's max stream ordering.
        let db = test_db().await;
        insert_event_row(&db, "$t1", "!r:test", 1).await;
        insert_event_row(&db, "$t2", "!r:test", 2).await;
        insert_event_row(&db, "$t3", "!r:test", 5).await;

        let txn = db.begin().await.unwrap();
        let tips: HashSet<String> = ["$t1", "$t2"].iter().map(|s| (*s).to_owned()).collect();
        update_forward_extremities(&txn, "!r:test", &tips)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let now = rooms_repo::get_forward_extremities_for_room(&db, "!r:test")
            .await
            .unwrap();
        assert_eq!(now, vec!["$t1".to_owned(), "$t2".to_owned()]);
        // Both tips recorded at the batch's MAX(stream_ordering) = 2.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM stream_ordering_to_exterm \
                 WHERE room_id = '!r:test' AND stream_ordering = 2 AND event_id IN ('$t1', '$t2')"
            )
            .await,
            2
        );

        // Replacing with one new tip drops exactly the old rows.
        let txn = db.begin().await.unwrap();
        let tips: HashSet<String> = ["$t3".to_owned()].into_iter().collect();
        update_forward_extremities(&txn, "!r:test", &tips)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let now = rooms_repo::get_forward_extremities_for_room(&db, "!r:test")
            .await
            .unwrap();
        assert_eq!(now, vec!["$t3".to_owned()]);
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_forward_extremities \
                 WHERE room_id = '!r:test' AND event_id IN ('$t1', '$t2')"
            )
            .await,
            0,
            "replaced tips must not survive"
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM stream_ordering_to_exterm \
                 WHERE room_id = '!r:test' AND stream_ordering = 5 AND event_id = '$t3'"
            )
            .await,
            1
        );

        // Replacing a two-tip set with a subset removes exactly the dropped
        // tip's row (the delete half of the same DELETE+INSERT).
        let txn = db.begin().await.unwrap();
        let tips: HashSet<String> = ["$t1", "$t3"].iter().map(|s| (*s).to_owned()).collect();
        update_forward_extremities(&txn, "!r:test", &tips)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let txn = db.begin().await.unwrap();
        let tips: HashSet<String> = ["$t3".to_owned()].into_iter().collect();
        update_forward_extremities(&txn, "!r:test", &tips)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let now = rooms_repo::get_forward_extremities_for_room(&db, "!r:test")
            .await
            .unwrap();
        assert_eq!(now, vec!["$t3".to_owned()]);
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_forward_extremities WHERE event_id = '$t1'"
            )
            .await,
            0,
            "exactly the dropped tip's row must be gone"
        );
    }

    #[tokio::test]
    async fn forward_extremity_delete_removes_only_the_named_room() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        let tips_a: HashSet<String> = ["$a1", "$a2"].iter().map(|s| (*s).to_owned()).collect();
        let tips_b: HashSet<String> = ["$b1".to_owned()].into_iter().collect();
        update_forward_extremities(&txn, "!a:test", &tips_a)
            .await
            .unwrap();
        update_forward_extremities(&txn, "!b:test", &tips_b)
            .await
            .unwrap();
        // Room purge helper: drops the room's tips, returns rows removed.
        let removed = delete_forward_extremities_for_room(&txn, "!a:test")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(removed, 2);
        assert!(
            rooms_repo::get_forward_extremities_for_room(&db, "!a:test")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            rooms_repo::get_forward_extremities_for_room(&db, "!b:test")
                .await
                .unwrap(),
            vec!["$b1".to_owned()],
            "the other room's tips must be untouched"
        );
    }

    #[tokio::test]
    async fn event_auth_edges_form_a_chain_and_reinsert_is_idempotent() {
        // Synapse `_persist_event_auth_chain_txn` (events.py:1216-1244) writes
        // one `event_auth` row per (event, auth event); the unique
        // `(event_id, auth_id)` constraint plus `ON CONFLICT DO NOTHING` is the
        // duplicate backstop.
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        let edges = [
            ("$e1".to_owned(), "!r:test".to_owned(), "$a1".to_owned()),
            ("$e2".to_owned(), "!r:test".to_owned(), "$e1".to_owned()),
        ];
        insert_event_auth_edges(&txn, &edges).await.unwrap();

        // The exact edge set of the simple chain e2 -> e1 -> a1.
        assert_eq!(
            rooms_repo::get_auth_event_ids_for_event(&txn, "$e2")
                .await
                .unwrap(),
            vec!["$e1".to_owned()]
        );
        assert_eq!(
            rooms_repo::get_auth_event_ids_for_event(&txn, "$e1")
                .await
                .unwrap(),
            vec!["$a1".to_owned()]
        );

        // Re-inserting the same edges is a no-op, not an error.
        insert_event_auth_edges(&txn, &edges).await.unwrap();
        insert_event_auth_edges(&txn, &edges).await.unwrap();
        assert_eq!(one_i64(&txn, "SELECT COUNT(*) FROM event_auth").await, 2);
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn persist_batch_replaces_the_forward_extremities_it_consumes() {
        // Synapse `_calculate_new_extremities`
        // (storage/controllers/persist_events.py, result = latest ∪ batch
        // minus the batch's prev_events): consumed tips disappear, untouched
        // tips stay, batch events that nothing references become tips.
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();
        // Fixture stream orderings sit above the fresh allocator's range so
        // they cannot collide with the ids `persist_events_txn` hands out.
        insert_event_row(&db, "$old", "!r:test", 100).await;
        insert_event_row(&db, "$keep", "!r:test", 101).await;
        let txn = db.begin().await.unwrap();
        let tips: HashSet<String> = ["$old", "$keep"].iter().map(|s| (*s).to_owned()).collect();
        update_forward_extremities(&txn, "!r:test", &tips)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let mut item = to_persist(
            event_base(
                "$new",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "hi"}),
            ),
            3,
        );
        item.prev_events = vec!["$old".to_owned()];
        item.auth_events = vec!["$keep".to_owned()];

        let txn = db.begin().await.unwrap();
        let orderings = persist_events_txn(&txn, std::slice::from_ref(&item))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(orderings.len(), 1);
        // The batch's prev event is consumed; the untouched tip survives.
        let now = rooms_repo::get_forward_extremities_for_room(&db, "!r:test")
            .await
            .unwrap();
        assert_eq!(now, vec!["$keep".to_owned(), "$new".to_owned()]);
        // prev edge recorded verbatim.
        assert_eq!(
            rooms_repo::get_prev_events_for_event(&db, "$new")
                .await
                .unwrap(),
            vec!["$old".to_owned()]
        );
        // The allocated stream ordering is the one stored on the events row.
        assert_eq!(
            one_i64(
                &db,
                "SELECT stream_ordering FROM events WHERE event_id = '$new'"
            )
            .await,
            orderings[0]
        );
        // events + event_json rows appear for the batch event.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_json WHERE event_id = '$new'"
            )
            .await,
            1
        );
    }

    #[tokio::test]
    async fn persist_state_event_writes_state_and_current_state_rows() {
        // Synapse `_persist_events_and_state_updates_txn` (events.py:290+)
        // step 6: state groups + `current_state_events` +
        // `current_state_delta_stream` for state events.
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let item = to_persist(
            event_base(
                "$name",
                "!r:test",
                "m.room.name",
                Some(""),
                json!({"name": "Banana"}),
            ),
            4,
        );
        let txn = db.begin().await.unwrap();
        let orderings = persist_events_txn(&txn, std::slice::from_ref(&item))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(
            one_i64(
                &db,
                "SELECT stream_ordering FROM events WHERE event_id = '$name'"
            )
            .await,
            orderings[0]
        );
        // The stored body is the exact hashed body.
        let body = events_repo::get_event_json(&db, "$name")
            .await
            .unwrap()
            .unwrap();
        assert!(body.contains("Banana"), "stored json: {body}");

        // Current-state rewrite: exactly one row for the touched key.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM current_state_events WHERE room_id = '!r:test'"
            )
            .await,
            1
        );
        let current = state_repo::get_current_state_event_id(&db, "!r:test", "m.room.name", "")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.to_string(), "$name");

        // Delta-stream row: this event, no predecessor.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM current_state_delta_stream \
                 WHERE room_id = '!r:test' AND type = 'm.room.name' AND event_id = '$name'"
            )
            .await,
            1
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM current_state_delta_stream \
                 WHERE room_id = '!r:test' AND prev_event_id IS NOT NULL"
            )
            .await,
            0
        );

        // State group + delta row + the event -> group mapping.
        let group = one_i64(
            &db,
            "SELECT state_group FROM event_to_state_groups WHERE event_id = '$name'",
        )
        .await;
        assert_eq!(
            one_i64(
                &db,
                &format!("SELECT COUNT(*) FROM state_groups WHERE id = {group}")
            )
            .await,
            1
        );
        assert_eq!(
            one_i64(
                &db,
                &format!(
                    "SELECT COUNT(*) FROM state_groups_state \
                     WHERE state_group = {group} AND type = 'm.room.name' AND event_id = '$name'"
                )
            )
            .await,
            1
        );

        // Rows that must NOT appear for a plain state event.
        assert_eq!(one_i64(&db, "SELECT COUNT(*) FROM redactions").await, 0);
        assert_eq!(
            one_i64(&db, "SELECT COUNT(*) FROM event_relations").await,
            0
        );
        assert_eq!(one_i64(&db, "SELECT COUNT(*) FROM threads").await, 0);
        assert_eq!(
            one_i64(&db, "SELECT COUNT(*) FROM room_memberships").await,
            0
        );
        assert_eq!(
            one_i64(&db, "SELECT COUNT(*) FROM local_current_membership").await,
            0
        );
    }

    #[tokio::test]
    async fn state_replacement_records_the_replaced_event_in_unsigned() {
        // `unsigned.replaces_state` names the state entry a replacing state
        // event superseded. It is unsigned (not part of the PDU hash) and
        // lives in `event_json.unsigned`, which the read side exposes.
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let first = to_persist(
            event_base(
                "$topic1",
                "!r:test",
                "m.room.topic",
                Some(""),
                json!({"topic": "one"}),
            ),
            1,
        );
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, std::slice::from_ref(&first))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let second = to_persist(
            event_base(
                "$topic2",
                "!r:test",
                "m.room.topic",
                Some(""),
                json!({"topic": "two"}),
            ),
            2,
        );
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, std::slice::from_ref(&second))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let stored = events_repo::get_event_json(&db, "$topic2")
            .await
            .unwrap()
            .unwrap();
        let stored: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(stored["unsigned"]["replaces_state"], "$topic1");

        // The first state event replaced nothing, so it carries no field.
        let first_body = events_repo::get_event_json(&db, "$topic1")
            .await
            .unwrap()
            .unwrap();
        let first_body: serde_json::Value = serde_json::from_str(&first_body).unwrap();
        assert!(first_body.get("unsigned").is_none());
    }

    #[tokio::test]
    async fn rejected_outlier_keeps_its_reason() {
        // Synapse `_store_rejected_events_txn`: a refused event is still
        // stored as an outlier, with the auth/signature reason recorded.
        let db = test_db().await;
        let item = to_persist(
            event_base(
                "$bad",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "x"}),
            ),
            3,
        );
        let txn = db.begin().await.unwrap();
        persist_rejected_event_txn(&txn, &item, "auth rules failed")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(
            one_str(
                &db,
                "SELECT rejection_reason FROM events WHERE event_id = '$bad'"
            )
            .await,
            "auth rules failed"
        );
        assert_eq!(
            one_i64(&db, "SELECT outlier FROM events WHERE event_id = '$bad'").await,
            1
        );
        assert!(
            events_repo::get_event_json(&db, "$bad")
                .await
                .unwrap()
                .is_some(),
            "the rejected body is kept"
        );
    }

    #[test]
    fn redaction_keeps_historical_content_keys_on_every_room_version() {
        // MSC2716: `content.historical` and the insertion/batch references
        // survive redaction regardless of the room version, unlike ordinary
        // message content.
        let stub = json!({"event_id": "$red", "sender": "@a:test", "origin_server_ts": 1});
        for version in [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12",
        ] {
            let pdu = json!({
                "event_id": "$hist",
                "room_id": "!r:test",
                "sender": "@a:test",
                "type": "m.room.insertion",
                "origin_server_ts": 1,
                "content": {
                    "msgtype": "m.text",
                    "body": "old",
                    "historical": true,
                    "next_batch_id": "next",
                    "batch_id": "batch",
                    "insertion_event_reference": "$insert"
                },
            });
            let censored = redact_event_json(&pdu, &stub, version).expect("redact");
            let censored: serde_json::Value = serde_json::from_str(&censored).unwrap();
            assert_eq!(
                censored["content"]["historical"], true,
                "version {version} must keep content.historical"
            );
            assert_eq!(censored["content"]["next_batch_id"], json!("next"));
            assert_eq!(censored["content"]["batch_id"], json!("batch"));
            assert_eq!(
                censored["content"]["insertion_event_reference"],
                json!("$insert")
            );
            assert!(
                censored["content"].get("body").is_none(),
                "version {version} still prunes ordinary content"
            );

            // The `historical` power level is the same content key on the
            // power-levels event.
            let pdu = json!({
                "event_id": "$pl",
                "room_id": "!r:test",
                "sender": "@a:test",
                "type": "m.room.power_levels",
                "state_key": "",
                "origin_server_ts": 1,
                "content": {"historical": 100, "users": {"@a:test": 100}, "events": {"x": 0}},
            });
            let censored = redact_event_json(&pdu, &stub, version).expect("redact");
            let censored: serde_json::Value = serde_json::from_str(&censored).unwrap();
            assert_eq!(
                censored["content"]["historical"], 100,
                "version {version} must keep power_levels.historical"
            );
        }
    }

    #[tokio::test]
    async fn persist_membership_event_writes_membership_rows() {
        // Synapse `_store_room_members_txn` + `_update_current_state_txn`'s
        // local-membership upsert: `room_memberships` (historical) and
        // `local_current_membership` (current) both carry the membership
        // value from the event content.
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let item = to_persist(
            event_base(
                "$join",
                "!r:test",
                "m.room.member",
                Some("@alice:test"),
                json!({
                    "membership": "join",
                    "displayname": "Alice",
                    "avatar_url": "mxc://test/abc",
                }),
            ),
            5,
        );
        let txn = db.begin().await.unwrap();
        let orderings = persist_events_txn(&txn, std::slice::from_ref(&item))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Current-state row for the (type, state_key) key. (The `membership`
        // column's value is a state-domain question — see gaps_remaining.)
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM current_state_events \
                 WHERE room_id = '!r:test' AND type = 'm.room.member' \
                   AND state_key = '@alice:test' AND event_id = '$join'"
            )
            .await,
            1
        );

        // Historical membership row with the content's membership value.
        let memberships = rooms_repo::get_memberships_for_event_ids(&db, &["$join".to_owned()])
            .await
            .unwrap();
        assert_eq!(
            memberships.get("$join"),
            Some(&("@alice:test".to_owned(), "join".to_owned()))
        );

        // Current local membership row, with the allocated stream ordering.
        assert_eq!(
            one_str(
                &db,
                "SELECT membership FROM local_current_membership \
                 WHERE room_id = '!r:test' AND user_id = '@alice:test'"
            )
            .await,
            "join"
        );
        assert_eq!(
            one_str(
                &db,
                "SELECT event_id FROM local_current_membership \
                 WHERE room_id = '!r:test' AND user_id = '@alice:test'"
            )
            .await,
            "$join"
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT event_stream_ordering FROM local_current_membership \
                 WHERE room_id = '!r:test' AND user_id = '@alice:test'"
            )
            .await,
            orderings[0]
        );

        // Rows that must NOT appear for a membership event.
        assert_eq!(one_i64(&db, "SELECT COUNT(*) FROM redactions").await, 0);
        assert_eq!(
            one_i64(&db, "SELECT COUNT(*) FROM event_relations").await,
            0
        );
        assert_eq!(one_i64(&db, "SELECT COUNT(*) FROM threads").await, 0);
    }

    #[tokio::test]
    async fn persist_relation_event_writes_relation_and_thread_tip_rows() {
        // Synapse `_handle_event_relations` (events.py:3205-3260): one
        // `event_relations` row per relating event, and for `m.thread` a
        // `threads` tip upsert keyed on (room_id, thread_id = parent).
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let root = to_persist(
            event_base(
                "$root",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "root"}),
            ),
            1,
        );
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, std::slice::from_ref(&root))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let mut reply = to_persist(
            event_base(
                "$reply",
                "!r:test",
                "m.room.message",
                None,
                json!({
                    "body": "reply",
                    "m.relates_to": {"event_id": "$root", "rel_type": "m.thread"},
                }),
            ),
            2,
        );
        reply.prev_events = vec!["$root".to_owned()];
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, std::slice::from_ref(&reply))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Relation row for the reply; the root must not get one.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_relations \
                 WHERE event_id = '$reply' AND relates_to_id = '$root' AND relation_type = 'm.thread'"
            )
            .await,
            1
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_relations WHERE event_id = '$root'"
            )
            .await,
            0
        );

        // Thread tip row: thread_id is the root, tip is the reply.
        let tip = crate::repo::threads::get_thread(&db, "!r:test", "$root")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tip.latest_event_id, "$reply");
        assert_eq!(tip.topological_ordering, 2);
        assert_eq!(
            crate::repo::threads::count_threads(&db, "!r:test")
                .await
                .unwrap(),
            1
        );

        // A later reply advances the tip; the thread count does not move.
        let mut reply2 = to_persist(
            event_base(
                "$reply2",
                "!r:test",
                "m.room.message",
                None,
                json!({
                    "body": "reply2",
                    "m.relates_to": {"event_id": "$root", "rel_type": "m.thread"},
                }),
            ),
            3,
        );
        reply2.prev_events = vec!["$reply".to_owned()];
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, std::slice::from_ref(&reply2))
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let tip = crate::repo::threads::get_thread(&db, "!r:test", "$root")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tip.latest_event_id, "$reply2");

        // Rows that must NOT appear for relation events.
        assert_eq!(one_i64(&db, "SELECT COUNT(*) FROM redactions").await, 0);
    }

    #[tokio::test]
    async fn persist_redaction_censors_target_and_repairs_thread_tip() {
        // Synapse `_handle_redact` + `_handle_redact_relations`
        // (events.py:2875, 3262-3354): the `redactions` row records the target,
        // the target's `event_json` is replaced by its redacted form, its
        // `event_relations` row is dropped, and the thread tip is repaired
        // (or deleted when no replies remain).
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        // root <- r1 <- r2, both replies in the root's thread.
        let root = to_persist(
            event_base(
                "$root",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "root"}),
            ),
            1,
        );
        let mut r1 = to_persist(
            event_base(
                "$r1",
                "!r:test",
                "m.room.message",
                None,
                json!({
                    "body": "r1 body",
                    "m.relates_to": {"event_id": "$root", "rel_type": "m.thread"},
                }),
            ),
            2,
        );
        r1.prev_events = vec!["$root".to_owned()];
        let mut r2 = to_persist(
            event_base(
                "$r2",
                "!r:test",
                "m.room.message",
                None,
                json!({
                    "body": "r2 body",
                    "m.relates_to": {"event_id": "$root", "rel_type": "m.thread"},
                }),
            ),
            3,
        );
        r2.prev_events = vec!["$r1".to_owned()];
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, &[root, r1, r2]).await.unwrap();
        txn.commit().await.unwrap();

        // Redact the latest reply.
        let mut red = to_persist(
            event_base(
                "$red",
                "!r:test",
                "m.room.redaction",
                None,
                json!({"reason": "spam"}),
            ),
            4,
        );
        red.prev_events = vec!["$r2".to_owned()];
        red.redacts = Some("$r2".to_owned());
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, std::slice::from_ref(&red))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // The redactions row records the target (have_censored is set).
        assert_eq!(
            events_repo::get_redaction_for_event(&db, "$r2")
                .await
                .unwrap()
                .as_deref(),
            Some("$red")
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM redactions WHERE redacts = '$r2' AND have_censored"
            )
            .await,
            1
        );

        // The target's stored JSON is the redacted form: content gone, the
        // redaction recorded as `unsigned.redacted_because`.
        let censored = events_repo::get_event_json(&db, "$r2")
            .await
            .unwrap()
            .unwrap();
        assert!(
            !censored.contains("r2 body"),
            "content must be redacted: {censored}"
        );
        assert!(
            censored.contains("$red"),
            "unsigned.redacted_because must name the redaction: {censored}"
        );

        // The redacted reply's relation row is gone and the tip is repaired
        // back to the previous reply.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_relations WHERE event_id = '$r2'"
            )
            .await,
            0
        );
        let tip = crate::repo::threads::get_thread(&db, "!r:test", "$root")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tip.latest_event_id, "$r1");

        // Redacting the last remaining reply deletes the thread tip row.
        let mut red2 = to_persist(
            event_base(
                "$red2",
                "!r:test",
                "m.room.redaction",
                None,
                json!({"reason": "spam"}),
            ),
            5,
        );
        red2.prev_events = vec!["$red".to_owned()];
        red2.redacts = Some("$r1".to_owned());
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, std::slice::from_ref(&red2))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(
            events_repo::get_redaction_for_event(&db, "$r1")
                .await
                .unwrap()
                .as_deref(),
            Some("$red2")
        );
        assert!(
            crate::repo::threads::get_thread(&db, "!r:test", "$root")
                .await
                .unwrap()
                .is_none(),
            "no replies left: the thread tip row must be deleted"
        );
        assert_eq!(
            crate::repo::threads::count_threads(&db, "!r:test")
                .await
                .unwrap(),
            0
        );

        // Rows that must NOT appear: no stray relation rows anywhere, and the
        // redaction events themselves are not relations.
        assert_eq!(
            one_i64(&db, "SELECT COUNT(*) FROM event_relations").await,
            0
        );
        assert_eq!(one_i64(&db, "SELECT COUNT(*) FROM redactions").await, 2);
    }

    #[tokio::test]
    async fn room_lock_is_a_noop_read_on_sqlite_and_targets_a_real_row() {
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        // Two sequential transactions take the lock for the same room and
        // both succeed: SQLite's single-writer transactions already
        // serialise, so `lock_rooms_for_update` is a plain read there
        // (no `FOR UPDATE`).
        for _ in 0..2 {
            let txn = db.begin().await.unwrap();
            lock_rooms_for_update(&txn, &["!r:test".to_owned(), "!r:test".to_owned()])
                .await
                .unwrap();
            txn.commit().await.unwrap();
        }

        // The lock's `SELECT 1 FROM rooms WHERE room_id = ?` finds exactly one
        // row — the row a PostgreSQL/MySQL `... FOR UPDATE` would lock. (A
        // lock statement that matched no row would block nobody.)
        assert_eq!(
            one_i64(&db, "SELECT COUNT(*) FROM rooms WHERE room_id = '!r:test'").await,
            1
        );
        let row = db
            .query_one_raw(stmt(
                &db,
                "SELECT 1 FROM rooms WHERE room_id = '!r:test'",
                Vec::new(),
            ))
            .await
            .unwrap();
        assert!(row.is_some(), "the lock target row must exist");

        // A missing room is a zero-row read: the lock stays a no-op (zero-row
        // `FOR UPDATE` locks nothing on PostgreSQL/MySQL either).
        let txn = db.begin().await.unwrap();
        lock_rooms_for_update(&txn, &["!missing:test".to_owned()])
            .await
            .unwrap();
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn room_batches_run_in_sorted_room_id_order() {
        // The module contract (and deadlock avoidance on PostgreSQL/MySQL):
        // the batch's rooms are deduplicated and SORTED before
        // `lock_rooms_for_update` takes the per-room locks (persist.rs:146-
        // 154). The same sorted `room_ids` vector drives the per-room chain
        // cover loop, and `allocate_chain_ids` is `MAX(chain_id) + 1` per
        // call (rooms.rs), so the chain id each room's events receive is an
        // observable of the loop order even when the batch lists the rooms in
        // reverse: the sorted-first room gets the lower chain id.
        let db = test_db().await;
        for room in ["!a:test", "!z:test"] {
            rooms_repo::store_room(&db, room, "@alice:test", false, "10")
                .await
                .unwrap();
        }

        // Input order is the REVERSE of room_id order.
        let items = [
            to_persist(
                event_base(
                    "$name_z",
                    "!z:test",
                    "m.room.name",
                    Some(""),
                    json!({"name": "Z"}),
                ),
                1,
            ),
            to_persist(
                event_base(
                    "$name_a",
                    "!a:test",
                    "m.room.name",
                    Some(""),
                    json!({"name": "A"}),
                ),
                1,
            ),
        ];
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, &items).await.unwrap();
        txn.commit().await.unwrap();

        let chain_a = one_i64(
            &db,
            "SELECT chain_id FROM event_auth_chains WHERE event_id = '$name_a'",
        )
        .await;
        let chain_z = one_i64(
            &db,
            "SELECT chain_id FROM event_auth_chains WHERE event_id = '$name_z'",
        )
        .await;
        assert!(
            chain_a < chain_z,
            "rooms must be processed (and locked) in sorted room_id order: \
             !a:test got chain {chain_a}, !z:test got chain {chain_z}"
        );
    }

    #[tokio::test]
    async fn stream_ids_are_monotone_and_never_reused_across_committed_calls() {
        // Crash-safety property: stream ids are allocated from
        // `stream_sequences` INSIDE the persist transaction, so two committed
        // calls hand out disjoint, increasing ranges (never reused).
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let first = to_persist(
            event_base(
                "$s1",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "1"}),
            ),
            1,
        );
        let second = to_persist(
            event_base(
                "$s2",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "2"}),
            ),
            2,
        );
        let txn = db.begin().await.unwrap();
        let batch1 = persist_events_txn(&txn, &[first, second]).await.unwrap();
        txn.commit().await.unwrap();

        let third = to_persist(
            event_base(
                "$s3",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "3"}),
            ),
            3,
        );
        let txn = db.begin().await.unwrap();
        let batch2 = persist_events_txn(&txn, std::slice::from_ref(&third))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Monotone within a call, in input order.
        assert_eq!(batch1.len(), 2);
        assert!(batch1[0] < batch1[1], "ids must increase in input order");
        // Disjoint and increasing across committed calls: no reuse.
        assert!(
            batch1[1] < batch2[0],
            "committed calls must never reuse ids: {batch1:?} then {batch2:?}"
        );
        // The durable watermark covers everything handed out.
        assert_eq!(
            one_i64(
                &db,
                "SELECT last_id FROM stream_sequences WHERE stream_name = 'events_stream_seq'"
            )
            .await,
            batch2[0]
        );
    }

    #[tokio::test]
    async fn stream_id_crash_rollback_leaves_no_hole() {
        // A crashed persist call (rollback) gives its ids back: no event rows
        // survive, the durable watermark does not move, and the next
        // committed writer is handed exactly those ids — a crash can never
        // leave a hole that other writers have already passed.
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let c1 = to_persist(
            event_base(
                "$c1",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "c1"}),
            ),
            1,
        );
        let txn = db.begin().await.unwrap();
        let committed = persist_events_txn(&txn, std::slice::from_ref(&c1))
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Crashed call: allocates the next ids, persists rows, rolls back.
        let txn = db.begin().await.unwrap();
        let x1 = to_persist(
            event_base(
                "$x1",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "x1"}),
            ),
            2,
        );
        let x2 = to_persist(
            event_base(
                "$x2",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "x2"}),
            ),
            3,
        );
        let crashed = persist_events_txn(&txn, &[x1, x2]).await.unwrap();
        txn.rollback().await.unwrap();

        assert_eq!(crashed[0], committed[0] + 1);
        // Nothing from the crashed call exists...
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM events WHERE event_id IN ('$x1', '$x2')"
            )
            .await,
            0
        );
        // ...and the next committed call gets exactly those ids back: the
        // sequence never advanced past a committed writer.
        let c2 = to_persist(
            event_base(
                "$c2",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "c2"}),
            ),
            4,
        );
        let c3 = to_persist(
            event_base(
                "$c3",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "c3"}),
            ),
            5,
        );
        let txn = db.begin().await.unwrap();
        let next = persist_events_txn(&txn, &[c2, c3]).await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(next, crashed, "rollback must give the ids back (no hole)");
        assert!(committed[0] < next[0]);
    }

    #[tokio::test]
    async fn push_actions_staging_rows_appear_and_are_removed_per_event() {
        // Synapse `add_push_actions_to_staging` (event_push_actions.py:1155-
        // 1204): `notif = 1 if "notify" in actions else 0` (the literal
        // action — "dont_notify" is not a notif) and `is_highlight` from
        // `_action_has_highlight` (same file:1957-1965: the first dict action
        // whose `set_tweak` is `"highlight"` decides via its `value`, default
        // true). `remove_push_actions_from_staging` drops only the failed
        // event's rows (same file:1206-1222).
        let db = test_db().await;
        add_push_actions_to_staging(
            &db,
            "$ev",
            &[
                (
                    "@alice:test".to_owned(),
                    vec![json!("notify"), json!({"set_tweak": "highlight"})],
                    true,
                ),
                ("@bob:test".to_owned(), vec![json!("dont_notify")], true),
                (
                    "@carol:test".to_owned(),
                    vec![json!({"set_tweak": "highlight", "value": false})],
                    true,
                ),
                (
                    "@dan:test".to_owned(),
                    vec![json!({"set_tweak": "sound", "value": "default"})],
                    true,
                ),
            ],
            true,
            "$root",
            1_700_000_000_000,
        )
        .await
        .unwrap();

        assert_eq!(
            one_i64(
                &db,
                "SELECT notif FROM event_push_actions_staging \
                 WHERE event_id = '$ev' AND user_id = '@alice:test'"
            )
            .await,
            1
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT highlight FROM event_push_actions_staging \
                 WHERE event_id = '$ev' AND user_id = '@alice:test'"
            )
            .await,
            1
        );
        // "dont_notify" is not a notif.
        assert_eq!(
            one_i64(
                &db,
                "SELECT notif FROM event_push_actions_staging \
                 WHERE event_id = '$ev' AND user_id = '@bob:test'"
            )
            .await,
            0
        );
        // {"set_tweak": "highlight", "value": false} opts out of highlight.
        assert_eq!(
            one_i64(
                &db,
                "SELECT highlight FROM event_push_actions_staging \
                 WHERE event_id = '$ev' AND user_id = '@carol:test'"
            )
            .await,
            0
        );
        // A pure tweak list is neither.
        assert_eq!(
            one_i64(
                &db,
                "SELECT notif + highlight FROM event_push_actions_staging \
                 WHERE event_id = '$ev' AND user_id = '@dan:test'"
            )
            .await,
            0
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT unread FROM event_push_actions_staging \
                 WHERE event_id = '$ev' AND user_id = '@bob:test'"
            )
            .await,
            1
        );

        // Removal is per event: the other event's staging rows survive.
        add_push_actions_to_staging(
            &db,
            "$other",
            &[("@alice:test".to_owned(), vec![json!("notify")], true)],
            false,
            "$root",
            1,
        )
        .await
        .unwrap();
        remove_push_actions_from_staging(&db, "$ev").await.unwrap();
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_push_actions_staging WHERE event_id = '$ev'"
            )
            .await,
            0
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_push_actions_staging WHERE event_id = '$other'"
            )
            .await,
            1
        );
    }

    #[tokio::test]
    async fn search_entries_index_only_searchable_events_and_refresh() {
        // Synapse `store_event_search_txn` key selection
        // (storage/databases/main/events.py:2884-2892): only m.room.name /
        // m.room.topic / m.room.message with a string content key.
        let name = search_entry_for_event(
            "$e",
            "!r:test",
            "@a:test",
            "m.room.name",
            &json!({"name": "Hello World"}),
            3,
            9,
        )
        .expect("m.room.name with a name is searchable");
        assert_eq!(name.key, "content.name");
        assert_eq!(name.value, "hello world");
        // Wrong content key: nothing to index.
        assert!(
            search_entry_for_event(
                "$e",
                "!r:test",
                "@a:test",
                "m.room.topic",
                &json!({"name": "x"}),
                3,
                9,
            )
            .is_none()
        );
        // Not an indexed type.
        assert!(
            search_entry_for_event(
                "$e",
                "!r:test",
                "@a:test",
                "m.room.member",
                &json!({"membership": "join"}),
                3,
                9,
            )
            .is_none()
        );

        // Rows appear, and re-storing the same event refreshes rather than
        // duplicating (UNIQUE(event_id) + ON CONFLICT DO UPDATE).
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        store_search_entries_txn(&txn, std::slice::from_ref(&name))
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_search WHERE event_id = '$e'"
            )
            .await,
            1
        );

        let mut refreshed = name.clone();
        refreshed.value = "hello brave new world".to_owned();
        refreshed.stream_ordering = 4;
        let txn = db.begin().await.unwrap();
        store_search_entries_txn(&txn, &[name, refreshed])
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_search WHERE event_id = '$e'"
            )
            .await,
            1,
            "a re-persist must refresh the row, not duplicate it"
        );
        assert_eq!(
            one_str(&db, "SELECT value FROM event_search WHERE event_id = '$e'").await,
            "hello brave new world"
        );
    }

    /// Regression: Synapse `storage/databases/main/events.py:3352-3359`
    /// `_store_room_topic_txn` indexes
    /// `get_plain_text_topic_from_event_content(event.content) or ""`, **not**
    /// the raw `topic` key (same extraction as the `room_stats_state.topic`
    /// column at `handlers/stats.py:306`). The extractor is
    /// [`crate::repo::events::plain_text_topic`] (Synapse
    /// `util/events.py:get_plain_text_topic_from_event_content`).
    ///
    /// The wire key inside `m.topic` is `m.text` (DOT) — Synapse
    /// `util/events.py:56` `Field(None, alias="m.text")`.
    #[tokio::test]
    async fn search_entry_topic_indexes_plain_text_m_topic_body() {
        let content = json!({
            "topic": "Raw topic fallback",
            "m.topic": { "m.text": [ { "body": "The real topic" } ] },
        });
        let entry =
            search_entry_for_event("$t", "!r:test", "@a:test", "m.room.topic", &content, 3, 9)
                .expect("m.room.topic with a string topic is searchable");
        assert_eq!(entry.key, "content.topic");
        assert_eq!(
            entry.value, "the real topic",
            "event_search must index the m.topic.m.text body, not the raw topic fallback"
        );

        // The row that lands in `event_search` carries the same value.
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        store_search_entries_txn(&txn, std::slice::from_ref(&entry))
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            one_str(&db, "SELECT value FROM event_search WHERE event_id = '$t'").await,
            "the real topic"
        );

        // Without `m.topic` the plain `topic` key is the fallback
        // (Synapse `util/events.py` "Fallback to the plain-old `topic` field").
        let fallback = search_entry_for_event(
            "$t2",
            "!r:test",
            "@a:test",
            "m.room.topic",
            &json!({"topic": "Just the topic"}),
            3,
            9,
        )
        .expect("plain topic is searchable");
        assert_eq!(fallback.value, "just the topic");
    }

    #[tokio::test]
    async fn redact_event_json_strips_content_and_records_the_cause() {
        // Synapse `prune_event_dict` + `EventRedactBehaviour.redact`: the
        // redaction algorithm keeps the allowed keys only and records the
        // redaction as `unsigned.redacted_because`.
        let pdu = json!({
            "event_id": "$t",
            "type": "m.room.message",
            "room_id": "!r:test",
            "sender": "@a:test",
            "origin_server_ts": 1,
            "content": {"body": "secret"},
            "unsigned": {"age": 10},
        });
        let stub = json!({
            "event_id": "$red",
            "sender": "@a:test",
            "origin_server_ts": 2,
        });
        let censored = redact_event_json(&pdu, &stub, "10").expect("redact");
        assert!(!censored.contains("secret"), "censored: {censored}");
        assert!(censored.contains("$red"), "censored: {censored}");
        // Unknown room versions fall back to the current stable rules.
        assert!(redact_event_json(&pdu, &stub, "99").is_some());
    }

    #[tokio::test]
    async fn relation_fields_extracts_relates_to() {
        assert_eq!(
            relation_fields(&json!({
                "m.relates_to": {
                    "event_id": "$parent",
                    "rel_type": "m.annotation",
                    "key": "ok",
                },
            })),
            Some((
                "$parent".to_owned(),
                "m.annotation".to_owned(),
                Some("ok".to_owned())
            ))
        );
        // The aggregation key is optional (m.thread has none).
        assert_eq!(
            relation_fields(&json!({
                "m.relates_to": {"event_id": "$p", "rel_type": "m.thread"},
            })),
            Some(("$p".to_owned(), "m.thread".to_owned(), None))
        );
        assert_eq!(relation_fields(&json!({"body": "x"})), None);
        assert_eq!(
            relation_fields(&json!({"m.relates_to": {"event_id": "$p"}})),
            None
        );
    }

    #[tokio::test]
    async fn store_state_deltas_for_batched_assigns_state_groups() {
        // Synapse `_calculate_new_forward_extremities_and_state_delta`'s
        // state half: a state event gets a new group delta'd off the previous
        // one; a non-state event maps onto the before-group.
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let txn = db.begin().await.unwrap();
        let prev = state_repo::store_state_group(
            &txn,
            "$seed",
            "!r:test",
            None,
            None,
            Some(StateMap::new()),
        )
        .await
        .unwrap();
        let mut pairs = vec![
            (
                event_base(
                    "$msg",
                    "!r:test",
                    "m.room.message",
                    None,
                    json!({"body": "x"}),
                ),
                fresh_context(),
            ),
            (
                event_base(
                    "$topic",
                    "!r:test",
                    "m.room.topic",
                    Some(""),
                    json!({"topic": "T"}),
                ),
                fresh_context(),
            ),
        ];
        let out = store_state_deltas_for_batched(&txn, &mut pairs, "!r:test", prev)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // The non-state event maps onto the before-group...
        assert_eq!(out[0].1.state_group, Some(prev));
        // ...the state event gets a fresh group.
        let new_group = out[1].1.state_group.expect("state event group");
        assert_ne!(new_group, prev);
        // Only the state event's group is persisted by this helper (the
        // event -> group row for non-state events is `persist_one`'s
        // `upsert_event_to_state_group`): rows that must not appear here.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_to_state_groups WHERE event_id = '$msg'"
            )
            .await,
            0
        );
        assert_eq!(
            one_i64(
                &db,
                "SELECT state_group FROM event_to_state_groups WHERE event_id = '$topic'"
            )
            .await,
            new_group
        );
        assert_eq!(
            one_i64(
                &db,
                &format!(
                    "SELECT COUNT(*) FROM state_groups_state \
                     WHERE state_group = {new_group} AND type = 'm.room.topic' AND event_id = '$topic'"
                )
            )
            .await,
            1
        );
    }

    #[tokio::test]
    async fn persist_writes_labels_retention_and_min_depth() {
        // Synapse `_update_metadata_tables_txn` (events.py:2890-2912): labels
        // from `content["org.matrix.labels"]`, `room_retention` for
        // `m.room.retention` state events. Plus `_update_room_depths_txn` →
        // `_update_min_depth_for_room_txn` per room.
        let db = test_db().await;
        rooms_repo::store_room(&db, "!r:test", "@alice:test", false, "10")
            .await
            .unwrap();

        let labelled = to_persist(
            event_base(
                "$labelled",
                "!r:test",
                "m.room.message",
                None,
                json!({"body": "hi", "org.matrix.labels": ["pin", "work"]}),
            ),
            4,
        );
        let retention = to_persist(
            event_base(
                "$ret",
                "!r:test",
                "m.room.retention",
                Some(""),
                json!({"min_lifetime": 1000, "max_lifetime": 2000}),
            ),
            5,
        );
        let txn = db.begin().await.unwrap();
        persist_events_txn(&txn, &[labelled, retention])
            .await
            .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_labels WHERE event_id = '$labelled'"
            )
            .await,
            2
        );
        assert_eq!(
            events_repo::get_labels_for_event(&db, "$labelled")
                .await
                .unwrap(),
            vec!["pin".to_owned(), "work".to_owned()]
        );
        // No labels on the retention event: no rows.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM event_labels WHERE event_id = '$ret'"
            )
            .await,
            0
        );

        // Retention row + live policy through the current-state JOIN.
        assert_eq!(
            one_i64(
                &db,
                "SELECT COUNT(*) FROM room_retention WHERE room_id = '!r:test' AND event_id = '$ret'"
            )
            .await,
            1
        );
        let policy = rooms_repo::get_retention_policy_for_room(&db, "!r:test")
            .await
            .unwrap();
        assert_eq!(policy.min_lifetime, Some(1000));
        assert_eq!(policy.max_lifetime, Some(2000));

        // `room_depth.min_depth` recorded as the batch's max depth (kept as
        // the minimum by `upsert_min_depth`).
        assert_eq!(
            one_i64(
                &db,
                "SELECT min_depth FROM room_depth WHERE room_id = '!r:test'"
            )
            .await,
            5
        );
    }

    /// Index cost/benefit on the two hottest tables.
    ///
    /// SQLite, one connection, synthetic rows: not a benchmark harness, but enough
    /// to show the write price of every secondary index and the read win for the
    /// two queries that dominate `/sync` and `/notifications`. Run with
    /// `cargo test -p shitpost-data scale_bench -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "benchmark; run with --ignored --nocapture"]
    async fn scale_bench_index_cost_and_benefit() {
        const ROWS: i64 = 10_000;
        const READS: u32 = 200;

        /// The persistence DDL with every `CREATE ... INDEX` kept or dropped.
        async fn bench_db(with_indexes: bool) -> DatabaseConnection {
            let mut options = ConnectOptions::new("sqlite::memory:");
            options.max_connections(1).sqlx_logging(false);
            let db = Database::connect(options).await.expect("connect");
            for file in [
                include_str!("../migrations/0500_events.sql"),
                include_str!("../migrations/2400_event_soft_failed.sql"),
                include_str!("../migrations/1300_push.sql"),
            ] {
                for statement in split_sql(file) {
                    let head = statement.trim_start().to_ascii_uppercase();
                    if !with_indexes && head.starts_with("CREATE") && head.contains("INDEX") {
                        continue;
                    }
                    db.execute_unprepared(&statement).await.expect("migration");
                }
            }
            db
        }

        for with_indexes in [false, true] {
            let db = bench_db(with_indexes).await;
            let write = Instant::now();
            let txn = db.begin().await.expect("txn");
            for n in 0..ROWS {
                let room = n % 50;
                txn.execute_unprepared(&format!(
                    "INSERT INTO events (topological_ordering, event_id, type, room_id, \
                 origin_server_ts, received_ts, sender, contains_url, instance_name, \
                 stream_ordering) VALUES ({n}, '$e{n}', 'm.room.message', '!r{room}:t', \
                 {n}, {n}, '@u: t', false, 'main', {n})"
                ))
                .await
                .expect("event");
                txn.execute_unprepared(&format!(
                    "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
                 topological_ordering, stream_ordering, notif, highlight, unread) \
                 VALUES ('!r{room}:t', '$e{n}', '@u{n}:t', '[]', {n}, {n}, 0, 0, 0)"
                ))
                .await
                .expect("push");
            }
            txn.commit().await.expect("commit");
            let write = write.elapsed();

            let read = Instant::now();
            for n in 0..READS {
                let stream = i64::from(n) * (ROWS / i64::from(READS));
                let _ = db
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "SELECT event_id FROM events WHERE room_id = ? AND stream_ordering > ? \
                     ORDER BY stream_ordering LIMIT 50",
                        [format!("!r{}:t", n % 50).into(), stream.into()],
                    ))
                    .await
                    .expect("room page");
                let _ = db
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "SELECT COUNT(*) FROM event_push_actions WHERE user_id = ? \
                     AND stream_ordering > ?",
                        [format!("@u{}:t", n % 50).into(), stream.into()],
                    ))
                    .await
                    .expect("push count");
            }
            let read = read.elapsed();

            println!(
                "indexes={with_indexes}: {} inserts in {:?} ({:.1} µs/row), {} reads in {:?} ({:.1} µs/read)",
                ROWS,
                write,
                write.as_secs_f64() * 1e6 / ROWS as f64,
                READS * 2,
                read,
                read.as_secs_f64() * 1e6 / (f64::from(READS) * 2.0),
            );
        }
    }
}
