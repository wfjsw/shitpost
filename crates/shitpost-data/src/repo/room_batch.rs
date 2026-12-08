//! MSC2716 historical batch persistence.
//!
//! The `/batch_send` writer composes its own insert instead of going through
//! [`crate::repo::persist`]: historical batches need `outlier = true` for the
//! floating `state_events_at_start` chain, a decrementing `stream_ordering`
//! (the backfill sequence), no state resolution into current state for the
//! outliers, and the `historical` / `insertion_event_id` / `batch_event_id` /
//! `batch_id` columns from migration 2900. The batch's visible chain
//! (insertion, events, batch) is persisted normally otherwise, so `/messages`
//! and `/backfill` see it.
//!
//! The caller supplies the transaction and mints every PDU; persist writes the
//! bodies verbatim (what the reference hash covered is exactly what is
//! stored). Events are passed in **chronological** order and inserted in
//! reverse so the backfill stream ordering sorts them oldest-to-newest within
//! the batch's shared depth.

use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, Statement, Value};
use shitpost_core::types::{EventBase, StateMap};
use std::collections::HashSet;

use crate::repo::events::EVENTS_BACKFILL_STREAM_SEQ;

/// One historical event ready for the batch write.
#[derive(Clone, Debug)]
pub struct HistoricalEvent {
    pub event: EventBase,
    pub prev_events: Vec<String>,
    pub auth_events: Vec<String>,
    pub depth: i64,
    /// The PDU body stored in `event_json.json`.
    pub pdu_json: serde_json::Value,
    /// MSC4242 `prev_state_events`: the state DAG edges the event supersedes,
    /// `Some` only for state-DAG rooms' visible chain events.
    pub prev_state_events: Option<Vec<String>>,
    /// Full state map *after* this event (a state event includes itself).
    pub state_after: StateMap<String>,
    /// Floating state event: stored as an outlier and kept out of current
    /// state, forward extremities, and the visible timeline.
    pub outlier: bool,
    pub insertion_event_id: Option<String>,
    pub batch_event_id: Option<String>,
    pub batch_id: Option<String>,
}

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// The insertion event that carries `batch_id` as its `next_batch_id`, if any.
pub async fn insertion_event_for_batch_id(
    db: &impl ConnectionTrait,
    room_id: &str,
    batch_id: &str,
) -> Result<Option<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT event_id FROM events \
             WHERE room_id = ? AND type = 'm.room.insertion' AND batch_id = ? \
             ORDER BY stream_ordering DESC LIMIT 1",
            vec![room_id.into(), batch_id.into()],
        ))
        .await?;
    match rows.first() {
        Some(row) => Ok(Some(row.try_get_by_index(0)?)),
        None => Ok(None),
    }
}

/// Depth an event inserted just after `prev_event_id` must carry: the
/// successor's depth when one exists (so it sorts after `prev_event_id` but
/// before its successors at equal depth via the decremented stream ordering),
/// else the prev event's own depth (a historical forward extremity).
pub async fn inherited_depth(
    db: &impl ConnectionTrait,
    room_id: &str,
    prev_event_id: &str,
) -> Result<i64, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT depth FROM events WHERE event_id = ? AND room_id = ?",
            vec![prev_event_id.into(), room_id.into()],
        ))
        .await?;
    let Some(row) = rows.first() else {
        return Err(DbErr::RecordNotFound(format!(
            "event {prev_event_id} in room {room_id}"
        )));
    };
    let prev_depth: i64 = row.try_get_by_index(0)?;

    let successors = db
        .query_all_raw(stmt(
            db,
            "SELECT MIN(e.depth) FROM event_edges ed JOIN events e ON e.event_id = ed.event_id \
             WHERE ed.prev_event_id = ? AND ed.room_id = ?",
            vec![prev_event_id.into(), room_id.into()],
        ))
        .await?;
    let successor_depth: Option<i64> = successors
        .first()
        .map(|row| row.try_get_by_index(0))
        .transpose()?
        .flatten();
    Ok(successor_depth.unwrap_or(prev_depth))
}

/// Persist one historical batch atomically.
///
/// `events` is chronological. Outlier events are inserted with
/// `outlier = true` and skip current state and extremity handling; the
/// visible chain participates in extremities so later state resolution can
/// see it, but current state is applied in chronological order so the newest
/// batch event wins.
pub async fn persist_historical_events(
    txn: &DatabaseTransaction,
    events: &[HistoricalEvent],
) -> Result<(), DbErr> {
    let Some(first) = events.first() else {
        return Ok(());
    };
    let room_id = first.event.room_id.clone();

    // The per-room race lock, as the normal persist path takes it.
    let for_update = matches!(
        txn.get_database_backend(),
        DatabaseBackend::Postgres | DatabaseBackend::MySql
    );
    let sql = if for_update {
        "SELECT 1 FROM rooms WHERE room_id = ? FOR UPDATE"
    } else {
        "SELECT 1 FROM rooms WHERE room_id = ?"
    };
    txn.query_one_raw(stmt(txn, sql, vec![room_id.as_str().into()]))
        .await?;

    // Backfill stream ids: decrementing. Inserting newest-first hands the
    // oldest event the lowest id, so `(depth, stream_ordering)` orders the
    // batch chronologically.
    let stream_orderings = crate::repo::streams::allocate_ids(
        txn,
        EVENTS_BACKFILL_STREAM_SEQ,
        events.len() as i64,
        false,
    )
    .await?;
    let received_ts = crate::repo::auth::now_ms();

    // Insert rows newest-first.
    for (index, item) in events.iter().enumerate().rev() {
        let stream_ordering = stream_orderings[events.len() - 1 - index];
        let event = &item.event;
        txn.execute_raw(stmt(
            txn,
            "INSERT INTO events \
             (topological_ordering, event_id, type, room_id, outlier, depth, \
              origin_server_ts, received_ts, sender, contains_url, instance_name, \
              stream_ordering, state_key, rejection_reason, soft_failed, \
              historical, insertion_event_id, batch_event_id, batch_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, false, true, ?, ?, ?)",
            vec![
                Value::from(item.depth),
                Value::from(event.event_id.as_str()),
                Value::from(event.event_type.as_str()),
                Value::from(event.room_id.as_str()),
                Value::from(item.outlier),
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
                item.insertion_event_id
                    .as_deref()
                    .map_or_else(|| Value::from(None::<String>), Value::from),
                item.batch_event_id
                    .as_deref()
                    .map_or_else(|| Value::from(None::<String>), Value::from),
                item.batch_id
                    .as_deref()
                    .map_or_else(|| Value::from(None::<String>), Value::from),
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
                Value::from(event.event_id.as_str()),
                Value::from(event.room_id.as_str()),
                Value::from(json),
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

        // MSC4242 state-DAG edges. The event JSON also carries
        // `prev_state_events`; this table is the walkable form. Extremities
        // move below in chronological order.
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

        // Outliers have no state group (Synapse `EventContext.for_outlier`);
        // everyone else gets a full snapshot of the batch state after them.
        if !item.outlier {
            let full: StateMap<ruma::OwnedEventId> = item
                .state_after
                .iter()
                .filter_map(|((ty, key), id)| {
                    id.parse::<ruma::OwnedEventId>()
                        .ok()
                        .map(|id| ((ty.clone(), key.clone()), id))
                })
                .collect();
            if event.state_key.is_some() {
                crate::repo::state::store_state_group(
                    txn,
                    &event.event_id,
                    &event.room_id,
                    None,
                    None,
                    Some(full),
                )
                .await?;
            } else {
                // Non-state chain events share the full snapshot too, so
                // `/state` at an insertion or message resolves the batch state.
                crate::repo::state::store_state_group(
                    txn,
                    &event.event_id,
                    &event.room_id,
                    None,
                    None,
                    Some(full),
                )
                .await?;
            }
        }
    }

    // Chain cover over the whole chain (outliers included: they are auth
    // events for the batch and auth-chain queries must reach them).
    let inputs: Vec<crate::repo::rooms::ChainCoverInput> = events
        .iter()
        .map(|item| crate::repo::rooms::ChainCoverInput {
            event_id: item.event.event_id.clone(),
            event_type: item.event.event_type.clone(),
            state_key: item.event.state_key.clone().unwrap_or_default(),
            auth_event_ids: item.auth_events.clone(),
        })
        .collect();
    let links =
        crate::repo::rooms::calculate_chain_cover_index_for_events(txn, &room_id, &inputs).await?;
    crate::repo::rooms::persist_chain_cover_index(txn, &links).await?;

    // Current state / membership in chronological order for non-outliers.
    for item in events.iter().filter(|item| !item.outlier) {
        let event = &item.event;
        let Some(state_key) = &event.state_key else {
            continue;
        };
        let mut to_insert: StateMap<ruma::OwnedEventId> = StateMap::new();
        if let Ok(event_id) = event.event_id.parse::<ruma::OwnedEventId>() {
            to_insert.insert((event.event_type.clone(), state_key.clone()), event_id);
        }
        crate::repo::state::update_current_state(txn, &room_id, to_insert, StateMap::new()).await?;

        // MSC4242: a state event supersedes the state extremities it names.
        if let Some(prev_state) = &item.prev_state_events {
            crate::repo::rooms::update_state_extremities(
                txn,
                &room_id,
                prev_state,
                Some(&event.event_id),
            )
            .await?;
        }

        if event.event_type == "m.room.member" {
            let membership = event
                .content
                .get("membership")
                .and_then(|value| value.as_str())
                .unwrap_or("leave");
            let display_name = event
                .content
                .get("displayname")
                .and_then(|value| value.as_str())
                .map(str::to_owned);
            let avatar_url = event
                .content
                .get("avatar_url")
                .and_then(|value| value.as_str())
                .map(str::to_owned);
            crate::repo::rooms::store_room_memberships_txn(
                txn,
                &[crate::repo::rooms::RoomMembershipRow {
                    event_id: event.event_id.clone(),
                    user_id: state_key.clone(),
                    sender: event.sender.clone(),
                    room_id: room_id.clone(),
                    membership: membership.to_owned(),
                    display_name,
                    avatar_url,
                    event_stream_ordering: None,
                }],
            )
            .await?;
            crate::repo::rooms::upsert_local_current_membership(
                txn,
                &room_id,
                state_key,
                &event.event_id,
                membership,
                None,
            )
            .await?;
        }
    }

    // Forward extremities: only visible chain events participate. Existing
    // tips the batch did not consume stay; consumed tips go; unreferenced
    // chain events become tips (Synapse `_calculate_new_forward_extremities`).
    let existing: HashSet<String> =
        crate::repo::rooms::get_forward_extremities_for_room(txn, &room_id)
            .await?
            .into_iter()
            .collect();
    let batch_ids: HashSet<String> = events
        .iter()
        .filter(|item| !item.outlier)
        .map(|item| item.event.event_id.clone())
        .collect();
    let mut referenced: HashSet<String> = HashSet::new();
    for item in events.iter().filter(|item| !item.outlier) {
        referenced.extend(item.prev_events.iter().cloned());
    }
    let mut new_tips: HashSet<String> = existing
        .into_iter()
        .filter(|id| !batch_ids.contains(id) && !referenced.contains(id))
        .collect();
    for id in &batch_ids {
        if !referenced.contains(id) {
            new_tips.insert(id.clone());
        }
    }
    crate::repo::rooms::update_forward_extremities(txn, &room_id, &new_tips).await?;

    // The batch's shared depth is the room's new minimum (Synapse keeps the
    // MINIMUM depth seen).
    let max_depth = events
        .iter()
        .filter(|item| !item.outlier)
        .map(|item| item.depth)
        .max()
        .unwrap_or(0);
    crate::repo::rooms::upsert_min_depth(txn, &room_id, max_depth).await?;

    Ok(())
}

/// The depth an event's batch shares, and whether `prev_event_id` is a live
/// (non-outlier) timeline event of `room_id`.
pub async fn is_timeline_event(
    db: &impl ConnectionTrait,
    room_id: &str,
    event_id: &str,
) -> Result<bool, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT 1 FROM events WHERE event_id = ? AND room_id = ? AND NOT outlier \
             AND rejection_reason IS NULL",
            vec![event_id.into(), room_id.into()],
        ))
        .await?;
    Ok(!rows.is_empty())
}
