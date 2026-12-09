//! MSC2716 `POST /_matrix/client/v1/rooms/{roomId}/batch_send` — historical
//! batch import (Synapse `rest/client/room_batch.py` +
//! `handlers/room_batch.py`).
//!
//! Application-service only. A batch is grafted next to `?prev_event_id` as a
//! floating chain: an insertion event, the chronological events, and a batch
//! event. `state_events_at_start` floats beside it as outliers and auths the
//! batch; none of it resolves into current state. Every event carries
//! `historical: true`. See MSC2716 §"What does the batch send endpoint do
//! behind the scenes".
//!
//! Ordering: all events share the inherited depth; the backfill stream
//! sequence makes `(depth, stream_ordering)` sort the batch oldest-to-newest
//! inside its slot (`repo::room_batch`).
//!
//! Redaction retention: the three event types (`m.room.insertion`,
//! `m.room.batch`, `m.room.marker`) and the `historical` / `next_batch_id` /
//! `batch_id` / `insertion_event_reference` content keys are not covered by
//! ruma's `RedactionRules`, so redactions of MSC2716 events keep them only
//! through the `event_json` body; this module leaves a marker in the response
//! for clients that cache.
//!
//! MSC4242: the chain events name the state DAG's live extremities as their
//! `prev_state_events` (persisted to `event_prev_state`; a state event in the
//! batch supersedes the tips it names) instead of carrying `auth_events`.

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::Request as HttpRequest;
use ruma::events::TimelineEventType;
use ruma::room_version_rules::RoomVersionRules;
use serde_json::{Value, json};
use shitpost_core::types::{EventBase, Session, StateMap};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::repo::room_batch::HistoricalEvent;
use shitpost_data::sea_orm::{ConnectionTrait, TransactionTrait};

use crate::Ctx;
use crate::event_auth;
use crate::message;

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The last non-empty path segment before `batch_send`.
fn room_id_from_path(path: &str) -> Result<String> {
    let mut segments = path.trim_end_matches('/').rsplit('/');
    if segments.next() != Some("batch_send") {
        return Err(ApiError::unrecognized(format!(
            "path {path:?} is not batch_send"
        )));
    }
    segments
        .next()
        .map(percent_decode)
        .filter(|room_id| !room_id.is_empty())
        .ok_or_else(|| ApiError::unrecognized(format!("no room ID in path {path:?}")))
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| percent_decode(value))
    })
}

fn respond_json(value: &Value) -> Result<Response> {
    let body =
        serde_json::to_vec(value).map_err(|error| ApiError::internal_error(error.to_string()))?;
    http::Response::builder()
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|error| ApiError::internal_error(format!("response build: {error}")))
}

/// One `state_events_at_start` / `events` entry, validated.
struct NewEvent {
    event_type: String,
    sender: String,
    state_key: Option<String>,
    content: Value,
    origin_server_ts: i64,
}

fn parse_events(value: &Value, name: &str, require_state_key: bool) -> Result<Vec<NewEvent>> {
    let array = value
        .as_array()
        .ok_or_else(|| ApiError::bad_json(format!("{name} must be an array")))?;
    let mut out = Vec::with_capacity(array.len());
    for entry in array {
        let object = entry
            .as_object()
            .ok_or_else(|| ApiError::bad_json(format!("{name} entries must be objects")))?;
        let event_type = object
            .get("type")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ApiError::bad_json(format!("{name} entry is missing type")))?;
        let sender = object
            .get("sender")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ApiError::bad_json(format!("{name} entry is missing sender")))?;
        let content = object
            .get("content")
            .filter(|value| value.is_object())
            .ok_or_else(|| ApiError::bad_json(format!("{name} entry is missing content")))?;
        let origin_server_ts = object
            .get("origin_server_ts")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                ApiError::bad_json(format!("{name} entry is missing origin_server_ts"))
            })?;
        let state_key = object
            .get("state_key")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if require_state_key && state_key.is_none() {
            return Err(ApiError::bad_json(
                "state_events_at_start entries need a state_key",
            ));
        }
        out.push(NewEvent {
            event_type: event_type.to_owned(),
            sender: sender.to_owned(),
            state_key,
            content: content.clone(),
            origin_server_ts,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_pdu(
    room_id: &str,
    sender: &str,
    origin_server_ts: i64,
    depth: i64,
    prev_events: &[String],
    auth_events: &[String],
    prev_state_events: Option<&[String]>,
    event_type: &str,
    state_key: Option<&str>,
    content: &Value,
) -> Value {
    let mut pdu = serde_json::Map::new();
    pdu.insert("type".to_owned(), json!(event_type));
    pdu.insert("room_id".to_owned(), json!(room_id));
    pdu.insert("sender".to_owned(), json!(sender));
    pdu.insert("origin_server_ts".to_owned(), json!(origin_server_ts));
    pdu.insert("depth".to_owned(), json!(depth));
    pdu.insert(
        "prev_events".to_owned(),
        json!(prev_events.iter().map(|id| json!(id)).collect::<Vec<_>>()),
    );
    // MSC4242 replaces the on-wire auth set with the state DAG edges.
    if let Some(prev_state_events) = prev_state_events {
        pdu.insert(
            "prev_state_events".to_owned(),
            json!(
                prev_state_events
                    .iter()
                    .map(|id| json!(id))
                    .collect::<Vec<_>>()
            ),
        );
    } else {
        pdu.insert(
            "auth_events".to_owned(),
            json!(auth_events.iter().map(|id| json!(id)).collect::<Vec<_>>()),
        );
    }
    if let Some(state_key) = state_key {
        pdu.insert("state_key".to_owned(), json!(state_key));
    }
    pdu.insert("content".to_owned(), content.clone());
    Value::Object(pdu)
}

/// Build, auth-check, and prepare one historical event.
///
/// `state` is the auth state at this point (base state plus earlier batch
/// state events); the event is added to it by the caller when it is a state
/// event, so later events in the batch can auth against it.
#[allow(clippy::too_many_arguments)]
async fn prepare(
    ctx: &Ctx,
    rules: &RoomVersionRules,
    room_id: &str,
    depth: i64,
    spec: NewEvent,
    prev_events: Vec<String>,
    prev_state_events: Option<Vec<String>>,
    state: &StateMap<String>,
    outlier: bool,
    room_version: &str,
    room_creator: Option<&str>,
) -> Result<HistoricalEvent> {
    let sender: ruma::OwnedUserId = spec
        .sender
        .parse()
        .map_err(|error| ApiError::invalid_param(format!("invalid sender: {error}")))?;
    let mut content = spec.content;
    if let Some(object) = content.as_object_mut() {
        object.insert("historical".to_owned(), json!(true));
    } else {
        return Err(ApiError::bad_json("event content must be an object"));
    }
    let raw_content = serde_json::value::to_raw_value(&content)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    let auth_events = event_auth::compute_auth_events(
        rules,
        &TimelineEventType::from(spec.event_type.clone()),
        &sender,
        spec.state_key.as_deref(),
        &raw_content,
        state,
    )?;
    let pdu_json = build_pdu(
        room_id,
        sender.as_str(),
        spec.origin_server_ts,
        depth,
        &prev_events,
        &auth_events,
        prev_state_events.as_deref(),
        &spec.event_type,
        spec.state_key.as_deref(),
        &content,
    );
    let event_id = format!("${}", message::reference_hash_for_pdu(&pdu_json, rules)?);

    let event = EventBase {
        event_id,
        room_id: room_id.to_owned(),
        sender: sender.to_string(),
        event_type: spec.event_type,
        state_key: spec.state_key,
        content,
        origin_server_ts: spec.origin_server_ts,
    };

    // Only the batch state auths the batch (MSC2716 §"state_events_at_start");
    // pass exactly the auth set ruma's state-independent rules expect.
    let auth_state = event_auth::filter_auth_state(rules, &event, state)?;
    let legacy_creator_meta = room_version != "org.matrix.msc2716v3"
        && event_auth::is_historical_event_type(&event.event_type)
        && Some(event.sender.as_str()) == room_creator;
    if legacy_creator_meta {
        // `check_auth_rules_for_event` also enforces the newer historical
        // power level for the three MSC2716 type names. Older room versions
        // instead authorize creator-sent meta events as ordinary custom
        // non-state events. No type-specific rules distinguish insertion and
        // batch from m.room.message in those versions.
        let mut ordinary = event.clone();
        ordinary.event_type = "m.room.message".to_owned();
        event_auth::check_auth_rules_for_event(ctx, &ordinary, &auth_state, &prev_events, None)
            .await?;
    } else {
        event_auth::check_auth_rules_for_event(ctx, &event, &auth_state, &prev_events, None)
            .await?;
    }

    let mut state_after = state.clone();
    if let Some(state_key) = &event.state_key {
        state_after.insert(
            (event.event_type.clone(), state_key.clone()),
            event.event_id.clone(),
        );
    }

    Ok(HistoricalEvent {
        event,
        prev_events,
        auth_events,
        depth,
        pdu_json,
        prev_state_events,
        state_after,
        outlier,
        insertion_event_id: None,
        batch_event_id: None,
        batch_id: None,
    })
}

/// Authorize one synthetic insertion/batch event. MSC2716's dedicated room
/// version uses the `historical` power level. In older room versions the
/// events also have their historical meaning when sent by the room creator;
/// accepting that case is what lets an AS import into an existing room which
/// predates the new power-level field.
async fn check_meta_event_auth(
    ctx: &Ctx,
    event: &EventBase,
    state: &StateMap<String>,
    rules: &RoomVersionRules,
    room_version: &str,
    room_creator: Option<&str>,
) -> Result<()> {
    if room_version != "org.matrix.msc2716v3" && Some(event.sender.as_str()) == room_creator {
        return Ok(());
    }
    event_auth::check_historical_power_level(ctx, event, state, rules).await
}

fn next_batch_id() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        // Fall back to the clock; uniqueness is only per insertion point.
        let now = shitpost_data::repo::auth::now_ms();
        return format!("{now:x}");
    }
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    bytes
        .iter()
        .map(|byte| ALPHABET[*byte as usize % ALPHABET.len()] as char)
        .collect()
}

/// Replay the stored response of a batch already imported under `batch_id`.
///
/// A `PUT` retry carries the same `?batch_id=`; the batch's rows are read
/// back in their chronological (depth, stream ordering) order and split into
/// the response fields, so nothing is minted twice.
async fn replay_batch(ctx: &Ctx, room_id: &str, batch_id: &str) -> Result<Option<Value>> {
    let query = |sql: &str, values: Vec<shitpost_data::sea_orm::Value>| {
        shitpost_data::repo::sql_stmt(ctx.database.get_database_backend(), sql, values)
    };
    let rows = ctx
        .database
        .query_all_raw(query(
            "SELECT event_id, type, outlier FROM events WHERE room_id = ? AND batch_id = ? \
             ORDER BY depth, stream_ordering",
            vec![room_id.into(), batch_id.into()],
        ))
        .await
        .map_err(db)?;
    let mut state_event_ids = Vec::new();
    let mut event_ids = Vec::new();
    let mut insertions = Vec::new();
    let mut batch_event_id = None;
    for row in &rows {
        let event_id: String = row.try_get_by_index(0).map_err(db)?;
        let event_type: String = row.try_get_by_index(1).map_err(db)?;
        let outlier: bool = row.try_get_by_index(2).map_err(db)?;
        match event_type.as_str() {
            "m.room.insertion" => insertions.push(event_id),
            "m.room.batch" => batch_event_id = Some(event_id),
            _ if outlier => state_event_ids.push(event_id),
            _ => event_ids.push(event_id),
        }
    }
    let (Some(insertion_event_id), Some(batch_event_id)) = (insertions.pop(), batch_event_id)
    else {
        return Ok(None);
    };

    // The floating insertion event carries the next connection id.
    let json_rows = ctx
        .database
        .query_all_raw(query(
            "SELECT json FROM event_json WHERE event_id = ?",
            vec![insertion_event_id.as_str().into()],
        ))
        .await
        .map_err(db)?;
    let Some(row) = json_rows.first() else {
        return Err(ApiError::internal_error(
            "stored batch has no insertion event",
        ));
    };
    let json: String = row.try_get_by_index(0).map_err(db)?;
    let next_batch_id = serde_json::from_str::<Value>(&json)
        .ok()
        .and_then(|json| {
            json.get("content")
                .and_then(|content| content.get("next_batch_id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .ok_or_else(|| ApiError::internal_error("stored batch has no next_batch_id"))?;

    // The first batch's base insertion is the one with a prev-event edge.
    let base_insertion_event_id = ctx
        .database
        .query_all_raw(query(
            "SELECT event_id FROM event_edges WHERE room_id = ? \
             AND event_id IN (SELECT event_id FROM events WHERE room_id = ? AND batch_id = ? \
                              AND type = 'm.room.insertion')",
            vec![room_id.into(), room_id.into(), batch_id.into()],
        ))
        .await
        .map_err(db)?
        .first()
        .map(|row| row.try_get_by_index::<String>(0).map_err(db))
        .transpose()?;

    let mut response = serde_json::Map::new();
    response.insert("state_event_ids".to_owned(), json!(state_event_ids));
    response.insert("event_ids".to_owned(), json!(event_ids));
    response.insert("next_batch_id".to_owned(), json!(next_batch_id));
    response.insert("insertion_event_id".to_owned(), json!(insertion_event_id));
    response.insert("batch_event_id".to_owned(), json!(batch_event_id));
    if let Some(base) = base_insertion_event_id {
        response.insert("base_insertion_event_id".to_owned(), json!(base));
    }
    Ok(Some(Value::Object(response)))
}

/// `POST|PUT /_matrix/client/v1/rooms/{roomId}/batch_send` — `batchSend`
/// (unstable: `/_matrix/client/unstable/org.matrix.msc2716/rooms/{roomId}/batch_send`).
pub async fn batch_send(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session: Session = crate::auth::login::authenticate(ctx, &request).await?;
    let forbidden = "Only application services can use the /batch_send endpoint";
    let Some(as_id) = session.appservice_id.clone() else {
        return Err(ApiError::forbidden(forbidden));
    };
    let service = repo::appservice::get_app_service_by_id(&ctx.database, &as_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::forbidden(forbidden))?;

    // MSC2716 has no per-endpoint servlet registration here, so the switch is
    // enforced at the handler edge (Synapse registers no servlet while off).
    if !crate::experimental_features::enabled(
        &ctx.database,
        session.user_id.as_str(),
        "org.matrix.msc2716",
        ctx.config.msc2716_enabled,
    )
    .await?
    {
        return Err(ApiError::not_found("Not found"));
    }

    let path = request.uri().path().to_owned();
    let room_id = room_id_from_path(&path)?;
    let query = request.uri().query().unwrap_or_default();
    let prev_event_id = query_param(query, "prev_event_id").ok_or_else(|| {
        ApiError::missing_param(
            "prev_event query parameter is required when inserting historical messages back in time",
        )
    })?;
    let requested_batch_id = query_param(query, "batch_id").filter(|id| !id.is_empty());

    // `PUT` is idempotent on the batch id: a retry replays the first answer.
    if request.method() == http::Method::PUT
        && let Some(batch_id) = &requested_batch_id
        && let Some(response) = replay_batch(ctx, &room_id, batch_id).await?
    {
        return respond_json(&response);
    }

    let body: Value = serde_json::from_slice(request.body())
        .map_err(|error| ApiError::bad_json(format!("invalid JSON: {error}")))?;
    let object = body
        .as_object()
        .ok_or_else(|| ApiError::bad_json("request body must be an object"))?;
    let state_at_start = parse_events(
        object
            .get("state_events_at_start")
            .ok_or_else(|| ApiError::bad_json("state_events_at_start is required"))?,
        "state_events_at_start",
        true,
    )?;
    let events = parse_events(
        object
            .get("events")
            .ok_or_else(|| ApiError::bad_json("events is required"))?,
        "events",
        false,
    )?;
    if events.is_empty() {
        return Err(ApiError::bad_json("events must not be empty"));
    }

    let room = repo::rooms::get_room(&ctx.database, &room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Room not found"))?;
    let room_version = room.room_version.as_deref().unwrap_or("11");
    let rules = event_auth::room_version_rules(room_version)?;

    if !repo::room_batch::is_timeline_event(&ctx.database, &room_id, &prev_event_id)
        .await
        .map_err(db)?
    {
        return Err(ApiError::invalid_param(format!(
            "prev_event {prev_event_id} does not exist, or is an outlier"
        )));
    }
    // POST connects to an existing batch whenever `batch_id` is present. PUT
    // additionally permits a client-chosen id to open a new chain, which is
    // what makes its idempotent first request work.
    let existing_insertion = match &requested_batch_id {
        Some(batch_id) => {
            repo::room_batch::insertion_event_for_batch_id(&ctx.database, &room_id, batch_id)
                .await
                .map_err(db)?
        }
        None => None,
    };
    if request.method() != http::Method::PUT
        && requested_batch_id.is_some()
        && existing_insertion.is_none()
    {
        return Err(ApiError::invalid_param(
            "No insertion event corresponds to the given ?batch_id",
        ));
    }

    // Every sender must be controlled by the calling appservice.
    for spec in state_at_start.iter().chain(events.iter()) {
        crate::auth::login::validate_appservice_can_control_user_id(ctx, &service, &spec.sender)
            .await?;
    }

    // Base auth state: the state at the event we insert next to. Never
    // resolved into current state.
    let (base_state, _) =
        message::state_before_at_tips(ctx, &rules, std::slice::from_ref(&prev_event_id)).await?;
    let depth = repo::room_batch::inherited_depth(&ctx.database, &room_id, &prev_event_id)
        .await
        .map_err(db)?;

    // MSC4242: every event names the state DAG's extremities. The batch
    // floats beside the room, but its state edges start from the live ones
    // (state events in the batch then supersede the tips they name). Outliers
    // carry the same starting set but never move the extremities.
    let state_dag = shitpost_core::room_version::is_state_dag(room_version);
    let mut state_extremities: Option<Vec<String>> = if state_dag {
        Some(
            repo::rooms::get_state_forward_extremities_for_room(&ctx.database, &room_id)
                .await
                .map_err(db)?,
        )
    } else {
        None
    };

    let mut batch_state = base_state;
    let mut prepared: Vec<HistoricalEvent> = Vec::new();

    // Floating outlier state chain: the first has no prev_events, the rest
    // hang off each other. Not current state, not extremities.
    let mut outlier_prev: Vec<String> = Vec::new();
    let mut state_event_ids: Vec<String> = Vec::new();
    for spec in state_at_start {
        let prepared_event = prepare(
            ctx,
            &rules,
            &room_id,
            depth,
            spec,
            outlier_prev.clone(),
            state_extremities.clone(),
            &batch_state,
            true,
            room_version,
            room.creator.as_deref(),
        )
        .await?;
        outlier_prev = vec![prepared_event.event.event_id.clone()];
        state_event_ids.push(prepared_event.event.event_id.clone());
        if let Some(state_key) = &prepared_event.event.state_key {
            batch_state.insert(
                (prepared_event.event.event_type.clone(), state_key.clone()),
                prepared_event.event.event_id.clone(),
            );
        }
        prepared.push(prepared_event);
    }
    let batch_state_at_chain = batch_state.clone();

    // The id the next batch connects with, and the one this batch's batch
    // event carries.
    let next_batch_id = next_batch_id();
    let batch_id = requested_batch_id.unwrap_or_else(|| next_batch_id.clone());

    // A newly opened chain needs a base insertion event hanging off
    // prev_event_id. Continuations already have that insertion point.
    let mut base_insertion_event_id = None;
    if existing_insertion.is_none() {
        let spec = NewEvent {
            event_type: "m.room.insertion".to_owned(),
            sender: session.user_id.to_string(),
            state_key: None,
            content: json!({ "next_batch_id": batch_id }),
            origin_server_ts: events
                .last()
                .map(|event| event.origin_server_ts)
                .unwrap_or_else(shitpost_data::repo::auth::now_ms),
        };
        let mut base = prepare(
            ctx,
            &rules,
            &room_id,
            depth,
            spec,
            vec![prev_event_id.clone()],
            state_extremities.clone(),
            &batch_state_at_chain,
            false,
            room_version,
            room.creator.as_deref(),
        )
        .await?;
        check_meta_event_auth(
            ctx,
            &base.event,
            &batch_state_at_chain,
            &rules,
            room_version,
            room.creator.as_deref(),
        )
        .await?;
        base.insertion_event_id = Some(base.event.event_id.clone());
        base.batch_id = Some(batch_id.clone());
        base_insertion_event_id = Some(base.event.event_id.clone());
        prepared.push(base);
    }

    // The batch's own insertion event floats: the next batch connects to its
    // next_batch_id, and it carries the batch state explicitly.
    let insertion_spec = NewEvent {
        event_type: "m.room.insertion".to_owned(),
        sender: session.user_id.to_string(),
        state_key: None,
        content: json!({ "next_batch_id": next_batch_id }),
        origin_server_ts: events[0].origin_server_ts,
    };
    let insertion = prepare(
        ctx,
        &rules,
        &room_id,
        depth,
        insertion_spec,
        Vec::new(),
        state_extremities.clone(),
        &batch_state_at_chain,
        false,
        room_version,
        room.creator.as_deref(),
    )
    .await?;
    check_meta_event_auth(
        ctx,
        &insertion.event,
        &batch_state_at_chain,
        &rules,
        room_version,
        room.creator.as_deref(),
    )
    .await?;
    let insertion_event_id = insertion.event.event_id.clone();

    let last_ts = events
        .last()
        .map(|event| event.origin_server_ts)
        .unwrap_or_else(shitpost_data::repo::auth::now_ms);
    let mut chain_state = batch_state;
    let mut chain_prev = vec![insertion_event_id.clone()];
    let mut chain: Vec<HistoricalEvent> = vec![insertion];
    let mut event_ids: Vec<String> = Vec::new();

    for spec in events {
        let prepared_event = prepare(
            ctx,
            &rules,
            &room_id,
            depth,
            spec,
            std::mem::take(&mut chain_prev),
            state_extremities.clone(),
            &chain_state,
            false,
            room_version,
            room.creator.as_deref(),
        )
        .await?;
        if let Some(state_key) = &prepared_event.event.state_key {
            chain_state.insert(
                (prepared_event.event.event_type.clone(), state_key.clone()),
                prepared_event.event.event_id.clone(),
            );
            if state_extremities.is_some() {
                state_extremities = Some(vec![prepared_event.event.event_id.clone()]);
            }
        }
        chain_prev = vec![prepared_event.event.event_id.clone()];
        event_ids.push(prepared_event.event.event_id.clone());
        chain.push(prepared_event);
    }

    let batch_spec = NewEvent {
        event_type: "m.room.batch".to_owned(),
        sender: session.user_id.to_string(),
        state_key: None,
        content: json!({ "batch_id": batch_id }),
        origin_server_ts: last_ts,
    };
    let batch_event = prepare(
        ctx,
        &rules,
        &room_id,
        depth,
        batch_spec,
        std::mem::take(&mut chain_prev),
        state_extremities.clone(),
        &chain_state,
        false,
        room_version,
        room.creator.as_deref(),
    )
    .await?;
    check_meta_event_auth(
        ctx,
        &batch_event.event,
        &chain_state,
        &rules,
        room_version,
        room.creator.as_deref(),
    )
    .await?;
    let batch_event_id = batch_event.event.event_id.clone();
    chain.push(batch_event);

    // Back-reference every chain event to its insertion and batch events.
    for item in prepared.iter_mut().chain(chain.iter_mut()) {
        item.insertion_event_id = Some(insertion_event_id.clone());
        item.batch_event_id = Some(batch_event_id.clone());
        if item.batch_id.is_none() {
            item.batch_id = Some(batch_id.clone());
        }
    }

    let mut all = prepared;
    all.extend(chain);

    let txn = ctx.database.begin().await.map_err(db)?;
    repo::room_batch::persist_historical_events(&txn, &all)
        .await
        .map_err(db)?;
    txn.commit().await.map_err(db)?;
    ctx.notify.publish("events");

    let mut response = serde_json::Map::new();
    response.insert("state_event_ids".to_owned(), json!(state_event_ids));
    response.insert("event_ids".to_owned(), json!(event_ids));
    response.insert("next_batch_id".to_owned(), json!(next_batch_id));
    response.insert("insertion_event_id".to_owned(), json!(insertion_event_id));
    response.insert("batch_event_id".to_owned(), json!(batch_event_id));
    if let Some(base) = base_insertion_event_id {
        response.insert("base_insertion_event_id".to_owned(), json!(base));
    }
    respond_json(&Value::Object(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(index) => stripped.push_str(&line[..index]),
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

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        // The fixture seeds state group 1 directly; keep the allocator past it.
        db.execute_unprepared(
            "INSERT INTO stream_sequences (stream_name, last_id) VALUES ('state_group_id_seq', 1)",
        )
        .await
        .expect("state group sequence");
        db
    }

    async fn test_ctx(db: DatabaseConnection) -> Ctx {
        let config = shitpost_core::Config {
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            ..Default::default()
        };
        Ctx::new(config, db).await.unwrap()
    }

    async fn seed_user(db: &DatabaseConnection, user_id: &str) {
        shitpost_data::repo::accounts::register_user(
            db, user_id, None, false, false, None, None, false,
        )
        .await
        .expect("register");
    }

    async fn seed_appservice(db: &DatabaseConnection) {
        db.execute_unprepared(
            "INSERT INTO application_services (id, token, sender, namespaces, rate_limited, supports_ephemeral) \
             VALUES ('as', 'as-token', '@as:example.org', \
             '{\"users\":[{\"regex\":\"@hist:example.org\",\"exclusive\":true}]}', 0, 0)",
        )
        .await
        .expect("appservice");
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_event(
        db: &DatabaseConnection,
        event_id: &str,
        room_id: &str,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        stream: i64,
    ) {
        let state_key_sql = match state_key {
            Some(key) => format!("'{key}'"),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES ({stream}, '{event_id}', '{event_type}', '{room_id}', 0, {stream}, \
             800, '{sender}', {stream}, {state_key_sql})"
        ))
        .await
        .expect("events row");
        let mut json = serde_json::Map::new();
        json.insert("event_id".to_owned(), json!(event_id));
        json.insert("room_id".to_owned(), json!(room_id));
        json.insert("sender".to_owned(), json!(sender));
        json.insert("type".to_owned(), json!(event_type));
        json.insert("origin_server_ts".to_owned(), json!(800));
        json.insert("content".to_owned(), content);
        if let Some(state_key) = state_key {
            json.insert("state_key".to_owned(), json!(state_key));
        }
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('{event_id}', '{room_id}', '{{}}', '{}')",
            Value::Object(json).to_string().replace('\'', "''")
        ))
        .await
        .expect("event_json row");
    }

    async fn seed_state_snapshot(
        db: &DatabaseConnection,
        group: i64,
        room_id: &str,
        event_id: &str,
        snapshot: &[(&str, &str, &str)],
    ) {
        db.execute_unprepared(&format!(
            "INSERT INTO state_groups (id, room_id, event_id) VALUES ({group}, '{room_id}', '{event_id}')"
        ))
        .await
        .expect("state group");
        db.execute_unprepared(&format!(
            "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('{event_id}', {group})"
        ))
        .await
        .expect("event state group");
        for (event_type, state_key, state_event_id) in snapshot {
            db.execute_unprepared(&format!(
                "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id) \
                 VALUES ({group}, '{room_id}', '{event_type}', '{state_key}', '{state_event_id}')"
            ))
            .await
            .expect("state row");
        }
    }

    const ROOM: &str = "!room:example.org";
    const PREV: &str = "$prev";

    /// Room with a create, the AS joined, public join rules, permissive power
    /// levels (so the AS can send), and a timelined `$prev` message.
    async fn seed_room(db: &DatabaseConnection) {
        seed_appservice(db).await;
        seed_user(db, "@as:example.org").await;
        seed_user(db, "@hist:example.org").await;
        shitpost_data::repo::rooms::store_room(db, ROOM, "@creator:example.org", false, "11")
            .await
            .unwrap();
        seed_event(
            db,
            "$create",
            ROOM,
            "@creator:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@creator:example.org", "room_version": "11"}),
            1,
        )
        .await;
        seed_event(
            db,
            "$pl",
            ROOM,
            "@creator:example.org",
            "m.room.power_levels",
            Some(""),
            json!({
                "users": {"@as:example.org": 100},
                "users_default": 0,
                "events_default": 0,
                "state_default": 0,
                "historical": 0,
                "invite": 0
            }),
            2,
        )
        .await;
        seed_event(
            db,
            "$joinrules",
            ROOM,
            "@creator:example.org",
            "m.room.join_rules",
            Some(""),
            json!({"join_rule": "public"}),
            3,
        )
        .await;
        seed_event(
            db,
            "$asjoin",
            ROOM,
            "@as:example.org",
            "m.room.member",
            Some("@as:example.org"),
            json!({"membership": "join"}),
            4,
        )
        .await;
        seed_event(
            db,
            PREV,
            ROOM,
            "@as:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "prev"}),
            10,
        )
        .await;
        seed_event(
            db,
            "$succ",
            ROOM,
            "@as:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "succ"}),
            12,
        )
        .await;
        db.execute_unprepared(&format!(
            "INSERT INTO event_edges (event_id, prev_event_id, room_id, is_state) VALUES ('$succ', '{PREV}', '{ROOM}', 0)"
        ))
        .await
        .unwrap();
        for (event_type, state_key, event_id) in [
            ("m.room.create", "", "$create"),
            ("m.room.power_levels", "", "$pl"),
            ("m.room.join_rules", "", "$joinrules"),
            ("m.room.member", "@as:example.org", "$asjoin"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key)                  VALUES ('{event_id}', '{ROOM}', '{event_type}', '{state_key}')"
            ))
            .await
            .unwrap();
        }
        seed_state_snapshot(
            db,
            1,
            ROOM,
            PREV,
            &[
                ("m.room.create", "", "$create"),
                ("m.room.power_levels", "", "$pl"),
                ("m.room.join_rules", "", "$joinrules"),
                ("m.room.member", "@as:example.org", "$asjoin"),
            ],
        )
        .await;
    }

    fn request(uri: &str, token: Option<&str>, body: Option<Value>) -> HttpRequest<Bytes> {
        request_method(http::Method::POST, uri, token, body)
    }

    fn request_method(
        method: http::Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> HttpRequest<Bytes> {
        let mut builder = http::Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = body.map(|body| Bytes::from(body.to_string()));
        builder
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body.unwrap_or_default())
            .unwrap()
    }

    fn body() -> Value {
        json!({
            "state_events_at_start": [{
                "type": "m.room.member",
                "sender": "@hist:example.org",
                "origin_server_ts": 900,
                "content": {"membership": "join"},
                "state_key": "@hist:example.org"
            }],
            "events": [
                {"type": "m.room.message", "sender": "@as:example.org", "origin_server_ts": 901,
                 "content": {"msgtype": "m.text", "body": "one"}},
                {"type": "m.room.message", "sender": "@as:example.org", "origin_server_ts": 902,
                 "content": {"msgtype": "m.text", "body": "two"}}
            ]
        })
    }

    async fn call_room(
        ctx: &Ctx,
        room_id: &str,
        query: &str,
        token: &str,
        body: Value,
    ) -> Result<Value> {
        let uri =
            format!("/_matrix/client/v1/rooms/{room_id}/batch_send?prev_event_id={PREV}{query}");
        let response = batch_send(ctx, request(&uri, Some(token), Some(body))).await?;
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        Ok(serde_json::from_slice(&bytes).unwrap())
    }

    async fn call(ctx: &Ctx, query: &str, token: &str, body: Value) -> Result<Value> {
        call_room(ctx, ROOM, query, token, body).await
    }

    async fn event_json(db: &DatabaseConnection, event_id: &str) -> Value {
        let raw = shitpost_data::repo::events::get_event_json(db, event_id)
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    async fn scalar_i64(db: &DatabaseConnection, sql: &str) -> i64 {
        db.query_all_raw(shitpost_data::sea_orm::Statement::from_string(
            shitpost_data::sea_orm::DatabaseBackend::Sqlite,
            sql.to_owned(),
        ))
        .await
        .unwrap()[0]
            .try_get_by_index(0)
            .unwrap()
    }

    async fn prevs(db: &DatabaseConnection, event_id: &str) -> Vec<String> {
        shitpost_data::repo::rooms::get_prev_events_for_event(db, event_id)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn first_batch_builds_the_chain_and_response() {
        let db = test_db().await;
        seed_room(&db).await;
        let ctx = test_ctx(db.clone()).await;

        let response = call(&ctx, "", "as-token", body()).await.unwrap();
        let keys: std::collections::BTreeSet<&str> = response
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            std::collections::BTreeSet::from([
                "state_event_ids",
                "event_ids",
                "next_batch_id",
                "insertion_event_id",
                "batch_event_id",
                "base_insertion_event_id"
            ])
        );

        let state_ids: Vec<String> =
            serde_json::from_value(response["state_event_ids"].clone()).unwrap();
        let event_ids: Vec<String> = serde_json::from_value(response["event_ids"].clone()).unwrap();
        assert_eq!(state_ids.len(), 1);
        assert_eq!(event_ids.len(), 2);

        let insertion: String =
            serde_json::from_value(response["insertion_event_id"].clone()).unwrap();
        let batch: String = serde_json::from_value(response["batch_event_id"].clone()).unwrap();
        let base: String =
            serde_json::from_value(response["base_insertion_event_id"].clone()).unwrap();
        let next_batch_id: String =
            serde_json::from_value(response["next_batch_id"].clone()).unwrap();
        assert_eq!(
            event_json(&db, &base).await["content"]["next_batch_id"],
            json!(next_batch_id)
        );

        // The batch is an isolated straight chain; the base insertion hangs
        // off prev_event_id.
        assert!(prevs(&db, &insertion).await.is_empty());
        assert_eq!(prevs(&db, &event_ids[0]).await, vec![insertion.clone()]);
        assert_eq!(prevs(&db, &event_ids[1]).await, vec![event_ids[0].clone()]);
        assert_eq!(prevs(&db, &batch).await, vec![event_ids[1].clone()]);
        assert_eq!(prevs(&db, &base).await, vec![PREV.to_owned()]);
        assert_eq!(prevs(&db, &state_ids[0]).await, Vec::<String>::new());

        // historical flag and content, outliers for state at start.
        for id in [
            &state_ids[0],
            &insertion,
            &event_ids[0],
            &event_ids[1],
            &batch,
            &base,
        ] {
            let json = event_json(&db, id).await;
            assert_eq!(json["content"]["historical"], true, "{id}");
        }
        assert_eq!(
            event_json(&db, &insertion).await["content"]["next_batch_id"],
            json!(next_batch_id)
        );
        assert_eq!(
            event_json(&db, &batch).await["content"]["batch_id"],
            json!(next_batch_id)
        );
        assert_eq!(
            event_json(&db, &base).await["content"]["next_batch_id"],
            json!(next_batch_id)
        );

        assert_eq!(
            scalar_i64(
                &db,
                &format!(
                    "SELECT outlier FROM events WHERE event_id = '{}'",
                    state_ids[0]
                )
            )
            .await,
            1
        );

        // Outlier never enters current state; the batch message is visible.
        let current: Vec<String> = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                shitpost_data::sea_orm::DatabaseBackend::Sqlite,
                "SELECT event_id FROM current_state_events WHERE room_id = '!room:example.org' AND type = 'm.room.member'",
            ))
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get_by_index::<String>(0).unwrap())
            .collect();
        assert!(!current.contains(&state_ids[0]));
        assert!(current.contains(&"$asjoin".to_owned()));
    }

    #[tokio::test]
    async fn batch_send_is_gated_on_both_routes_per_user() {
        let db = test_db().await;
        seed_room(&db).await;
        let mut ctx = test_ctx(db.clone()).await;
        let stable = format!("/_matrix/client/v1/rooms/{ROOM}/batch_send?prev_event_id={PREV}");
        let unstable = format!(
            "/_matrix/client/unstable/org.matrix.msc2716/rooms/{ROOM}/batch_send?prev_event_id={PREV}"
        );

        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@as:example.org', 'org.matrix.msc2716', FALSE)",
            )
            .await
            .unwrap();
        for uri in [&stable, &unstable] {
            let error = batch_send(&ctx, request(uri, Some("as-token"), Some(body())))
                .await
                .unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND, "{uri}");
        }

        // A per-user TRUE row turns the global default back on. Each alias is
        // exercised on its own database so identical batch contents cannot
        // collide on content-derived event ids.
        ctx.config.msc2716_enabled = false;
        for uri in [&stable, &unstable] {
            let db = test_db().await;
            seed_room(&db).await;
            let mut ctx = test_ctx(db).await;
            ctx.config.msc2716_enabled = false;
            ctx.database
                .execute_unprepared(
                    "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                     VALUES ('@as:example.org', 'org.matrix.msc2716', TRUE)",
                )
                .await
                .unwrap();
            batch_send(&ctx, request(uri, Some("as-token"), Some(body())))
                .await
                .unwrap_or_else(|error| panic!("{uri}: {error:?}"));
        }
    }

    #[tokio::test]
    async fn continuation_reuses_the_insertion_point() {
        let db = test_db().await;
        seed_room(&db).await;
        let ctx = test_ctx(db.clone()).await;

        let first = call(&ctx, "", "as-token", body()).await.unwrap();
        let batch_id: String = serde_json::from_value(first["next_batch_id"].clone()).unwrap();
        let prev: String = serde_json::from_value(first["batch_event_id"].clone()).unwrap();

        let uri = format!(
            "/_matrix/client/v1/rooms/{ROOM}/batch_send?prev_event_id={prev}&batch_id={batch_id}"
        );
        let response = batch_send(&ctx, request(&uri, Some("as-token"), Some(json!({
            "state_events_at_start": [],
            "events": [{"type":"m.room.message","sender":"@as:example.org","origin_server_ts":903,
                        "content":{"msgtype":"m.text","body":"older"}}]
        }))))
        .await
        .unwrap();
        let response: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();

        assert!(response.get("base_insertion_event_id").is_none());
        let batch: String = serde_json::from_value(response["batch_event_id"].clone()).unwrap();
        assert_eq!(
            event_json(&db, &batch).await["content"]["batch_id"],
            json!(batch_id)
        );
        let insertion: String =
            serde_json::from_value(response["insertion_event_id"].clone()).unwrap();
        assert!(prevs(&db, &insertion).await.is_empty());
        let event: String = serde_json::from_value(response["event_ids"][0].clone()).unwrap();
        assert_eq!(prevs(&db, &event).await, vec![insertion.clone()]);
        assert_eq!(prevs(&db, &batch).await, vec![event]);
    }

    #[tokio::test]
    async fn put_batch_import_is_idempotent() {
        let db = test_db().await;
        seed_room(&db).await;
        let ctx = test_ctx(db.clone()).await;
        let uri = format!(
            "/_matrix/client/v1/rooms/{ROOM}/batch_send?prev_event_id={PREV}&batch_id=idem"
        );
        let put = || {
            batch_send(
                &ctx,
                request_method(http::Method::PUT, &uri, Some("as-token"), Some(body())),
            )
        };

        let first: Value = serde_json::from_slice(
            &axum::body::to_bytes(put().await.unwrap().into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let second: Value = serde_json::from_slice(
            &axum::body::to_bytes(put().await.unwrap().into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first, second);
        let base = first["base_insertion_event_id"]
            .as_str()
            .expect("a new PUT chain has a base insertion");
        assert_eq!(prevs(&db, base).await, vec![PREV.to_owned()]);
        assert_eq!(
            event_json(&db, base).await["content"]["next_batch_id"],
            json!("idem")
        );
        // Nothing was minted twice.
        assert_eq!(
            scalar_i64(
                &db,
                "SELECT COUNT(*) FROM events WHERE room_id = '!room:example.org' AND type = 'm.room.batch'"
            )
            .await,
            1
        );
    }

    #[tokio::test]
    async fn rejects_non_appservice_and_bad_prev_and_batch() {
        let db = test_db().await;
        seed_room(&db).await;
        shitpost_data::repo::auth::add_access_token_to_user(
            &db,
            "@as:example.org",
            "user-token",
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let ctx = test_ctx(db.clone()).await;

        let error = call(&ctx, "", "user-token", body()).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");

        let uri = format!("/_matrix/client/v1/rooms/{ROOM}/batch_send?prev_event_id=$nope");
        let error = batch_send(&ctx, request(&uri, Some("as-token"), Some(body())))
            .await
            .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_PARAM");

        let uri = format!(
            "/_matrix/client/v1/rooms/{ROOM}/batch_send?prev_event_id={PREV}&batch_id=nope"
        );
        let error = batch_send(&ctx, request(&uri, Some("as-token"), Some(body())))
            .await
            .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_PARAM");
    }

    /// Replace the permissive power levels with `historical` at `required`
    /// and the AS (and only the AS) at `level`.
    async fn set_historical_level(db: &DatabaseConnection, level: i64, required: i64) {
        for table in ["events", "event_json"] {
            db.execute_unprepared(&format!("DELETE FROM {table} WHERE event_id = '$pl2'"))
                .await
                .unwrap();
        }
        seed_event(
            db,
            "$pl2",
            ROOM,
            "@creator:example.org",
            "m.room.power_levels",
            Some(""),
            json!({
                "users": {"@as:example.org": level},
                "users_default": 0,
                "events_default": 0,
                "state_default": 0,
                "historical": required,
                "invite": 0
            }),
            11,
        )
        .await;
        db.execute_unprepared(&format!(
            "UPDATE current_state_events SET event_id = '$pl2' \
             WHERE room_id = '{ROOM}' AND type = 'm.room.power_levels'"
        ))
        .await
        .unwrap();
        db.execute_unprepared(
            "UPDATE state_groups_state SET event_id = '$pl2' \
             WHERE state_group = 1 AND type = 'm.room.power_levels'",
        )
        .await
        .unwrap();
    }

    fn auth_state() -> StateMap<String> {
        let mut state = StateMap::new();
        for (event_type, state_key, id) in [
            ("m.room.create", "", "$create"),
            ("m.room.power_levels", "", "$pl2"),
            ("m.room.member", "@as:example.org", "$asjoin"),
        ] {
            state.insert((event_type.to_owned(), state_key.to_owned()), id.to_owned());
        }
        state
    }

    fn historical_event(event_type: &str, state_key: Option<&str>) -> EventBase {
        EventBase {
            event_id: "$new".to_owned(),
            room_id: ROOM.to_owned(),
            sender: "@as:example.org".to_owned(),
            event_type: event_type.to_owned(),
            state_key: state_key.map(str::to_owned),
            content: json!({"historical": true}),
            origin_server_ts: 1000,
        }
    }

    #[tokio::test]
    async fn direct_send_and_state_require_historical_power_level() {
        let db = test_db().await;
        seed_room(&db).await;
        let ctx = test_ctx(db.clone()).await;

        // The AS sits at 0 while `historical` is 100: both the `/send` shape
        // (no state key) and the `/state` shape (state key) are refused by
        // the insertion, batch, and marker types.
        set_historical_level(&db, 0, 100).await;
        for (event_type, state_key) in [
            ("m.room.insertion", None),
            ("m.room.batch", None),
            ("m.room.marker", Some("")),
        ] {
            let event = historical_event(event_type, state_key);
            let error = event_auth::check_auth_rules_for_event(
                &ctx,
                &event,
                &auth_state(),
                &[PREV.to_owned()],
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(error.errcode().as_str(), "M_FORBIDDEN", "{event_type}");
        }

        // Ordinary messages are not gated.
        let message = historical_event("m.room.message", None);
        event_auth::check_auth_rules_for_event(
            &ctx,
            &message,
            &auth_state(),
            &[PREV.to_owned()],
            None,
        )
        .await
        .unwrap();

        // The level itself is enough.
        set_historical_level(&db, 100, 100).await;
        for (event_type, state_key) in [
            ("m.room.insertion", None),
            ("m.room.batch", None),
            ("m.room.marker", Some("")),
        ] {
            let event = historical_event(event_type, state_key);
            event_auth::check_auth_rules_for_event(
                &ctx,
                &event,
                &auth_state(),
                &[PREV.to_owned()],
                None,
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn batch_send_requires_historical_power_level() {
        let db = test_db().await;
        seed_room(&db).await;
        let ctx = test_ctx(db.clone()).await;

        set_historical_level(&db, 0, 100).await;
        let error = call(&ctx, "", "as-token", body()).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");

        set_historical_level(&db, 100, 100).await;
        call(&ctx, "", "as-token", body()).await.unwrap();
    }

    #[tokio::test]
    async fn legacy_room_creator_can_import_without_historical_power_level() {
        let db = test_db().await;
        seed_room(&db).await;
        let ctx = test_ctx(db.clone()).await;

        // Existing room versions give MSC2716's meta events meaning when the
        // room creator sends them; they do not require the later `historical`
        // power-level field. Keep ordinary event sending at level zero.
        db.execute_unprepared(&format!(
            "UPDATE rooms SET creator = '@as:example.org' WHERE room_id = '{ROOM}'"
        ))
        .await
        .unwrap();
        let mut create = event_json(&db, "$create").await;
        create["content"]["creator"] = json!("@as:example.org");
        db.execute_unprepared(&format!(
            "UPDATE event_json SET json = '{}' WHERE event_id = '$create'",
            create.to_string().replace('\'', "''")
        ))
        .await
        .unwrap();
        let mut power_levels = event_json(&db, "$pl").await;
        let content = power_levels["content"].as_object_mut().unwrap();
        content.remove("historical");
        content["users"]["@as:example.org"] = json!(0);
        db.execute_unprepared(&format!(
            "UPDATE event_json SET json = '{}' WHERE event_id = '$pl'",
            power_levels.to_string().replace('\'', "''")
        ))
        .await
        .unwrap();

        let response = call(&ctx, "", "as-token", body()).await.unwrap();
        assert!(response["base_insertion_event_id"].is_string());
        assert!(response["insertion_event_id"].is_string());
        assert!(response["batch_event_id"].is_string());
    }

    const DAG_ROOM: &str = "!dag:example.org";
    const DAG_CREATE: &str = "$dag:example.org";

    /// The same room on the MSC4242 state-DAG version. `$prev` is the live
    /// forward tip; the current state events are the state extremities.
    async fn seed_dag_room(db: &DatabaseConnection) {
        seed_appservice(db).await;
        seed_user(db, "@as:example.org").await;
        seed_user(db, "@hist:example.org").await;
        shitpost_data::repo::rooms::store_room(
            db,
            DAG_ROOM,
            "@creator:example.org",
            false,
            shitpost_core::room_version::MSC4242,
        )
        .await
        .unwrap();
        seed_event(
            db,
            DAG_CREATE,
            DAG_ROOM,
            "@creator:example.org",
            "m.room.create",
            Some(""),
            json!({
                "creator": "@creator:example.org",
                "room_version": shitpost_core::room_version::MSC4242
            }),
            1,
        )
        .await;
        seed_event(
            db,
            "$pl",
            DAG_ROOM,
            "@creator:example.org",
            "m.room.power_levels",
            Some(""),
            json!({
                "users": {"@as:example.org": 100},
                "users_default": 0,
                "events_default": 0,
                "state_default": 0,
                "historical": 0,
                "invite": 0
            }),
            2,
        )
        .await;
        seed_event(
            db,
            "$joinrules",
            DAG_ROOM,
            "@creator:example.org",
            "m.room.join_rules",
            Some(""),
            json!({"join_rule": "public"}),
            3,
        )
        .await;
        seed_event(
            db,
            "$asjoin",
            DAG_ROOM,
            "@as:example.org",
            "m.room.member",
            Some("@as:example.org"),
            json!({"membership": "join"}),
            4,
        )
        .await;
        seed_event(
            db,
            PREV,
            DAG_ROOM,
            "@as:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "prev"}),
            10,
        )
        .await;
        let tips = [
            ("m.room.create", "", DAG_CREATE),
            ("m.room.power_levels", "", "$pl"),
            ("m.room.join_rules", "", "$joinrules"),
            ("m.room.member", "@as:example.org", "$asjoin"),
        ];
        for (event_type, state_key, event_id) in tips {
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key) \
                 VALUES ('{event_id}', '{DAG_ROOM}', '{event_type}', '{state_key}')"
            ))
            .await
            .unwrap();
            db.execute_unprepared(&format!(
                "INSERT INTO room_state_extremities (room_id, event_id) VALUES ('{DAG_ROOM}', '{event_id}')"
            ))
            .await
            .unwrap();
        }
        seed_state_snapshot(
            db,
            1,
            DAG_ROOM,
            PREV,
            &[
                ("m.room.create", "", DAG_CREATE),
                ("m.room.power_levels", "", "$pl"),
                ("m.room.join_rules", "", "$joinrules"),
                ("m.room.member", "@as:example.org", "$asjoin"),
            ],
        )
        .await;
    }

    async fn prev_state(db: &DatabaseConnection, event_id: &str) -> Vec<String> {
        shitpost_data::repo::rooms::get_prev_state_events_for_event(db, event_id)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn state_dag_batch_carries_prev_state_events_and_moves_extremities() {
        let db = test_db().await;
        seed_dag_room(&db).await;
        let ctx = test_ctx(db.clone()).await;

        let initial = vec![
            DAG_CREATE.to_owned(),
            "$pl".to_owned(),
            "$joinrules".to_owned(),
            "$asjoin".to_owned(),
        ];
        let response = call_room(
            &ctx,
            DAG_ROOM,
            "",
            "as-token",
            json!({
                "state_events_at_start": [{
                    "type": "m.room.member",
                    "sender": "@hist:example.org",
                    "origin_server_ts": 900,
                    "content": {"membership": "join"},
                    "state_key": "@hist:example.org"
                }],
                "events": [
                    {"type": "m.room.message", "sender": "@as:example.org", "origin_server_ts": 901,
                     "content": {"msgtype": "m.text", "body": "one"}},
                    {"type": "m.room.topic", "sender": "@as:example.org", "origin_server_ts": 902,
                     "content": {"topic": "t"}, "state_key": ""},
                    {"type": "m.room.message", "sender": "@as:example.org", "origin_server_ts": 903,
                     "content": {"msgtype": "m.text", "body": "two"}}
                ]
            }),
        )
        .await
        .unwrap();

        let ids = |key: &str| -> Vec<String> {
            serde_json::from_value(response[key].clone()).unwrap_or_default()
        };
        let base: String =
            serde_json::from_value(response["base_insertion_event_id"].clone()).unwrap();
        let insertion: String =
            serde_json::from_value(response["insertion_event_id"].clone()).unwrap();
        let batch: String = serde_json::from_value(response["batch_event_id"].clone()).unwrap();
        let outlier: String = ids("state_event_ids")[0].clone();
        let topic: String = ids("event_ids")[1].clone();

        // The PDU carries the state DAG edges instead of `auth_events`, and
        // the edges are the live extremities at the time.
        let mut sorted_initial = initial.clone();
        sorted_initial.sort();
        for id in [&base, &insertion, &outlier] {
            let json = event_json(&db, id).await;
            assert!(json.get("auth_events").is_none(), "{id}");
            let mut json_prev: Vec<String> =
                serde_json::from_value(json["prev_state_events"].clone()).unwrap();
            json_prev.sort();
            assert_eq!(json_prev, sorted_initial, "{id}");
            assert_eq!(prev_state(&db, id).await, sorted_initial, "{id}");
        }
        assert_eq!(prev_state(&db, &topic).await, sorted_initial);
        assert_eq!(prev_state(&db, &batch).await, vec![topic.clone()]);

        // The state event superseded the tips; the outlier never moves them.
        let tips =
            shitpost_data::repo::rooms::get_state_forward_extremities_for_room(&db, DAG_ROOM)
                .await
                .unwrap();
        assert_eq!(tips, vec![topic.clone()]);
        assert!(!tips.contains(&outlier));
    }
}
