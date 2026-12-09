//! `room-events` service group. One function per operationId.
//!
//! Synapse's cut: `rest/client/room.py` (messages / context / initialSync /
//! send / redact / timestamp_to_event), `rest/client/relations.py`, and
//! `rest/client/tags.py`, on top of `handlers/pagination.py`,
//! `handlers/room.py:RoomContextHandler`, `handlers/relations.py`,
//! `handlers/initial_sync.py:room_initial_sync`, `handlers/message.py`, and
//! `handlers/account_data.py` (tags live there in Synapse, not in a
//! `handlers/tags.py`).
//!
//! Every operation is a pure function of [`Ctx`] and the request: the caller
//! is resolved from the access-token table, pagination tokens from the
//! durable stream tables, and the one write path goes through
//! [`crate::message`] + `repo::persist` in a single transaction.
//!
//! Pagination tokens are full Synapse [`StreamToken`]s
//! (`s{topo}_{stream}_{presence}_{account_data}_{receipt}_{push}_{to_device}_{device_list}_…`)
//! with the room part carrying the position and the other keys threaded
//! through untouched, exactly as `StreamToken.copy_and_replace(ROOM, …)` does
//! in `types/__init__.py`. A bare room token (`s5` / `t3-7`) still decodes, so
//! old tokens keep working.

use axum::response::Response;
use bytes::Bytes;
use http::Request as HttpRequest;
use ruma::OwnedEventId;
use ruma::api::client::context::get_context;
use ruma::api::client::message::{get_message_events, send_message_event};
use ruma::api::client::redact::redact_event;
use ruma::api::client::relations::{
    get_relating_events, get_relating_events_with_rel_type,
    get_relating_events_with_rel_type_and_event_type,
};
use ruma::api::client::room::get_event_by_timestamp;
use ruma::api::client::tag::{create_tag, delete_tag, get_tags};
use ruma::api::client::threads::get_threads;
use ruma::api::{Direction, IncomingRequestExt, OutgoingResponseExt};
use ruma::events::tag::{TagInfo, TagName, Tags};
use ruma::serde::Raw;
use serde_json::{Value, json};
use shitpost_core::types::{Session, StoredEvent};
use shitpost_core::{ApiError, Result, RoomStreamToken, StreamInstances, StreamToken, TokenError};
use shitpost_data::sea_orm::ConnectionTrait;
use std::collections::{HashMap, HashSet};

use crate::{Ctx, event_auth, message, visibility};
use shitpost_data::sea_orm::TransactionTrait;

// ---------------------------------------------------------------------------
// request plumbing: auth, path args, tokens
// ---------------------------------------------------------------------------

/// Resolve the request's access token to its meaning (Synapse
/// `Auth.get_user_by_req`).
///
/// The route table has already required a token for these operations; this is
/// the authority that says *whose* — the internal hop's assertion or the
/// `access_tokens` join in `repo::auth`, never process memory.
async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    crate::auth::login::authenticate_route(ctx, request).await
}

/// Synapse `get_user_by_req(request)` with its default `allow_guest=False`:
/// a guest token is refused with 403 `M_GUEST_ACCESS_FORBIDDEN`. Endpoints
/// whose servlet passes `allow_guest=True` (sendMessage, /messages, /context,
/// roomInitialSync, the relation pages) skip this check.
fn deny_guest(session: &Session) -> Result<()> {
    if session.is_guest {
        return Err(event_auth::custom_code_error(
            http::StatusCode::FORBIDDEN,
            "M_GUEST_ACCESS_FORBIDDEN",
            "Guest access not allowed",
        ));
    }
    Ok(())
}

/// Match a request path against a route pattern with `{placeholders}` and
/// return the captured values in placeholder order — the order ruma's
/// `try_from_http_request` wants its `path_args` in.
fn path_args(route: &str, path: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut rest = path;
    let mut pattern = route;
    while let Some(brace) = pattern.find('{') {
        let literal = &pattern[..brace];
        if let Some(stripped) = rest.strip_prefix(literal) {
            rest = stripped;
        } else {
            return Err(ApiError::unrecognized(format!(
                "path {path:?} does not match {route:?}"
            )));
        }
        let end = pattern[brace..]
            .find('}')
            .ok_or_else(|| ApiError::internal_error(format!("bad route pattern {route:?}")))?;
        let close = brace + end;
        let segment = rest.split('/').next().unwrap_or("");
        args.push(percent_decode(segment));
        rest = &rest[segment.len()..];
        pattern = &pattern[close + 1..];
    }
    if rest != pattern && !(rest.is_empty() && pattern.is_empty()) {
        // Trailing literal must match exactly.
        if rest.trim_end_matches('/') != pattern.trim_end_matches('/') {
            return Err(ApiError::unrecognized(format!(
                "path {path:?} does not match {route:?}"
            )));
        }
    }
    Ok(args)
}

/// Decode `%XX` escapes in one path or query segment.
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
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

/// Query-parameter lookup on an already-parsed request.
fn query_param<'a>(request: &'a HttpRequest<Bytes>, name: &str) -> Option<&'a str> {
    let query = request.uri().query()?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (percent_decode(key) == name).then_some(value)
    })
}

/// Parse a ruma request from the HTTP request plus the route's path args.
fn parse_request<R>(request: HttpRequest<Bytes>, route: &str) -> Result<R>
where
    R: IncomingRequestExt,
{
    let path = request.uri().path().to_owned();
    let args = path_args(route, &path)?;
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let (parts, body) = request.into_parts();
    R::try_from_http_request(http::Request::from_parts(parts, body.as_ref()), &borrowed)
        .map_err(Into::into)
}

/// Wrap a ruma response in an axum one.
fn respond<R: OutgoingResponseExt>(response: R) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Plain JSON for fields ruma's response types drop (here `limited`).
fn respond_json(value: &Value) -> Result<Response> {
    let body = serde_json::to_vec(value)
        .map_err(|error| ApiError::internal_error(format!("response body: {error}")))?;
    http::Response::builder()
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// A malformed pagination token is a client error (Synapse's 400
/// `M_INVALID_PARAM`), not a server fault.
fn token_error(error: TokenError) -> ApiError {
    ApiError::invalid_param(format!("Invalid pagination token: {error}"))
}

/// The writer-instance map tokens encode against. Read every time — the set
/// of writers is durable state (`stream_positions`), never process memory.
async fn stream_instances(ctx: &Ctx) -> Result<StreamInstances> {
    crate::stream_instances(ctx).await
}

/// Decode a `/messages`-style pagination token as a full Synapse
/// [`StreamToken`] (Synapse `PaginationConfig.from_request` →
/// `StreamToken.from_string`). A bare room token still decodes: the missing
/// trailing keys read as zero.
///
/// An MSC4186 sliding-sync `pos` is accepted too, exactly like a `next_batch`
/// token: it resolves to the stream position its connection frontier names,
/// and only for the user/device/generation it was issued to.
async fn decode_page_token(ctx: &Ctx, session: &Session, token: &str) -> Result<StreamToken> {
    if crate::sliding_sync::is_pos(token) {
        let device_id = session
            .device_id
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        return crate::sliding_sync::pos_to_stream_token(
            ctx,
            session.user_id.as_str(),
            &device_id,
            token,
        )
        .await;
    }
    StreamToken::decode(token, &stream_instances(ctx).await?).map_err(token_error)
}

/// Encode a pagination token as a full [`StreamToken`], carrying `template`'s
/// non-room keys forward (Synapse
/// `from_token.copy_and_replace(StreamKeyType.ROOM, next_key)`). `None` in
/// `template` means `StreamToken.START` — every other key zero.
async fn encode_page_token(
    ctx: &Ctx,
    room: &RoomStreamToken,
    template: Option<&StreamToken>,
) -> Result<String> {
    let mut token = template.cloned().unwrap_or_default();
    token.room_key = room.clone();
    token
        .encode(&stream_instances(ctx).await?)
        .map_err(token_error)
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

// ---------------------------------------------------------------------------
// event shaping: serialization and the visibility gate
// ---------------------------------------------------------------------------

/// Client-format JSON for one persisted event, with no unsigned extras.
fn event_json(event: &StoredEvent) -> Result<Value> {
    message::wire_stored(event, &Default::default())
}

/// MSC2815's opt-in flag, including its unstable name. The experimental flag
/// is advertised in `/versions`; when enabled, only server admins and users
/// with the room's redact power level may reveal original content.
pub(crate) async fn include_unredacted_content(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    user_id: &str,
    room_id: &str,
) -> Result<bool> {
    let requested = query_param(request, "include_unredacted_content") == Some("true")
        || query_param(request, "org.matrix.msc2815.include_unredacted_content") == Some("true");
    if !requested {
        return Ok(false);
    }
    if !ctx.config.msc2815_enabled {
        return Err(ApiError::unrecognized(
            "include_unredacted_content is not enabled on this server",
        ));
    }
    if shitpost_data::repo::accounts::is_server_admin(&ctx.database, user_id).await? {
        return Ok(true);
    }
    let state = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?
    .into_iter()
    .map(|((event_type, state_key), event_id)| ((event_type, state_key), event_id.to_string()))
    .collect::<shitpost_core::types::StateMap<_>>();
    let user_level = event_auth::user_power_level(ctx, user_id, &state).await?;
    let redact_level = event_auth::named_power_level(ctx, "redact", 50, &state).await?;
    if user_level < redact_level {
        return Err(ApiError::forbidden(
            "You do not have permission to read unredacted content",
        ));
    }
    Ok(true)
}

/// Restore the original content of a redacted event from its stored PDU.
/// An event already held in unredacted form needs no database lookup.
pub(crate) async fn restore_unredacted_content(
    ctx: &Ctx,
    event: &StoredEvent,
    value: &mut Value,
) -> Result<()> {
    if !event.event.is_redacted() {
        return Ok(());
    }
    let event_id = event.event.event_id();
    let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
    else {
        return Ok(());
    };
    let original: Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("event_json {event_id}: {error}")))?;
    if let Some(content) = original.get("content") {
        value["content"] = content.clone();
    }
    Ok(())
}

/// The `unsigned` additions the read side contributes (Synapse's
/// `unsigned_additions`): `age`, `prev_content`, `m.relations` bundles, and
/// `redacted_because` for an event already stored in its censored form.
async fn unsigned_extras(
    ctx: &Ctx,
    user_id: &str,
    events: &[StoredEvent],
) -> Result<HashMap<String, message::UnsignedExtras>> {
    let now = shitpost_data::repo::auth::now_ms();
    let ids: Vec<String> = events
        .iter()
        .map(|event| event.event.event_id().to_string())
        .collect();
    let redactions = shitpost_data::repo::relations::get_redactions_for_events(&ctx.database, &ids)
        .await
        .map_err(db)?;
    // Finalised delayed events carry their delay id to the requester only
    // (MSC4140 `unsigned.delay_id`); everyone else sees a normal event.
    let delayed = shitpost_data::repo::delayed_events::get_by_event_ids(&ctx.database, &ids)
        .await
        .map_err(db)?;

    let mut out: HashMap<String, message::UnsignedExtras> = HashMap::new();
    for event in events {
        let event_id = event.event.event_id().to_string();
        let mut extras = serde_json::Map::new();
        let ts = event_auth::millis_as_i64(event.event.origin_server_ts());
        extras.insert("age".to_owned(), json!(now.saturating_sub(ts)));
        if let Some((owner, delay_id)) = delayed.get(&event_id)
            && owner == user_id
        {
            extras.insert("delay_id".to_owned(), json!(delay_id));
            extras.insert("org.matrix.msc4140.delay_id".to_owned(), json!(delay_id));
        }

        // `unsigned.prev_content` for state events (Synapse stores it at
        // persist time; recomputed here from the timeline).
        if event.event.event_type() != ruma::events::TimelineEventType::RoomCreate {
            let json = event_json(event)?;
            if let Some(state_key) = json.get("state_key").and_then(|v| v.as_str()) {
                let event_type = json.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(prev_id) = shitpost_data::repo::relations::get_prev_state_event_id(
                    &ctx.database,
                    event.event.room_id().as_str(),
                    event_type,
                    state_key,
                    event.stream_ordering,
                )
                .await
                .map_err(db)?
                    && let Some(prev) =
                        shitpost_data::repo::events::get_event(&ctx.database, &prev_id)
                            .await
                            .map_err(db)?
                {
                    let prev_json = event_json(&prev)?;
                    if let Some(content) = prev_json.get("content") {
                        extras.insert("prev_content".to_owned(), content.clone());
                    }
                }
            }
        }

        // Bundled aggregations (Synapse `get_bundled_aggregations`).
        if let Some(bundles) = bundled_aggregations(ctx, user_id, event).await? {
            let mut relations = serde_json::Map::new();
            for (rel_type, value) in bundles {
                relations.insert(rel_type, value);
            }
            extras.insert("m.relations".to_owned(), Value::Object(relations));
        }

        // `redacted_because` for events whose stored JSON is already the
        // censored form (the persist path rewrites `event_json.json`).
        if event.event.is_redacted()
            && let Some(redaction_id) = redactions.get(&event_id)
            && let Some(redaction) =
                shitpost_data::repo::events::get_event(&ctx.database, redaction_id)
                    .await
                    .map_err(db)?
        {
            let stub = event_json(&redaction)?;
            extras.insert(
                "redacted_because".to_owned(),
                json!({
                    "event_id": stub.get("event_id"),
                    "sender": stub.get("sender"),
                    "origin_server_ts": stub.get("origin_server_ts"),
                    "type": stub.get("type"),
                }),
            );
        }
        out.insert(event_id, extras);
    }
    Ok(out)
}

/// Synapse `RelationsHandler.get_bundled_aggregations` (relations.py:418-554)
/// for one event: the `m.thread` summary, the `m.replace` edit and the
/// `m.reference` chunk. State events and events that are themselves relations
/// get nothing (Synapse skips them).
async fn bundled_aggregations(
    ctx: &Ctx,
    user_id: &str,
    event: &StoredEvent,
) -> Result<Option<Vec<(String, Value)>>> {
    let json = event_json(event)?;
    if json.get("state_key").is_some() {
        return Ok(None);
    }
    let event_id = event.event.event_id().to_string();
    let parent = json
        .get("content")
        .and_then(|c| c.get("m.relates_to"))
        .and_then(|r| r.get("event_id"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let rel_type = json
        .get("content")
        .and_then(|c| c.get("m.relates_to"))
        .and_then(|r| r.get("rel_type"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    // An annotation or replacement may not carry a bundle of its own.
    if matches!(
        rel_type.as_deref(),
        Some("m.annotation") | Some("m.replace")
    ) {
        return Ok(None);
    }
    // An event that relates to another is not a thread root.
    let is_relating = parent.is_some();

    let mut bundles = Vec::new();
    if !is_relating {
        let summaries = shitpost_data::repo::relations::get_thread_summaries(
            &ctx.database,
            std::slice::from_ref(&event_id),
        )
        .await
        .map_err(db)?;
        if let Some(summary) = summaries.get(&event_id) {
            let latest =
                shitpost_data::repo::events::get_event(&ctx.database, &summary.latest_event_id)
                    .await
                    .map_err(db)?;
            // Synapse `get_bundled_aggregations` subtracts the requester's
            // ignored users' replies from the thread count, and derives
            // participation from the whole thread (the root's sender plus
            // every earlier reply), not just the latest reply.
            let ignored = shitpost_data::repo::relations::get_ignored_users(&ctx.database, user_id)
                .await
                .map_err(db)?;
            let mut count = summary.count;
            if !ignored.is_empty() {
                let per_user = shitpost_data::repo::relations::get_threaded_messages_per_user(
                    &ctx.database,
                    std::slice::from_ref(&event_id),
                    &ignored,
                )
                .await
                .map_err(db)?;
                count -= per_user
                    .iter()
                    .filter(|((thread, _), _)| thread == &event_id)
                    .map(|(_, replies)| *replies)
                    .sum::<i64>();
            }
            let participated = shitpost_data::repo::relations::get_threads_participated(
                &ctx.database,
                std::slice::from_ref(&event_id),
                user_id,
            )
            .await
            .map_err(db)?;
            let mut thread = json!({
                "count": count,
                "current_user_participated":
                    event.event.sender() == user_id
                        || participated.contains(&event_id)
                        || latest
                            .as_ref()
                            .is_some_and(|e| e.event.sender() == user_id),
            });
            if let Some(latest) = latest {
                // The bundled `latest_event` is folded with the base unsigned
                // additions only (age, prev_content) — not its own
                // `m.relations` bundle, which would recurse back into this
                // function. Synapse bounds the recursion the same way: a
                // thread's latest reply is never itself a thread root.
                let mut extra = message::UnsignedExtras::new();
                let ts = event_auth::millis_as_i64(latest.event.origin_server_ts());
                extra.insert(
                    "age".to_owned(),
                    json!(shitpost_data::repo::auth::now_ms().saturating_sub(ts)),
                );
                thread["latest_event"] = message::wire_stored(&latest, &extra)?;
            }
            bundles.push(("m.thread".to_owned(), thread));
        }

        let references = shitpost_data::repo::relations::get_references_for_events(
            &ctx.database,
            std::slice::from_ref(&event_id),
        )
        .await
        .map_err(db)?;
        if let Some(chunk) = references.get(&event_id) {
            bundles.push((
                "m.reference".to_owned(),
                json!({
                    "chunk": chunk.iter().map(|id| json!({ "event_id": id })).collect::<Vec<_>>(),
                }),
            ));
        }
    }

    // The applicable edit, only when the edit's sender matches the original's.
    if !event.event.is_redacted() {
        let edits = shitpost_data::repo::relations::get_applicable_edits(
            &ctx.database,
            std::slice::from_ref(&event_id),
        )
        .await
        .map_err(db)?;
        if let Some(edit_id) = edits.get(&event_id) {
            let senders = shitpost_data::repo::relations::get_event_senders(
                &ctx.database,
                std::slice::from_ref(edit_id),
            )
            .await
            .map_err(db)?;
            let edit_sender = senders.get(edit_id).map(String::as_str);
            if edit_sender == Some(event.event.sender().as_str())
                && let Some(edit) = shitpost_data::repo::events::get_event(&ctx.database, edit_id)
                    .await
                    .map_err(db)?
            {
                bundles.push((
                    "m.replace".to_owned(),
                    json!({
                        "event_id": edit.event.event_id(),
                        "origin_server_ts":
                            event_auth::millis_as_i64(edit.event.origin_server_ts()),
                        "sender": edit.event.sender(),
                    }),
                ));
            }
        }
    }

    if bundles.is_empty() {
        return Ok(None);
    }
    Ok(Some(bundles))
}

/// Serialize a page of events into client format, with the unsigned extras.
/// The raw JSON is cast to whatever `Raw<T>` the response field wants
/// (`AnyTimelineEvent` for /messages, `AnyMessageLikeEvent` for the relation
/// pages, `AnyStateEvent` for `state`) — the fold is the same.
async fn serialize_events<T>(
    ctx: &Ctx,
    user_id: &str,
    events: &[StoredEvent],
    include_unredacted_content: bool,
) -> Result<Vec<Raw<T>>> {
    let extras = unsigned_extras(ctx, user_id, events).await?;
    let mut serialized = Vec::with_capacity(events.len());
    for event in events {
        let extra = extras
            .get(event.event.event_id().as_str())
            .cloned()
            .unwrap_or_default();
        let mut value = message::wire_stored(event, &extra)?;
        if include_unredacted_content {
            restore_unredacted_content(ctx, event, &mut value).await?;
        }
        // MSC4140: a delayed event SHOULD NOT carry
        // `unsigned.transaction_id`; its txn id is the delay id's twin.
        if extra.contains_key("delay_id")
            && let Some(unsigned) = value.get_mut("unsigned").and_then(Value::as_object_mut)
        {
            unsigned.remove("transaction_id");
        }
        let raw = serde_json::value::to_raw_value(&value)
            .map_err(|error| ApiError::internal_error(format!("event raw: {error}")))?;
        serialized.push(Raw::<serde_json::Value>::from_json(raw).cast_unchecked());
    }
    Ok(serialized)
}

async fn serialize_state_events(
    ctx: &Ctx,
    user_id: &str,
    events: &[StoredEvent],
    include_unredacted_content: bool,
) -> Result<Vec<Raw<ruma::events::AnyStateEvent>>> {
    serialize_events(ctx, user_id, events, include_unredacted_content).await
}

/// Drop the events `user_id` may not see in `room_id`.
///
/// Synapse `visibility.py:filter_and_transform_events_for_client`, the shared
/// cut in [`crate::visibility`]: per-event history visibility and membership
/// at the event, plus ignored-user pruning. `membership`/`member_event_id` are
/// only consulted to derive the peeking flag.
async fn filter_events_for_client(
    ctx: &Ctx,
    user_id: &str,
    _room_id: &str,
    events: Vec<StoredEvent>,
    _membership: Option<&str>,
    member_event_id: Option<&str>,
) -> Result<Vec<StoredEvent>> {
    visibility::filter_events_for_client(
        ctx,
        user_id,
        events,
        visibility::is_peeking(member_event_id),
        &HashSet::new(),
    )
    .await
}

/// Synapse `Filter` over a page of events, applied *after* the SQL filter
/// (which already counted only matching rows toward `limit`). This is the
/// in-memory half: glob type patterns the SQL `LIKE` also covers are
/// re-checked here so a malformed stored row can never leak through.
fn apply_room_filter(
    filter: &ruma::api::client::filter::RoomEventFilter,
    events: Vec<StoredEvent>,
) -> Result<Vec<StoredEvent>> {
    Ok(events
        .into_iter()
        .filter(|event| {
            let json = match event_json(event) {
                Ok(json) => json,
                Err(_) => return false,
            };
            let event_type = json.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let sender = json.get("sender").and_then(|v| v.as_str()).unwrap_or("");
            let has_url = json
                .get("content")
                .and_then(|content| content.get("url"))
                .is_some();

            if filter
                .not_types
                .iter()
                .any(|pattern| type_matches(pattern, event_type))
            {
                return false;
            }
            if let Some(types) = &filter.types
                && !types
                    .iter()
                    .any(|pattern| type_matches(pattern, event_type))
            {
                return false;
            }
            if filter
                .not_senders
                .iter()
                .any(|blocked| blocked.as_str() == sender)
            {
                return false;
            }
            if let Some(senders) = &filter.senders
                && !senders.iter().any(|allowed| allowed.as_str() == sender)
            {
                return false;
            }
            if let Some(rooms) = &filter.rooms
                && !rooms
                    .iter()
                    .any(|room| room.as_str() == event.event.room_id())
            {
                return false;
            }
            if filter
                .not_rooms
                .iter()
                .any(|blocked| blocked.as_str() == event.event.room_id())
            {
                return false;
            }
            match filter.url_filter {
                Some(ruma::api::client::filter::UrlFilter::EventsWithoutUrl) if has_url => {
                    return false;
                }
                Some(ruma::api::client::filter::UrlFilter::EventsWithUrl) if !has_url => {
                    return false;
                }
                _ => {}
            }
            true
        })
        .collect())
}

/// The SQL half of a client filter (Synapse `stream.py:filter_to_clause`),
/// pushed into the pagination query so `limit` counts matching events.
///
/// `labels` carries the MSC2326 fields ruma's `RoomEventFilter` does not
/// model; they are lifted out of the raw request JSON by
/// [`label_filter_from_query`] and land in the shared
/// `RoomEventFilterSql` (the single labels SQL implementation).
fn filter_to_sql(
    filter: &ruma::api::client::filter::RoomEventFilter,
    labels: &LabelFilter,
) -> shitpost_data::repo::relations::RoomEventFilterSql {
    let mut sql = shitpost_data::repo::relations::RoomEventFilterSql::default();
    if let Some(types) = &filter.types {
        sql.types = Some(types.iter().map(|t| t.to_string()).collect());
    }
    sql.not_types = filter.not_types.iter().map(|t| t.to_string()).collect();
    if let Some(senders) = &filter.senders {
        sql.senders = Some(senders.iter().map(|s| s.to_string()).collect());
    }
    sql.not_senders = filter.not_senders.iter().map(|s| s.to_string()).collect();
    if let Some(rooms) = &filter.rooms {
        sql.rooms = Some(rooms.iter().map(|r| r.to_string()).collect());
    }
    sql.not_rooms = filter.not_rooms.iter().map(|r| r.to_string()).collect();
    sql.contains_url = match filter.url_filter {
        Some(ruma::api::client::filter::UrlFilter::EventsWithUrl) => Some(true),
        Some(ruma::api::client::filter::UrlFilter::EventsWithoutUrl) => Some(false),
        None => None,
    };
    sql.labels = labels.labels.clone();
    // Synapse stream.py:536-538 applies ONLY the positive `labels` clause in
    // SQL — "applying the not_labels filter via a SQL query is non-trivial.
    // Instead, we let event_filter.check_fields apply it" AFTER the query
    // (handlers/pagination.py:686). So `not_labels` must NOT reach the SQL:
    // it would shrink the row count behind `LIMIT`, moving the page's `end`
    // token and `limited` flag off Synapse's (which truncate the raw rows
    // first and only then drop the labelled ones). It is applied by
    // [`apply_label_filter`] on the fetched page instead.
    sql
}

/// MSC2326 `labels` / `not_labels` out of the request, which ruma's
/// `RoomEventFilter` drops (it has no such fields). Synapse reads the
/// `org.matrix.labels` / `org.matrix.not_labels` spellings
/// (`api/filtering.py:349-350`); bare `labels` / `not_labels` keys are ignored,
/// matching Synapse.
///
/// This is Synapse `Filter`'s labels pair (`api/filtering.py:349-350`), so it
/// is the shared [`crate::sync::filter::LabelRule`].
type LabelFilter = crate::sync::filter::LabelRule;

/// Synapse `Filter.check_fields`' `labels` / `not_labels` matchers
/// (api/filtering.py:446-456) applied to a fetched page — the
/// `event_filter.filter(events)` step pagination.py:686 runs AFTER the store
/// has already truncated the rows to `limit` and picked the `end` token.
///
/// `labels` keeps only events carrying one of the listed labels (an explicit
/// empty allowlist rejects EVERY event, Synapse `not any([])`); `not_labels`
/// drops events carrying any of the listed labels. Labels come from the
/// durable `event_labels` rows, the mirror of `content["org.matrix.labels"]`.
async fn apply_label_filter(
    ctx: &Ctx,
    labels: &LabelFilter,
    events: Vec<StoredEvent>,
) -> Result<Vec<StoredEvent>> {
    if labels.labels.is_none() && labels.not_labels.is_empty() {
        return Ok(events);
    }
    // Synapse api/filtering.py:453-456: an explicit empty allowlist matches
    // nothing (`allowed_values is not None and not any([])` is False).
    if labels
        .labels
        .as_deref()
        .is_some_and(|allowed| allowed.is_empty())
    {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        let event_labels = shitpost_data::repo::events::get_labels_for_event(
            &ctx.database,
            event.event.event_id().as_str(),
        )
        .await
        .map_err(db)?;
        if !labels.matches(&event_labels) {
            continue;
        }
        out.push(event);
    }
    Ok(out)
}

/// Pull the labels filter out of a `filter=` query parameter (a URL-encoded
/// JSON `RoomEventFilter`) before ruma decodes — and drops — it.
///
/// Synapse decodes `filter=` as JSON at the REST edge (`parse_filter`), so a
/// non-object body and a non-array `org.matrix.labels` / `not_labels` are both
/// `400 M_INVALID_PARAM` (`Filtering.check_valid_filter`).
fn label_filter_from_query(query: &str) -> Result<LabelFilter> {
    let raw = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == "filter")
        .map(|(_, value)| crate::sync::percent_decode(value));
    let Some(raw) = raw else {
        return Ok(LabelFilter::default());
    };
    let value = serde_json::from_str::<serde_json::Value>(&raw)
        .map_err(|error| ApiError::invalid_param(format!("Invalid filter JSON: {error}")))?;
    if !value.is_object() {
        return Err(ApiError::invalid_param("Filter must be a JSON object"));
    }
    crate::sync::filter::validate_labels_value(&value)?;
    let (labels, not_labels) = crate::sync::filter::labels_from_value(&value);
    Ok(LabelFilter { labels, not_labels })
}

/// MSC3440 `related_by_senders` / `related_by_rel_types` out of the same raw
/// `filter=` query value [`label_filter_from_query`] reads (ruma drops them).
fn related_by_from_query(query: &str) -> (Vec<String>, Vec<String>) {
    let raw = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == "filter")
        .map(|(_, value)| crate::sync::percent_decode(value));
    let Some(raw) = raw else {
        return (Vec::new(), Vec::new());
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (Vec::new(), Vec::new());
    };
    let list = |key: &str| -> Vec<String> {
        value
            .get(key)
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    (list("related_by_senders"), list("related_by_rel_types"))
}

/// Keep only events that have at least one relation from `senders` of
/// `rel_types` (Synapse `Filter._check_fields`, backing MSC3440). Empty
/// lists restrict nothing.
async fn apply_related_by_filter(
    ctx: &Ctx,
    related_by: &(Vec<String>, Vec<String>),
    events: Vec<StoredEvent>,
) -> Result<Vec<StoredEvent>> {
    let (senders, rel_types) = related_by;
    if senders.is_empty() && rel_types.is_empty() {
        return Ok(events);
    }
    let ids: Vec<String> = events
        .iter()
        .map(|event| event.event.event_id().to_string())
        .collect();
    let with_relations = shitpost_data::repo::relations::events_have_relations(
        &ctx.database,
        &ids,
        senders,
        rel_types,
    )
    .await
    .map_err(db)?;
    Ok(events
        .into_iter()
        .filter(|event| with_relations.contains(event.event.event_id().as_str()))
        .collect())
}

/// Synapse's `m.room.message`-style type filter: exact match, or a trailing
/// `*` prefix match (`m.room.*`).
fn type_matches(pattern: &str, event_type: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => event_type.starts_with(prefix),
        None => pattern == event_type,
    }
}

/// Paginate one room's events by `(topological_ordering, stream_ordering)`
/// (Synapse `_paginate_room_events_by_topological_ordering_txn`), with the
/// client filter pushed into the query.
async fn paginate_topological(
    ctx: &Ctx,
    room_id: &str,
    from: Option<(Option<i64>, i64)>,
    to: Option<(Option<i64>, i64)>,
    forward: bool,
    limit: i64,
    filter: Option<&shitpost_data::repo::relations::RoomEventFilterSql>,
) -> Result<(Vec<StoredEvent>, (Option<i64>, i64), bool)> {
    let (rows, next, limited) =
        shitpost_data::repo::relations::paginate_room_events_by_topological_ordering(
            &ctx.database,
            room_id,
            from,
            to,
            forward,
            limit,
            filter,
        )
        .await
        .map_err(db)?;
    let ids: Vec<String> = rows.iter().map(|(id, _, _)| id.clone()).collect();
    let mut events = fetch_events(ctx, &ids).await?;
    // fetch_events preserves request order, which is the query's order.
    if events.len() != rows.len() {
        // A missing row (race with a purge) is dropped rather than shifting
        // positions; the token still points at the last row we saw.
        events.retain(|event| ids.iter().any(|id| id == event.event.event_id().as_str()));
    }
    Ok((events, next, limited))
}

/// `(topo, stream)` of a [`RoomStreamToken`] for the two-column pagination
/// bounds. A live token has no topological part and bounds the stream only.
fn topo_bound(token: &RoomStreamToken) -> (Option<i64>, i64) {
    (token.topological, token.stream)
}

/// The pagination bound of the last event of a page — Synapse
/// `generate_next_token` (stream.py:2381-2387) reads it off `rows[-1]` after
/// `rows = rows[:limit]`, with the backwards `stream - 1` convention the
/// shared topological paginator uses. Used when a page is truncated after
/// the over-fetch of stream.py:2295-2296.
fn page_bound_of_last(events: &[StoredEvent], forward: bool) -> (Option<i64>, i64) {
    let last = events.last().expect("truncated page is non-empty");
    let stream = if forward {
        last.stream_ordering
    } else {
        last.stream_ordering - 1
    };
    (Some(last.topological_ordering), stream)
}

/// A [`RoomStreamToken`] from a two-column pagination bound.
fn room_token_from_bound(bound: (Option<i64>, i64)) -> RoomStreamToken {
    RoomStreamToken {
        topological: bound.0,
        stream: bound.1,
        instance_map: Default::default(),
    }
}

// ---------------------------------------------------------------------------
// getRelatingEvents
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/rooms/{roomId}/relations/{eventId}` — getRelatingEvents
///
/// Synapse: synapse/rest/client/relations.py:RelationPaginationServlet +
/// synapse/handlers/relations.py:get_relations.
#[allow(unused_variables)]
pub async fn get_relating_events(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<get_relating_events::v1::Request>(
        request,
        "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}",
    )?;
    relate_page(
        ctx,
        &session,
        request.room_id,
        request.event_id,
        None,
        None,
        request.limit,
        request.from,
        request.to,
        request.dir,
        request.recurse,
    )
    .await
}

/// `GET /_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}` — getRelatingEventsWithRelType
///
/// Synapse: synapse/rest/client/relations.py:RelationPaginationServlet +
/// synapse/handlers/relations.py:get_relations.
#[allow(unused_variables)]
pub async fn get_relating_events_with_rel_type(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<get_relating_events_with_rel_type::v1::Request>(
        request,
        "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}/{rel_type}",
    )?;
    relate_page(
        ctx,
        &session,
        request.room_id,
        request.event_id,
        Some(request.rel_type.to_string()),
        None,
        request.limit,
        request.from,
        request.to,
        request.dir,
        request.recurse,
    )
    .await
}

/// `GET /_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}/{eventType}` — getRelatingEventsWithRelTypeAndEventType
///
/// Synapse: synapse/rest/client/relations.py:RelationPaginationServlet +
/// synapse/handlers/relations.py:get_relations.
#[allow(unused_variables)]
pub async fn get_relating_events_with_rel_type_and_event_type(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<get_relating_events_with_rel_type_and_event_type::v1::Request>(
        request,
        "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}/{rel_type}/{event_type}",
    )?;
    relate_page(
        ctx,
        &session,
        request.room_id,
        request.event_id,
        Some(request.rel_type.to_string()),
        Some(request.event_type.to_string()),
        request.limit,
        request.from,
        request.to,
        request.dir,
        request.recurse,
    )
    .await
}

/// The body shared by the three relation pages (Synapse
/// `RelationsHandler.get_relations`, relations.py:75-188).
#[allow(clippy::too_many_arguments)] // mirrors the Synapse argument set
async fn relate_page(
    ctx: &Ctx,
    session: &Session,
    room_id: ruma::OwnedRoomId,
    event_id: OwnedEventId,
    relation_type: Option<String>,
    event_type: Option<String>,
    limit: Option<ruma::UInt>,
    from: Option<String>,
    to: Option<String>,
    dir: Direction,
    recurse: bool,
) -> Result<Response> {
    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        room_id.as_str(),
        session.user_id.as_str(),
        true,
    )
    .await?;

    // Synapse: the parent event must exist and be visible, else 404
    // "Unknown parent event." / 403.
    let parent = shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
        .filter(|event| event.event.room_id() == room_id)
        .ok_or_else(|| ApiError::not_found("Unknown parent event."))?;
    let visible = filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        room_id.as_str(),
        vec![parent.clone()],
        Some(&membership),
        member_event_id.as_deref(),
    )
    .await?;
    if visible.is_empty() {
        return Err(ApiError::forbidden(
            "You don't have permission to access that event.",
        ));
    }

    // The default page is 5 (Synapse's PaginationConfig default here).
    let limit = limit
        .map(|limit| i64::try_from(u64::from(limit)).unwrap_or(5))
        .unwrap_or(5);
    let forward = dir != Direction::Backward;
    let from_bound = match &from {
        Some(token) => {
            let token = decode_page_token(ctx, session, token).await?;
            Some(topo_bound(&token.room_key))
        }
        None => None,
    };
    let to_bound = match &to {
        Some(token) => {
            let token = decode_page_token(ctx, session, token).await?;
            Some(topo_bound(&token.room_key))
        }
        None => None,
    };

    let parent_is_redacted = parent.event.is_redacted();
    let (rows, next) = shitpost_data::repo::relations::get_relations_for_event(
        &ctx.database,
        event_id.as_str(),
        relation_type.as_deref(),
        event_type.as_deref(),
        limit,
        forward,
        from_bound,
        to_bound,
        recurse,
    )
    .await
    .map_err(db)?;

    // `prev_batch` names the position immediately *before* the first returned
    // relation (the page's own start, not the live request `from`), so a
    // client can resume in either direction. The data layer walks relation
    // pages by `(topological, stream)`; the preceding position subtracts one
    // from the first row's stream.
    let prev_bound = rows.first().map(|row| {
        (
            Some(row.topological_ordering),
            row.stream_ordering.saturating_sub(1),
        )
    });

    // Synapse drops `m.replace` rows of an already-redacted parent (they
    // would leak the original content).
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|row| !(parent_is_redacted && row.relation_type == "m.replace"))
        .collect();

    let ids: Vec<String> = rows.iter().map(|row| row.event_id.clone()).collect();
    let events = fetch_events(ctx, &ids).await?;
    let filtered = filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        room_id.as_str(),
        events,
        Some(&membership),
        member_event_id.as_deref(),
    )
    .await?;
    let chunk = serialize_events(ctx, session.user_id.as_str(), &filtered, false).await?;

    let mut response = get_relating_events::v1::Response::new(chunk);
    // Keep Synapse's advertised minimum depth for wire compatibility; the
    // traversal itself now continues through the complete reachable graph.
    if recurse {
        response.recursion_depth = Some(3u32.into());
    }
    if let Some(next) = next {
        let room = room_token_from_bound(next);
        response.next_batch = Some(encode_page_token(ctx, &room, None).await?);
    }
    if let Some(prev) = prev_bound {
        let room = room_token_from_bound(prev);
        response.prev_batch = Some(encode_page_token(ctx, &room, None).await?);
    }
    respond(response)
}

// ---------------------------------------------------------------------------
// getThreadRoots
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/rooms/{roomId}/threads` — getThreadRoots
///
/// Synapse: synapse/rest/client/relations.py:ThreadsServlet +
/// synapse/handlers/relations.py:get_threads.
pub async fn get_thread_roots(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    deny_guest(&session)?;
    let request = parse_request::<get_threads::v1::Request>(
        request,
        "/_matrix/client/v1/rooms/{room_id}/threads",
    )?;

    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        true,
    )
    .await?;

    let limit = request
        .limit
        .map(|limit| u32::try_from(u64::from(limit)).unwrap_or(u32::MAX))
        .unwrap_or(5)
        .min(100);
    let from_token = request
        .from
        .as_deref()
        .and_then(shitpost_data::repo::threads::parse_threads_next_batch);
    if request.from.is_some() && from_token.is_none() {
        return Err(ApiError::invalid_param("Invalid pagination token"));
    }

    let (roots, next_batch) = shitpost_data::repo::threads::get_threads(
        &ctx.database,
        request.room_id.as_str(),
        from_token,
        limit,
    )
    .await
    .map_err(db)?;

    let root_ids: Vec<String> = roots.iter().map(|row| row.thread_id.clone()).collect();
    let mut events = Vec::new();
    for event in shitpost_data::repo::events::get_events_as_list(&ctx.database, &root_ids)
        .await
        .map_err(db)?
        .into_iter()
        .flatten()
    {
        events.push(event);
    }

    if matches!(
        request.include,
        get_threads::v1::IncludeThreads::Participated
    ) {
        // Synapse seeds participation with "the requester sent the root" and
        // unions `get_threads_participated` — threads the requester replied
        // into even when they did not start them (relations.py:593-606).
        let participated = shitpost_data::repo::relations::get_threads_participated(
            &ctx.database,
            &root_ids,
            session.user_id.as_str(),
        )
        .await
        .map_err(db)?;
        events.retain(|event| {
            event.event.sender() == session.user_id.as_str()
                || participated.contains(event.event.event_id().as_str())
        });
    }

    let filtered = filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        request.room_id.as_str(),
        events,
        Some(&membership),
        member_event_id.as_deref(),
    )
    .await?;

    let chunk = serialize_events(ctx, session.user_id.as_str(), &filtered, false).await?;
    let mut response = get_threads::v1::Response::new(chunk);
    response.next_batch =
        next_batch.map(|token| shitpost_data::repo::threads::format_threads_next_batch(&token));
    respond(response)
}

// ---------------------------------------------------------------------------
// getEventByTimestamp
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event` — getEventByTimestamp
///
/// Synapse: synapse/rest/client/room.py:TimestampLookupRestServlet +
/// synapse/handlers/room.py:TimestampLookupHandler.get_event_for_timestamp
/// (minus the federation gap-asking half, which is out of scope).
pub async fn get_event_by_timestamp(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    deny_guest(&session)?;
    let request = parse_request::<get_event_by_timestamp::v1::Request>(
        request,
        "/_matrix/client/v1/rooms/{room_id}/timestamp_to_event",
    )?;

    event_auth::check_user_in_room_or_world_readable(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        false,
    )
    .await?;

    let ts = event_auth::millis_as_i64(request.ts);
    let event_id = shitpost_data::repo::events::get_event_id_for_timestamp(
        &ctx.database,
        request.room_id.as_str(),
        ts,
        request.dir,
    )
    .await
    .map_err(db)?;

    let Some(event_id) = event_id else {
        // Nothing local: ask the room's resident servers, as Synapse's
        // gap-asking half does.
        if let Some((event_id, origin_server_ts)) =
            remote_timestamp(ctx, request.room_id.as_str(), ts, request.dir).await?
        {
            return respond(get_event_by_timestamp::v1::Response::new(
                event_id,
                ruma::MilliSecondsSinceUnixEpoch(ruma::UInt::new_saturating(
                    origin_server_ts.max(0) as u64,
                )),
            ));
        }
        return Err(ApiError::not_found(format!(
            "Unable to find event from {ts} in direction {}",
            match request.dir {
                Direction::Forward => "f",
                Direction::Backward => "b",
            }
        )));
    };
    let event = shitpost_data::repo::events::get_event(&ctx.database, &event_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unable to find event"))?;

    respond(get_event_by_timestamp::v1::Response::new(
        event_id
            .parse()
            .map_err(|error| ApiError::internal_error(format!("stored event_id: {error}")))?,
        event.event.origin_server_ts(),
    ))
}

/// Hosts tried for one remote timestamp lookup.
const TIMESTAMP_REMOTE_ATTEMPTS: usize = 3;

/// Percent-encode one path segment.
fn encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// `GET /_matrix/federation/v1/timestamp_to_event/{roomId}` against the
/// room's resident servers: the first hit wins.
async fn remote_timestamp(
    ctx: &Ctx,
    room_id: &str,
    ts: i64,
    direction: Direction,
) -> Result<Option<(OwnedEventId, i64)>> {
    let local = ctx.config.server_name.as_str();
    let mut servers: Vec<String> = Vec::new();
    for user in shitpost_data::repo::rooms::get_users_in_room(&ctx.database, room_id)
        .await
        .map_err(db)?
    {
        let Ok(user) = user.parse::<ruma::OwnedUserId>() else {
            continue;
        };
        let server = user.server_name().as_str();
        if server != local && !servers.iter().any(|seen| seen == server) {
            servers.push(server.to_owned());
        }
    }
    if let Ok(room) = ruma::RoomId::parse(room_id)
        && let Some(server) = room.server_name()
        && server.as_str() != local
        && !servers.iter().any(|seen| seen == server.as_str())
    {
        servers.push(server.as_str().to_owned());
    }

    let dir = if direction == Direction::Forward {
        "f"
    } else {
        "b"
    };
    let uri = format!(
        "/_matrix/federation/v1/timestamp_to_event/{}?ts={ts}&dir={dir}",
        encode_component(room_id)
    );
    for server in servers.into_iter().take(TIMESTAMP_REMOTE_ATTEMPTS) {
        let Ok((200, bytes)) = crate::directory::federation_get(ctx, &server, &uri).await else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if let (Some(event_id), Some(origin_server_ts)) = (
            value["event_id"].as_str(),
            value["origin_server_ts"].as_i64(),
        ) && let Ok(event_id) = event_id.parse::<OwnedEventId>()
        {
            return Ok(Some((event_id, origin_server_ts)));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// tags: getRoomTags / setRoomTag / deleteRoomTag
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/user/{userId}/rooms/{roomId}/tags` — getRoomTags
///
/// Synapse: synapse/rest/client/tags.py:TagListServlet.
pub async fn get_room_tags(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    deny_guest(&session)?;
    let request = parse_request::<get_tags::v3::Request>(
        request,
        "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags",
    )?;
    if request.user_id != session.user_id {
        return Err(ApiError::forbidden("Cannot get tags for other users."));
    }

    let stored = shitpost_data::repo::account_data::get_tags_for_room(
        &ctx.database,
        request.user_id.as_str(),
        request.room_id.as_str(),
    )
    .await
    .map_err(db)?;

    let mut tags = Tags::new();
    for (name, content) in stored {
        let info: TagInfo = serde_json::from_value(content).map_err(|error| {
            ApiError::internal_error(format!("room_tags.content for {name}: {error}"))
        })?;
        tags.insert(TagName::from(name), info);
    }
    respond(get_tags::v3::Response::new(tags))
}

/// `PUT /_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag}` — setRoomTag
///
/// Synapse: synapse/rest/client/tags.py:TagServlet.on_PUT +
/// handlers/account_data.py:add_tag_to_room.
pub async fn set_room_tag(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    deny_guest(&session)?;
    let request = parse_request::<create_tag::v3::Request>(
        request,
        "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags/{tag}",
    )?;
    if request.user_id != session.user_id {
        return Err(ApiError::forbidden("Cannot add tags for other users."));
    }
    // https://spec.matrix.org/v1.19/client-server-api/#events-14
    if request.tag.len() > 255 {
        return Err(ApiError::invalid_param(
            "tag parameter's length is over 255 bytes",
        ));
    }
    event_auth::check_for_any_membership_in_room(
        ctx,
        request.room_id.as_str(),
        request.user_id.as_str(),
    )
    .await?;

    let content = serde_json::to_value(&request.tag_info)
        .map_err(|error| ApiError::internal_error(format!("tag_info: {error}")))?;
    // One transaction: the tag row, its revision row, the account-data stream
    // allocation, and the `stream_positions` watermark commit together
    // (RESOLVED.md `multiwriter-gap-skip`).
    let txn = ctx.database.begin().await.map_err(db)?;
    shitpost_data::repo::account_data::add_tag_to_room_txn(
        &txn,
        request.user_id.as_str(),
        request.room_id.as_str(),
        &request.tag,
        &content,
    )
    .await
    .map_err(db)?;
    txn.commit().await.map_err(db)?;
    respond(create_tag::v3::Response::new())
}

/// `DELETE /_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag}` — deleteRoomTag
///
/// Synapse: synapse/rest/client/tags.py:TagServlet.on_DELETE +
/// handlers/account_data.py:remove_tag_from_room. Deleting a tag that is not
/// there is not an error (Synapse deletes and returns 200 regardless).
pub async fn delete_room_tag(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    deny_guest(&session)?;
    let request = parse_request::<delete_tag::v3::Request>(
        request,
        "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags/{tag}",
    )?;
    if request.user_id != session.user_id {
        return Err(ApiError::forbidden("Cannot add tags for other users."));
    }

    // Same one-transaction contract as `set_room_tag`.
    let txn = ctx.database.begin().await.map_err(db)?;
    shitpost_data::repo::account_data::remove_tag_from_room_txn(
        &txn,
        request.user_id.as_str(),
        request.room_id.as_str(),
        &request.tag,
    )
    .await
    .map_err(db)?;
    txn.commit().await.map_err(db)?;
    respond(delete_tag::v3::Response::new())
}

// ---------------------------------------------------------------------------
// getEventContext
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/rooms/{roomId}/context/{eventId}` — getEventContext
///
/// Synapse: synapse/rest/client/room.py:RoomEventContextServlet +
/// synapse/handlers/room.py:RoomContextHandler.get_event_context.
pub async fn get_event_context(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let room_id_for_unredacted = path_args(
        "/_matrix/client/v3/rooms/{room_id}/context/{event_id}",
        request.uri().path(),
    )?
    .remove(0);
    let include_unredacted_content = include_unredacted_content(
        ctx,
        &request,
        session.user_id.as_str(),
        &room_id_for_unredacted,
    )
    .await?;
    // ruma's `RoomEventFilter` drops MSC2326 labels; read them off the query
    // before the typed parse throws them away.
    let label_filter = label_filter_from_query(request.uri().query().unwrap_or(""))?;
    let request = parse_request::<get_context::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/context/{event_id}",
    )?;

    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        true,
    )
    .await?;

    let event = shitpost_data::repo::events::get_event(&ctx.database, request.event_id.as_str())
        .await
        .map_err(db)?
        .filter(|event| event.event.room_id() == request.room_id)
        .ok_or_else(|| ApiError::not_found("Event not found."))?;

    // The requested event itself is shown only if the user may see it.
    let always: HashSet<String> = [event.event.event_id().to_string()].into_iter().collect();
    let mut visible = visibility::filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        vec![StoredEvent {
            event: event.event.clone(),
            stream_ordering: event.stream_ordering,
            topological_ordering: event.topological_ordering,
            replaces_state: event.replaces_state.clone(),
        }],
        visibility::is_peeking(member_event_id.as_deref()),
        &always,
    )
    .await?;
    if visible.is_empty() {
        return Err(ApiError::forbidden(
            "You don't have permission to access that event.",
        ));
    }
    let target = visible.remove(0);

    // Split `limit` around the target (Synapse: floor(limit / 2) before).
    // The cap is the spec's 100-event context window.
    let limit = (u64::from(request.limit) as i64).min(100);
    let before_limit = limit / 2;
    let after_limit = limit - before_limit;

    // Events around the target, paginated topologically on either side. The
    // backwards walk starts one position before the target so the target
    // itself is not repeated in `events_before` (the forward walk already
    // excludes it: a forward `from` bound is exclusive).
    let target_bound = (Some(target.topological_ordering), target.stream_ordering);
    let before_bound = (
        Some(target.topological_ordering),
        target.stream_ordering - 1,
    );
    let filter_sql = filter_to_sql(&request.filter, &label_filter);
    let (mut before, start_bound, _) = paginate_topological(
        ctx,
        request.room_id.as_str(),
        Some(before_bound),
        None,
        false,
        before_limit,
        Some(&filter_sql),
    )
    .await?;
    let (mut after, end_bound, _) = paginate_topological(
        ctx,
        request.room_id.as_str(),
        Some(target_bound),
        None,
        true,
        after_limit,
        Some(&filter_sql),
    )
    .await?;

    before = apply_room_filter(&request.filter, before)?;
    after = apply_room_filter(&request.filter, after)?;
    // Synapse `event_filter.filter(events)` (the `Filter.check_fields` labels
    // rules `filter_to_clause` leaves out of SQL, stream.py:536-538) — applied
    // to both halves so dropping `not_labels` from the query does not lose it.
    let before = apply_label_filter(ctx, &label_filter, before).await?;
    let after = apply_label_filter(ctx, &label_filter, after).await?;
    let before = filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        request.room_id.as_str(),
        before,
        Some(&membership),
        member_event_id.as_deref(),
    )
    .await?;
    let after = filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        request.room_id.as_str(),
        after,
        Some(&membership),
        member_event_id.as_deref(),
    )
    .await?;

    // State at the last event returned (Synapse's XXX: the last, not the
    // first). Lazy-load narrows it to the members in the page.
    let last_event_id = after
        .last()
        .map(|event| event.event.event_id().to_string())
        .unwrap_or_else(|| event.event.event_id().to_string());
    let lazy_load = !matches!(
        request.filter.lazy_load_options,
        ruma::api::client::filter::LazyLoadOptions::Disabled
    );
    // Synapse applies the same event filter to the state snapshot
    // (handlers/room.py:2143-2144).
    let state = state_for_event(ctx, &last_event_id, lazy_load, &before, &target, &after).await?;
    let state = apply_room_filter(&request.filter, state)?;
    let state = apply_label_filter(ctx, &label_filter, state).await?;

    let mut response = get_context::v3::Response::new();
    response.start = Some(encode_page_token(ctx, &room_token_from_bound(start_bound), None).await?);
    response.end = Some(encode_page_token(ctx, &room_token_from_bound(end_bound), None).await?);
    response.events_before = serialize_events(
        ctx,
        session.user_id.as_str(),
        &before,
        include_unredacted_content,
    )
    .await?;
    response.event = Some(
        serialize_events(
            ctx,
            session.user_id.as_str(),
            std::slice::from_ref(&target),
            include_unredacted_content,
        )
        .await?
        .remove(0),
    );
    response.events_after = serialize_events(
        ctx,
        session.user_id.as_str(),
        &after,
        include_unredacted_content,
    )
    .await?;
    response.state = serialize_state_events(
        ctx,
        session.user_id.as_str(),
        &state,
        include_unredacted_content,
    )
    .await?;
    respond(response)
}

/// The state snapshot `/context` returns: everything at `event_id`, narrowed
/// to the page's senders when the filter lazy-loads members (Synapse
/// `StateFilter.from_lazy_load_member_list`).
async fn state_for_event(
    ctx: &Ctx,
    event_id: &str,
    lazy_load: bool,
    before: &[StoredEvent],
    target: &StoredEvent,
    after: &[StoredEvent],
) -> Result<Vec<StoredEvent>> {
    let mut filter = shitpost_core::types::StateFilter::default();
    if lazy_load {
        let senders: Vec<String> = before
            .iter()
            .chain(std::iter::once(target))
            .chain(after)
            .map(|event| event.event.sender().to_string())
            .collect();
        filter.types = senders
            .iter()
            .map(|sender| (Some("m.room.member".to_owned()), Some(sender.clone())))
            .collect();
    }

    let state_ids =
        shitpost_data::repo::state::get_state_ids_for_event(&ctx.database, event_id, filter)
            .await
            .map_err(|error| match error {
                shitpost_data::sea_orm::DbErr::RecordNotFound(_) => {
                    ApiError::not_found("Event not found.")
                }
                other => db(other),
            })?;
    let ids: Vec<String> = state_ids.values().map(|id| id.to_string()).collect();
    fetch_events(ctx, &ids).await
}

// ---------------------------------------------------------------------------
// getRoomEvents
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/rooms/{roomId}/messages` — getRoomEvents
///
/// Synapse: synapse/rest/client/room.py:RoomMessageListRestServlet +
/// synapse/handlers/pagination.py:get_messages (minus federation backfill).
pub async fn get_room_events(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let room_id_for_unredacted = path_args(
        "/_matrix/client/v3/rooms/{room_id}/messages",
        request.uri().path(),
    )?
    .remove(0);
    let include_unredacted_content = include_unredacted_content(
        ctx,
        &request,
        session.user_id.as_str(),
        &room_id_for_unredacted,
    )
    .await?;
    // ruma's `RoomEventFilter` drops MSC2326 labels; read them off the query
    // before the typed parse throws them away.
    let label_filter = label_filter_from_query(request.uri().query().unwrap_or(""))?;
    let related_by = related_by_from_query(request.uri().query().unwrap_or(""));
    let request = parse_request::<get_message_events::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/messages",
    )?;

    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        true,
    )
    .await?;

    // Synapse's PaginationConfig: `from`/`to` are full StreamTokens.
    let from_token = match &request.from {
        Some(token) => decode_page_token(ctx, &session, token).await?,
        // Synapse: no `from` means "the end of history" — a historical token
        // at the room's current position when going backwards, the start of
        // the stream when going forwards.
        None => {
            let room_key = match request.dir {
                Direction::Backward => {
                    shitpost_data::repo::events::get_current_room_stream_token_for_room_id(
                        &ctx.database,
                        request.room_id.as_str(),
                    )
                    .await
                    .map_err(db)?
                }
                Direction::Forward => RoomStreamToken {
                    topological: Some(0),
                    stream: 0,
                    instance_map: Default::default(),
                },
            };
            StreamToken {
                room_key,
                ..Default::default()
            }
        }
    };
    let to_token = match &request.to {
        Some(token) => Some(decode_page_token(ctx, &session, token).await?),
        None => None,
    };

    // Synapse clamps a departed user's backwards walk to their leave event
    // (pagination.py:538-559): when the leave is topologically before the
    // `from` position, the walk starts at the leave.
    let mut room_from = from_token.room_key.clone();
    if request.dir == Direction::Backward
        && membership == "leave"
        && let Some(member_event_id) = &member_event_id
    {
        let leave = shitpost_data::repo::events::get_event_ordering(
            &ctx.database,
            member_event_id,
            request.room_id.as_str(),
        )
        .await
        .map_err(db)?;
        let leave_token = RoomStreamToken {
            topological: Some(leave.0),
            stream: leave.1,
            instance_map: Default::default(),
        };
        let curr_topo = room_from.topological.unwrap_or(i64::MAX);
        if leave_token.topological.unwrap_or(0) < curr_topo {
            room_from = leave_token;
        }
    }

    // The spec caps one `/messages` page at 1000 events.
    let limit = (u64::from(request.limit) as i64).min(1000);
    let filter_sql = filter_to_sql(&request.filter, &label_filter);
    // Synapse stream.py:2295-2296 fetches `limit * 2` rows ("We fetch more
    // events as we'll filter the result set") and keeps the first `limit`
    // (stream.py:2373-2387, `rows = rows[:limit]`) BEFORE the caller's
    // `Filter.check_fields` post-filter drops the rows the query could not
    // express (pagination.py:686). So `end` points at the limit-th
    // *unfiltered* row and `limited` reflects the raw row count.
    let forward = request.dir == Direction::Forward;
    let (mut events, mut next_key, mut limited) = paginate_topological(
        ctx,
        request.room_id.as_str(),
        Some(topo_bound(&room_from)),
        to_token.as_ref().map(|token| topo_bound(&token.room_key)),
        forward,
        limit * 2,
        Some(&filter_sql),
    )
    .await?;
    if events.len() as i64 > limit {
        limited = true;
        events.truncate(limit as usize);
        next_key = page_bound_of_last(&events, forward);
    }

    // Synapse: an empty page that is not limited is the end of history — no
    // `end` token, so the client stops paginating.
    if events.is_empty() && !limited {
        let mut response = get_message_events::v3::Response::default();
        response.start = encode_page_token(ctx, &room_from, Some(&from_token)).await?;
        return respond(response);
    }

    let events = apply_room_filter(&request.filter, events)?;
    // Synapse pagination.py:686 `event_filter.filter(events)` — the MSC2326
    // labels rules `filter_to_clause` deliberately left out of the SQL
    // (stream.py:536-538).
    let events = apply_label_filter(ctx, &label_filter, events).await?;
    let events = apply_related_by_filter(ctx, &related_by, events).await?;
    let filtered = filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        request.room_id.as_str(),
        events,
        Some(&membership),
        member_event_id.as_deref(),
    )
    .await?;

    let mut response = get_message_events::v3::Response::default();
    response.start = encode_page_token(ctx, &room_from, Some(&from_token)).await?;
    response.end =
        Some(encode_page_token(ctx, &room_token_from_bound(next_key), Some(&from_token)).await?);
    response.chunk = serialize_events(
        ctx,
        session.user_id.as_str(),
        &filtered,
        include_unredacted_content,
    )
    .await?;

    // `state` is only populated for lazy-loading filters (Synapse
    // pagination.py:714-730): the member events of the senders on the page.
    let lazy_load = !matches!(
        request.filter.lazy_load_options,
        ruma::api::client::filter::LazyLoadOptions::Disabled
    );
    if lazy_load && !filtered.is_empty() {
        let state_filter = shitpost_core::types::StateFilter {
            types: filtered
                .iter()
                .map(|event| {
                    (
                        Some("m.room.member".to_owned()),
                        Some(event.event.sender().to_string()),
                    )
                })
                .collect(),
        };
        let state_ids = shitpost_data::repo::state::get_state_ids_for_event(
            &ctx.database,
            filtered[0].event.event_id().as_str(),
            state_filter,
        )
        .await
        .map_err(db)?;
        let ids: Vec<String> = state_ids.values().map(|id| id.to_string()).collect();
        let state = fetch_events(ctx, &ids).await?;
        response.state = serialize_state_events(
            ctx,
            session.user_id.as_str(),
            &state,
            include_unredacted_content,
        )
        .await?;
    }
    // ruma's `Response` has no `limited` field; build the JSON explicitly.
    let mut body = json!({
        "start": response.start,
        "chunk": response.chunk,
        "state": response.state,
    });
    if let Some(end) = response.end {
        body["end"] = json!(end);
    }
    body["limited"] = json!(limited);
    respond_json(&body)
}

// ---------------------------------------------------------------------------
// roomInitialSync
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/rooms/{roomId}/initialSync` — roomInitialSync
///
/// Synapse: synapse/rest/client/room.py:RoomInitialSyncRestServlet +
/// synapse/handlers/initial_sync.py:room_initial_sync.
///
/// ruma dropped this legacy endpoint, so the request and response are plain
/// JSON. The snapshot shape below is Synapse's. The intended home of the
/// shared builder is `handlers/src/sync/old_sync.rs::room_initial_sync`
/// (`impl-plan.json` old-sync); that module is the sync group's and does not
/// exist yet, so this function builds the snapshot from the repo surface
/// directly — fold it into the shared module when that lands.
pub async fn room_initial_sync(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let room_id = path_args(
        "/_matrix/client/v3/rooms/{room_id}/initialSync",
        request.uri().path(),
    )?
    .remove(0);
    let limit: i64 = query_param(&request, "limit")
        .and_then(|value| value.parse().ok())
        .unwrap_or(10);

    if shitpost_data::repo::rooms::is_room_blocked(&ctx.database, &room_id)
        .await
        .map_err(db)?
    {
        return Err(ApiError::forbidden(
            "This room has been blocked on this server",
        ));
    }

    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        &room_id,
        session.user_id.as_str(),
        true,
    )
    .await?;
    let is_peeking = member_event_id.is_none();

    // Synapse branches on membership (initial_sync.py:334-342): a departed
    // user's messages end at their leave event, and the parted branch returns
    // empty presence/receipts (`_room_initial_sync_parted`).
    let parted = membership == "leave" && member_event_id.is_some();

    // Messages: the most recent `limit` events (Synapse
    // `get_recent_events_for_room`), ending at the leave position when the
    // requester has departed.
    let end_bound = if parted {
        let leave_id = member_event_id
            .as_deref()
            .expect("parted implies a member event");
        let leave =
            shitpost_data::repo::events::get_event_ordering(&ctx.database, leave_id, &room_id)
                .await
                .map_err(db)?;
        (Some(leave.0), leave.1)
    } else {
        let current = shitpost_data::repo::events::get_current_room_stream_token_for_room_id(
            &ctx.database,
            &room_id,
        )
        .await
        .map_err(db)?;
        topo_bound(&current)
    };

    let (messages, start_bound, _limited) =
        paginate_topological(ctx, &room_id, Some(end_bound), None, false, limit, None).await?;
    let messages = filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        &room_id,
        messages,
        Some(&membership),
        member_event_id.as_deref(),
    )
    .await?;

    // State: current state when joined, the state at the leave event when
    // departed (Synapse branches on membership).
    let state_event_id = match membership.as_str() {
        "leave" => member_event_id.clone(),
        _ => None,
    };
    let state = match state_event_id {
        Some(event_id) => state_at(ctx, &event_id).await?,
        None => current_state(ctx, &room_id).await?,
    };

    // Presence and receipts: the parted branch returns empty lists
    // (initial_sync.py:425-429) so a departed user cannot read the live
    // presence of members still in the room.
    let (presence, receipts) = if parted {
        (json!([]), json!([]))
    } else {
        (
            presence_edus(ctx, &state).await?,
            receipt_edus(ctx, &room_id, session.user_id.as_str()).await?,
        )
    };

    let chunk: Vec<Raw<ruma::events::AnyTimelineEvent>> =
        serialize_events(ctx, session.user_id.as_str(), &messages, false).await?;
    let mut result = json!({
        "room_id": room_id,
        "messages": {
            "chunk": chunk,
            "start": encode_page_token(ctx, &room_token_from_bound(start_bound), None).await?,
            "end": encode_page_token(ctx, &room_token_from_bound(end_bound), None).await?,
        },
        "state": serialize_state_events(ctx, session.user_id.as_str(), &state, false).await?,
        "presence": presence,
        "receipts": receipts,
    });
    if !is_peeking {
        result["membership"] = json!(membership);
    }

    // Tags and room account data, as one `account_data.events` list.
    let mut account_data = Vec::new();
    let tags = shitpost_data::repo::account_data::get_tags_for_room(
        &ctx.database,
        session.user_id.as_str(),
        &room_id,
    )
    .await
    .map_err(db)?;
    if !tags.is_empty() {
        account_data.push(json!({
            "type": "m.tag",
            "content": { "tags": tags },
        }));
    }
    let room_account_data = shitpost_data::repo::account_data::get_account_data_for_room(
        &ctx.database,
        session.user_id.as_str(),
        &room_id,
    )
    .await
    .map_err(db)?;
    for (account_data_type, content) in room_account_data {
        account_data.push(json!({ "type": account_data_type, "content": content }));
    }
    result["account_data"] = Value::Array(account_data);

    let body = serde_json::to_vec(&result)
        .map_err(|error| ApiError::internal_error(format!("initial sync: {error}")))?;
    http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .map_err(|error| ApiError::internal_error(format!("response: {error}")))
}

/// Full current state as stored events.
async fn current_state(ctx: &Ctx, room_id: &str) -> Result<Vec<StoredEvent>> {
    let ids = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    let ids: Vec<String> = ids.values().map(|id| id.to_string()).collect();
    fetch_events(ctx, &ids).await
}

/// State at one event as stored events.
async fn state_at(ctx: &Ctx, event_id: &str) -> Result<Vec<StoredEvent>> {
    let ids = shitpost_data::repo::state::get_state_ids_for_event(
        &ctx.database,
        event_id,
        Default::default(),
    )
    .await
    .map_err(|error| match error {
        shitpost_data::sea_orm::DbErr::RecordNotFound(_) => ApiError::not_found("Event not found."),
        other => db(other),
    })?;
    let ids: Vec<String> = ids.values().map(|id| id.to_string()).collect();
    fetch_events(ctx, &ids).await
}

async fn fetch_events(ctx: &Ctx, ids: &[String]) -> Result<Vec<StoredEvent>> {
    let mut out = Vec::new();
    for event in shitpost_data::repo::events::get_events_as_list(&ctx.database, ids)
        .await
        .map_err(db)?
        .into_iter()
        .flatten()
    {
        out.push(event);
    }
    Ok(out)
}

/// Presence EDUs for the joined members of the room (Synapse
/// `format_user_presence_state`).
async fn presence_edus(ctx: &Ctx, state: &[StoredEvent]) -> Result<Value> {
    let mut members = Vec::new();
    for event in state {
        let json = event_json(event)?;
        let is_joined_member = json.get("type").and_then(|v| v.as_str()) == Some("m.room.member")
            && json
                .get("content")
                .and_then(|content| content.get("membership"))
                .and_then(|value| value.as_str())
                == Some("join");
        if is_joined_member
            && let Some(sender) = json.get("sender").and_then(|v| v.as_str())
            && let Ok(user_id) = sender.parse::<ruma::OwnedUserId>()
        {
            members.push(user_id);
        }
    }
    if members.is_empty() {
        return Ok(json!([]));
    }
    let refs: Vec<&ruma::UserId> = members.iter().map(|user| user.as_ref()).collect();
    let states = shitpost_data::repo::ephemeral::get_presence_for_users(&ctx.database, &refs)
        .await
        .map_err(db)?;
    let now = shitpost_data::repo::auth::now_ms();
    let mut out = Vec::new();
    for (user_id, state) in states {
        out.push(json!({
            "type": "m.presence",
            "content": {
                "user_id": user_id,
                "presence": state.state,
                "status_msg": state.status_msg,
                "currently_active": state.currently_active,
                "last_active_ago": now.saturating_sub(state.last_active_ts),
            },
        }));
    }
    Ok(Value::Array(out))
}

/// Receipt EDUs for the room (Synapse `get_linearized_receipts_for_room`
/// already returns the EDU shape), with other users' `m.read.private`
/// receipts stripped (Synapse `ReceiptEventSource.filter_out_private_receipts`).
async fn receipt_edus(ctx: &Ctx, room_id: &str, requester: &str) -> Result<Value> {
    let room_id: ruma::OwnedRoomId = room_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("room_id: {error}")))?;
    let current = shitpost_data::repo::ephemeral::get_max_receipt_stream_id(&ctx.database)
        .await
        .map_err(db)?;
    let to_key = shitpost_core::MultiWriterStreamToken {
        stream: current,
        instance_map: Default::default(),
    };
    let receipts = shitpost_data::repo::ephemeral::get_linearized_receipts_for_room(
        &ctx.database,
        &room_id,
        &to_key,
        None,
    )
    .await
    .map_err(db)?;
    Ok(Value::Array(filter_out_private_receipts(
        receipts, requester,
    )))
}

/// Synapse `ReceiptEventSource.filter_out_private_receipts`: drop
/// `m.read.private` entries whose `user_id` is not the requester.
pub(crate) fn filter_out_private_receipts(receipts: Vec<Value>, requester: &str) -> Vec<Value> {
    receipts
        .into_iter()
        .filter_map(|edu| {
            let mut edu = edu;
            let content = edu.get("content")?.as_object()?.clone();
            // Content nests `event -> receipt_type -> user_id -> data`
            // (`merge_receipts_to_content`), so the private check runs on the
            // innermost user map.
            let mut kept: Vec<Value> = Vec::new();
            for (event_id, type_map) in &content {
                let Some(type_map) = type_map.as_object() else {
                    continue;
                };
                let mut kept_types = serde_json::Map::new();
                for (receipt_type, user_map) in type_map {
                    let Some(user_map) = user_map.as_object() else {
                        continue;
                    };
                    let mut kept_users = serde_json::Map::new();
                    for (user_id, data) in user_map {
                        let is_foreign_private =
                            receipt_type == "m.read.private" && user_id.as_str() != requester;
                        if !is_foreign_private {
                            kept_users.insert(user_id.clone(), data.clone());
                        }
                    }
                    if !kept_users.is_empty() {
                        kept_types.insert(receipt_type.clone(), Value::Object(kept_users));
                    }
                }
                if !kept_types.is_empty() {
                    kept.push(json!({ event_id: Value::Object(kept_types) }));
                }
            }
            if kept.is_empty() {
                return None;
            }
            let mut merged = serde_json::Map::new();
            for entry in kept {
                if let Some(object) = entry.as_object() {
                    for (key, value) in object {
                        merged.insert(key.clone(), value.clone());
                    }
                }
            }
            edu["content"] = Value::Object(merged);
            Some(edu)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// redactEvent
// ---------------------------------------------------------------------------

/// `PUT /_matrix/client/v3/rooms/{roomId}/redact/{eventId}/{txnId}` — redactEvent
///
/// Synapse: synapse/rest/client/room.py:RoomRedactEventRestServlet +
/// synapse/handlers/message.py (`create_and_send_nonmember_event` of an
/// `m.room.redaction`). MSC3912 `with_relations` is out of scope.
pub async fn redact_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    deny_guest(&session)?;
    // The CS API body *is* the redaction's content, so a client-supplied
    // `redacts` is visible here before ruma narrows the request to `reason`.
    let body_value = serde_json::from_slice::<Value>(request.body()).unwrap_or(Value::Null);
    let client_redacts = body_value
        .get("redacts")
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    let with_rel_types = body_value
        .get("with_rel_types")
        .or_else(|| body_value.get("org.matrix.msc3912.with_relations"))
        .map(|value| {
            let values = value.as_array().ok_or_else(|| {
                ApiError::invalid_param("with_rel_types must be an array of strings")
            })?;
            values
                .iter()
                .map(|value| {
                    value.as_str().map(str::to_owned).ok_or_else(|| {
                        ApiError::invalid_param("with_rel_types must be an array of strings")
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let path = request.uri().path().to_owned();
    let request = parse_request::<redact_event::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/redact/{event_id}/{txn_id}",
    )?;

    // Idempotent replay of the same (device, txn) — Synapse checks the
    // transaction before creating anything.
    if let Some(device_id) = &session.device_id
        && let Some(existing) =
            shitpost_data::repo::events::get_event_id_from_transaction_id_and_device_id(
                &ctx.database,
                request.room_id.as_str(),
                session.user_id.as_str(),
                device_id.as_str(),
                request.txn_id.as_str(),
            )
            .await
            .map_err(db)?
    {
        return respond(redact_event::v3::Response::new(existing.parse().map_err(
            |error| ApiError::internal_error(format!("stored event_id: {error}")),
        )?));
    }

    // Synapse's `HttpTransactionCache` (durable `http_txn_id` here): a client
    // retry replays the stored `(200, {"event_id": …})` instead of
    // re-validating, and a concurrent duplicate blocks on the cache's UNIQUE
    // row and replays the winner's response. Validation and building run in
    // `prepare` (cache-miss only, before any transaction opens); the
    // redaction write joins the cache's transaction — the pair commits or
    // rolls back together.
    let sender = session.user_id.to_string();
    let device_id = session.device_id.as_ref().map(|id| id.to_string());
    let is_guest = session.is_guest;
    let appservice_id = session.appservice_id.clone();
    let room_id = request.room_id.to_string();
    let event_id = request.event_id.to_string();
    let txn_id = request.txn_id.to_string();
    let reason = request.reason.clone();
    let key = shitpost_core::types::TxnCacheKey {
        requester_key: crate::auth::txn::requester_key(
            &sender,
            device_id.as_deref(),
            is_guest,
            appservice_id.as_deref(),
        ),
        txn_id: txn_id.clone(),
    };
    let prepare = async move {
        // A suspended account may only redact its own events (Synapse
        // rest/client/room.py:1343-1360 raises `Codes.USER_ACCOUNT_SUSPENDED`,
        // whose wire value is `M_USER_SUSPENDED` per api/errors.py:106).
        if shitpost_data::repo::accounts::get_user_suspended_status(&ctx.database, sender.as_str())
            .await?
        {
            let target = shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
                .await
                .map_err(db)?;
            if let Some(target) = target
                && target.event.sender() != sender.as_str()
            {
                return Err(event_auth::custom_code_error(
                    http::StatusCode::FORBIDDEN,
                    "M_USER_SUSPENDED",
                    "You can only redact your own events while account is suspended.",
                ));
            }
        }

        let room_version =
            shitpost_data::repo::rooms::get_room_version(&ctx.database, room_id.as_str())
                .await
                .map_err(db)?
                .ok_or_else(|| {
                    ApiError::forbidden(format!("User {} not in room {}", sender, room_id))
                })?;
        let rules = event_auth::room_version_rules(&room_version)?;

        // MSC2716's synthetic events (insertion/batch/marker) are not
        // redacted: the fixed `historial` bundle they carry is what clients
        // read the batch from, so redaction would strand the batch.
        if let Some(target) =
            shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
                .await
                .map_err(db)?
            && event_auth::is_historical_event_type(&target.event.event_type().to_string())
        {
            return Err(ApiError::new(
                http::StatusCode::BAD_REQUEST,
                ruma::api::error::ErrorKind::Unknown,
                "Cannot redact m.room.insertion, m.room.batch or m.room.marker events",
            ));
        }

        // Synapse room.py:1358-1370: the content's `redacts` must agree with
        // the URL on v11+ rooms, which is where the field lives.
        let mut content = serde_json::Map::new();
        if let Some(reason) = &reason {
            content.insert("reason".to_owned(), json!(reason));
        }
        if rules.redaction.content_field_redacts {
            // Synapse room.py:1358-1370: on v11+ a `redacts` the client put in
            // the content must agree with the URL parameter.
            if let Some(client_redacts) = client_redacts.as_deref()
                && client_redacts != event_id.as_str()
            {
                return Err(ApiError::invalid_param(
                    "Cannot provide a redacts value incoherent with the event_id of the URL parameter",
                ));
            }
            content.insert("redacts".to_owned(), json!(event_id));
        }

        let mut plans = Vec::new();
        plans.push(
            message::plan_client_event(
                ctx,
                &message::ClientEventRequest {
                    room_id: room_id.clone(),
                    sender: sender.clone(),
                    device_id: device_id.clone(),
                    event_type: "m.room.redaction".to_owned(),
                    state_key: None,
                    content: Value::Object(content.clone()),
                    txn_id: Some(txn_id),
                    origin_server_ts: None,
                    redacts: Some(event_id.clone()),
                    sticky_duration_ms: None,
                },
            )
            .await?,
        );
        // MSC3912: redact direct relations matching the requested types.
        if !with_rel_types.is_empty() {
            let mut args: Vec<shitpost_data::sea_orm::Value> = vec![event_id.clone().into()];
            let wildcard = with_rel_types.iter().any(|value| value == "*");
            let type_clause = if wildcard {
                String::new()
            } else {
                let marks = with_rel_types
                    .iter()
                    .map(|value| {
                        args.push(value.as_str().into());
                        "?"
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!(" AND relation_type IN ({marks})")
            };
            let related = ctx
                .database
                .query_all_raw(shitpost_data::repo::sql_stmt(
                    ctx.database.get_database_backend(),
                    format!(
                        "SELECT event_id FROM event_relations WHERE relates_to_id = ?{type_clause}"
                    ),
                    args,
                ))
                .await
                .map_err(db)?;
            for row in related {
                let related_id: String = row.try_get_by_index(0).map_err(db)?;
                if related_id == event_id {
                    continue;
                }
                let mut related_content = serde_json::Map::new();
                if let Some(reason) = &reason {
                    related_content.insert("reason".to_owned(), json!(reason));
                }
                if rules.redaction.content_field_redacts {
                    related_content.insert("redacts".to_owned(), json!(related_id));
                }
                let plan = message::plan_client_event(
                    ctx,
                    &message::ClientEventRequest {
                        room_id: room_id.clone(),
                        sender: sender.clone(),
                        device_id: device_id.clone(),
                        event_type: "m.room.redaction".to_owned(),
                        state_key: None,
                        content: Value::Object(related_content),
                        txn_id: None,
                        origin_server_ts: None,
                        redacts: Some(related_id),
                        sticky_duration_ms: None,
                    },
                )
                .await;
                // Insufficient permission on one related event is not fatal.
                if let Ok(plan) = plan {
                    plans.push(plan);
                }
            }
        }
        Ok::<_, ApiError>(plans)
    };
    let (status, body) =
        crate::auth::txn::fetch_or_execute(ctx, &key, "PUT", &path, prepare, |db_txn, plans| {
            Box::pin(async move {
                let mut first_event_id = None;
                for plan in plans {
                    let result = message::persist_planned_client_event(db_txn, plan).await?;
                    if first_event_id.is_none() {
                        first_event_id = result.event_ids.first().cloned();
                    }
                }
                let event_id = first_event_id
                    .ok_or_else(|| ApiError::internal_error("persist returned no event id"))?;
                Ok((200, json!({ "event_id": event_id })))
            })
        })
        .await?;
    let _ = status;
    respond(redact_event::v3::Response::new(event_id_from_txn_body(
        &body,
    )?))
}

/// The `event_id` of a txnId response body (`{"event_id": …}`), fresh or
/// replayed from the durable transaction cache.
fn event_id_from_txn_body(body: &Value) -> Result<ruma::OwnedEventId> {
    body.get("event_id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::internal_error("txn response has no event_id"))?
        .parse()
        .map_err(|error| ApiError::internal_error(format!("txn event_id: {error}")))
}

// ---------------------------------------------------------------------------
// sendMessage
// ---------------------------------------------------------------------------

/// `PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}` — sendMessage
///
/// Synapse: synapse/rest/client/room.py:RoomSendEventRestServlet +
/// synapse/handlers/message.py (`create_and_send_nonmember_event`). Delayed
/// events (`org.matrix.msc4140.delay`) and sticky events are out of scope.
pub async fn send_message(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let path = request.uri().path().to_owned();
    let request = parse_request::<send_message_event::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/send/{event_type}/{txn_id}",
    )?;

    let content: Value = serde_json::from_str(request.body.json().get())?;
    let sticky_duration_ms = if ctx.config.msc4354_enabled {
        match request.sticky_duration_ms.map(|duration| duration.get()) {
            Some(0) => {
                return Err(ApiError::invalid_param(
                    "sticky_duration_ms must be positive",
                ));
            }
            value => value.map(|value| value.min(3_600_000)),
        }
    } else {
        None
    };

    // MSC3970: the same (room, user, device, txn) replays the same event id.
    if let Some(device_id) = &session.device_id
        && let Some(existing) =
            shitpost_data::repo::events::get_event_id_from_transaction_id_and_device_id(
                &ctx.database,
                request.room_id.as_str(),
                session.user_id.as_str(),
                device_id.as_str(),
                request.txn_id.as_str(),
            )
            .await
            .map_err(db)?
    {
        return respond(send_message_event::v3::Response::new(
            existing
                .parse()
                .map_err(|error| ApiError::internal_error(format!("stored event_id: {error}")))?,
        ));
    }

    // Synapse's `HttpTransactionCache` (durable `http_txn_id` here): a client
    // retry replays the stored `(200, {"event_id": …})` (no second send, no
    // second rate-limit hit) and a concurrent duplicate blocks on the cache's
    // UNIQUE row and replays the winner's response. The rate-limited build
    // runs in `prepare` (cache-miss only, before any transaction opens); the
    // event write joins the cache's transaction — the pair commits or rolls
    // back together.
    let sender = session.user_id.to_string();
    let device_id = session.device_id.as_ref().map(|id| id.to_string());
    let is_guest = session.is_guest;
    let appservice_id = session.appservice_id.clone();
    let room_id = request.room_id.to_string();
    let event_type = request.event_type.to_string();
    let txn_id = request.txn_id.to_string();
    // Timestamp massaging is appservice-only (Synapse room.py:431).
    let origin_server_ts = request
        .timestamp
        .filter(|_| appservice_id.is_some())
        .map(event_auth::millis_as_i64);
    let key = shitpost_core::types::TxnCacheKey {
        requester_key: crate::auth::txn::requester_key(
            &sender,
            device_id.as_deref(),
            is_guest,
            appservice_id.as_deref(),
        ),
        txn_id: txn_id.clone(),
    };
    let prepare = async move {
        // Synapse's `request_ratelimiter` (rc_message), keyed on the sender —
        // on the cache-miss path only, exactly where `_do` runs it.
        if ctx.temp.is_available() {
            let outcome = ctx
                .temp
                .rate_limit(
                    &format!("msg:{}", sender),
                    shitpost_ephemeral::RateLimit {
                        burst_count: 10,
                        rate_hz: 2.0,
                    },
                    1,
                    true,
                )
                .await
                .map_err(|error| ApiError::internal_error(format!("rate limit: {error}")))?;
            if !outcome.allowed {
                return Err(ApiError::limit_exceeded(
                    outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
                ));
            }
        }

        message::plan_client_event(
            ctx,
            &message::ClientEventRequest {
                room_id,
                sender,
                device_id,
                event_type,
                state_key: None,
                content,
                txn_id: Some(txn_id),
                origin_server_ts,
                redacts: None,
                sticky_duration_ms,
            },
        )
        .await
    };
    let (status, body) =
        crate::auth::txn::fetch_or_execute(ctx, &key, "PUT", &path, prepare, |db_txn, plan| {
            Box::pin(async move {
                let result = message::persist_planned_client_event(db_txn, plan).await?;
                let event_id = result
                    .event_ids
                    .first()
                    .ok_or_else(|| ApiError::internal_error("persist returned no event id"))?;
                Ok((200, json!({ "event_id": event_id })))
            })
        })
        .await?;
    let _ = status;
    respond(send_message_event::v3::Response::new(
        event_id_from_txn_body(&body)?,
    ))
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! Handler-level tests against SQLite in-memory: JSON shape and error
    //! codes through the operations themselves. Seeding writes the rows
    //! directly (the persist path is `repo::persist`, a separate seam); the
    //! reads under test are the real repository calls.

    use super::*;
    use base64::Engine as _;
    use shitpost_cluster::Cluster;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_data::sea_orm::ConnectionTrait;
    use shitpost_data::sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};
    use std::sync::{Arc, Mutex};

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            // The send/redact persist path stages push actions, writes the
            // directory rows, and queues the appservice fan-out in the same
            // transaction as the event — those tables belong in the fixture.
            include_str!("../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/1700_threads.sql"),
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

    async fn test_ctx(db: DatabaseConnection) -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: shitpost_core::config::IdpConfig::default(),
            threepid: shitpost_core::config::ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: shitpost_core::config::MediaConfig {
                max_upload_size: 50 * 1024 * 1024,
                ..Default::default()
            },
            registration: shitpost_core::config::RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(shitpost_core::config::TurnConfig::default()),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: std::time::Duration::from_secs(2 * 60),
                presence_timeout: std::time::Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, db).await.unwrap()
    }

    struct TestSigner(ed25519_dalek::SigningKey);

    impl TestSigner {
        fn new() -> Self {
            Self(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]))
        }
        fn public(&self) -> Vec<u8> {
            self.0.verifying_key().to_bytes().to_vec()
        }
    }

    #[async_trait::async_trait]
    impl FederationSigner for TestSigner {
        fn key_id(&self) -> String {
            "ed25519:test".to_owned()
        }
        async fn sign(&self, bytes: &[u8]) -> anyhow::Result<Signature> {
            use ed25519_dalek::Signer as _;
            let signature = self.0.sign(bytes);
            Ok(Signature {
                key_id: self.key_id(),
                signature: base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(signature.to_bytes()),
            })
        }
        async fn public_key(&self) -> anyhow::Result<Vec<u8>> {
            Ok(self.public())
        }
        fn verify_keys(&self) -> Vec<KeyMaterial> {
            vec![KeyMaterial {
                key_id: self.key_id(),
                public_key: self.public(),
            }]
        }
        async fn rotate(&self) -> anyhow::Result<KeyMaterial> {
            Ok(self.verify_keys().remove(0))
        }
        async fn activate_rotation(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn old_keys(&self) -> Vec<OldKey> {
            Vec::new()
        }
    }

    /// A context with a federation signer and `http://` transport, so signed
    /// federation calls can reach an in-process stub.
    async fn federated_ctx(db: DatabaseConnection) -> Ctx {
        let mut ctx = test_ctx(db).await;
        let signer: Arc<dyn FederationSigner> = Arc::new(TestSigner::new());
        let directory = Arc::new(MemoryDirectory::default());
        ctx.cluster = Some(Cluster::from_directory(
            shitpost_core::config::ClusterConfig {
                federation_insecure: true,
                ..Default::default()
            },
            directory,
        ));
        ctx.signer = Some(signer);
        ctx
    }

    type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

    /// Serve canned `(status, body)` replies in-process; capture each request
    /// as `(method, uri, body)`.
    async fn spawn_stub(
        responder: impl Fn(&str, &str) -> (u16, String) + Send + Sync + Clone + 'static,
    ) -> (String, Seen) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_name = format!("127.0.0.1:{port}");
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let seen_stub = seen.clone();
        let app = axum::Router::new().fallback(move |request: http::Request<axum::body::Body>| {
            let responder = responder.clone();
            let seen = seen_stub.clone();
            async move {
                let method = request.method().to_string();
                let uri = request.uri().to_string();
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap_or_default();
                let body = String::from_utf8_lossy(&body).into_owned();
                seen.lock()
                    .unwrap()
                    .push((method.clone(), uri.clone(), body));
                let (status, response) = responder(&method, &uri);
                http::Response::builder()
                    .status(status)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(response))
                    .unwrap()
            }
        });
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        tokio::task::yield_now().await;
        (server_name, seen)
    }

    async fn seed_user(db: &DatabaseConnection, user_id: &str, token: &str, device: &str) {
        shitpost_data::repo::accounts::register_user(
            db, user_id, None, false, false, None, None, false,
        )
        .await
        .expect("register");
        shitpost_data::repo::auth::add_access_token_to_user(
            db,
            user_id,
            token,
            Some(device),
            None,
            None,
            None,
        )
        .await
        .expect("token");
    }

    async fn seed_room(db: &DatabaseConnection, room_id: &str, creator: &str) {
        shitpost_data::repo::rooms::store_room(db, room_id, creator, false, "10")
            .await
            .expect("room");
    }

    async fn seed_membership(
        db: &DatabaseConnection,
        room_id: &str,
        user_id: &str,
        event_id: &str,
        membership: &str,
        stream: i64,
    ) {
        let txn = db.begin().await.unwrap();
        shitpost_data::repo::rooms::upsert_local_current_membership(
            &txn,
            room_id,
            user_id,
            event_id,
            membership,
            Some(stream),
        )
        .await
        .expect("membership");
        txn.commit().await.unwrap();
    }

    /// One persisted timeline event, written straight to `events` +
    /// `event_json` (the persist seam is `repo::persist`, not under test here).
    #[allow(clippy::too_many_arguments)]
    async fn seed_event(
        db: &DatabaseConnection,
        event_id: &str,
        room_id: &str,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        ts: i64,
        topo: i64,
        stream: i64,
    ) {
        let state_key_sql = match state_key {
            Some(key) => {
                let escaped = key.replace('\'', "''");
                format!("'{escaped}'")
            }
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES ({topo}, '{event_id}', '{event_type}', '{room_id}', 0, {topo}, {ts}, \
             '{sender}', {stream}, {state_key_sql})"
        ))
        .await
        .expect("events row");
        let mut json = serde_json::Map::new();
        json.insert("event_id".to_owned(), json!(event_id));
        json.insert("room_id".to_owned(), json!(room_id));
        json.insert("sender".to_owned(), json!(sender));
        json.insert("type".to_owned(), json!(event_type));
        json.insert("origin_server_ts".to_owned(), json!(ts));
        json.insert("content".to_owned(), content.clone());
        if let Some(state_key) = state_key {
            json.insert("state_key".to_owned(), json!(state_key));
        }
        let json_text = Value::Object(json).to_string().replace('\'', "''");
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('{event_id}', '{room_id}', '{{}}', '{json_text}')"
        ))
        .await
        .expect("event_json row");
        if state_key.is_some() {
            let membership = if event_type == "m.room.member" {
                let escaped = content
                    .get("membership")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .replace('\'', "''");
                format!("'{escaped}'")
            } else {
                "NULL".to_owned()
            };
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key, membership, \
                 event_stream_ordering) VALUES ('{event_id}', '{room_id}', '{event_type}', \
                 '{}', {membership}, {stream})",
                state_key.unwrap_or("")
            ))
            .await
            .expect("current state row");
        }
    }

    /// Mark an event redacted while retaining its original content in the raw
    /// PDU, as Synapse does before redaction retention censors `event_json`.
    async fn mark_redacted_preserving_event_json(db: &DatabaseConnection, event_id: &str) {
        let body = shitpost_data::repo::events::get_event_json(db, event_id)
            .await
            .unwrap()
            .unwrap();
        let mut value: Value = serde_json::from_str(&body).unwrap();
        value["unsigned"] = json!({
            "redacted_because": {
                "type": "m.room.redaction",
                "content": {"reason": "moderation"},
                "redacts": event_id,
                "event_id": "$redaction",
                "room_id": value["room_id"].clone(),
                "origin_server_ts": 2000,
                "sender": "@alice:example.org",
            }
        });
        db.execute_unprepared(&format!(
            "UPDATE event_json SET json = '{}' WHERE event_id = '{event_id}'",
            value.to_string().replace('\'', "''")
        ))
        .await
        .expect("redacted event_json");
    }

    /// MSC1763 retention: non-state events older than a live `max_lifetime`
    /// are dropped on read; state events are exempt. The check runs even for
    /// `always_include` ids, as in Synapse `_check_filter_send_to_client`.
    #[tokio::test]
    async fn retention_hides_expired_non_state_events() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        seed_event(
            &db,
            "$hv",
            "!room:example.org",
            "@alice:example.org",
            "m.room.history_visibility",
            Some(""),
            json!({"history_visibility": "world_readable"}),
            now - 10_000,
            1,
            1,
        )
        .await;
        seed_event(
            &db,
            "$ret",
            "!room:example.org",
            "@alice:example.org",
            "m.room.retention",
            Some(""),
            json!({"max_lifetime": 1_000}),
            now - 10_000,
            2,
            2,
        )
        .await;
        for (event_id, event_type, state_key, content, ts, topo, stream) in [
            (
                "$old",
                "m.room.message",
                None,
                json!({"body": "x", "msgtype": "m.text"}),
                now - 5_000,
                3,
                3,
            ),
            (
                "$new",
                "m.room.message",
                None,
                json!({"body": "x", "msgtype": "m.text"}),
                now,
                4,
                4,
            ),
            (
                "$oldstate",
                "m.room.topic",
                Some(""),
                json!({"topic": "x"}),
                now - 5_000,
                5,
                5,
            ),
        ] {
            seed_event(
                &db,
                event_id,
                "!room:example.org",
                "@alice:example.org",
                event_type,
                state_key,
                content,
                ts,
                topo,
                stream,
            )
            .await;
        }

        db.execute_unprepared(
            "INSERT INTO state_groups (id, room_id, event_id)              VALUES (1, '!room:example.org', '$hv');              INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id)              VALUES (1, '!room:example.org', 'm.room.history_visibility', '', '$hv'),                     (1, '!room:example.org', 'm.room.retention', '', '$ret');              INSERT INTO event_to_state_groups (event_id, state_group)              VALUES ('$old', 1), ('$new', 1), ('$oldstate', 1);              INSERT INTO room_retention (room_id, event_id, max_lifetime)              VALUES ('!room:example.org', '$ret', 1000)",
        )
        .await
        .unwrap();

        let fetch = |event_id: &'static str| {
            let db = db.clone();
            async move {
                shitpost_data::repo::events::get_event(&db, event_id)
                    .await
                    .unwrap()
                    .unwrap()
            }
        };
        let kept = visibility::filter_events_for_client(
            &ctx,
            "@alice:example.org",
            vec![
                fetch("$old").await,
                fetch("$new").await,
                fetch("$oldstate").await,
            ],
            false,
            &HashSet::new(),
        )
        .await
        .unwrap();
        let ids: Vec<_> = kept
            .iter()
            .map(|event| event.event.event_id().as_str())
            .collect();
        assert_eq!(ids, ["$new", "$oldstate"]);
    }

    fn request(
        method: http::Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> HttpRequest<Bytes> {
        let mut builder = http::Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(body) = body {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
            builder.body(Bytes::from(body.to_string())).unwrap()
        } else {
            builder.body(Bytes::new()).unwrap()
        }
    }

    /// The wire `errcode`: standard bodies come from `ApiError::errcode`,
    /// custom codes (M_NOT_JOINED, M_USER_SUSPENDED) live in the JSON
    /// body ruma has no `ErrorKind` variant for.
    fn errcode_of(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => value
                .get("errcode")
                .and_then(|code| code.as_str())
                .unwrap_or_default()
                .to_owned(),
            _ => error.errcode().as_str().to_owned(),
        }
    }

    async fn body_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Rows in `events` — the "nothing was persisted" check.
    async fn event_count(db: &DatabaseConnection) -> i64 {
        let row = db
            .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS n FROM events",
            ))
            .await
            .unwrap();
        row.map(|row| row.try_get("", "n").unwrap()).unwrap()
    }

    /// The standard seed: Alice (joined), Bob (no membership), one room, a
    /// create + power-levels + membership trio, and three messages.
    async fn standard_seed(db: &DatabaseConnection) {
        seed_user(db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(db, "!room:example.org", "@alice:example.org").await;
        seed_event(
            db,
            "$create",
            "!room:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "10"}),
            800,
            1,
            1,
        )
        .await;
        seed_event(
            db,
            "$power",
            "!room:example.org",
            "@alice:example.org",
            "m.room.power_levels",
            Some(""),
            json!({
                "users": {"@alice:example.org": 100},
                "users_default": 0,
                "redact": 50,
            }),
            850,
            1,
            2,
        )
        .await;
        seed_event(
            db,
            "$join",
            "!room:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            900,
            1,
            3,
        )
        .await;
        seed_membership(
            db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            3,
        )
        .await;
        for (n, stream) in [(1, 4), (2, 5), (3, 6)] {
            seed_event(
                db,
                &format!("$m{n}"),
                "!room:example.org",
                "@alice:example.org",
                "m.room.message",
                None,
                json!({ "msgtype": "m.text", "body": format!("message {n}") }),
                1000 + n,
                1 + n,
                stream,
            )
            .await;
        }
        // One state group holding the room's state, referenced by every event
        // (the persist path writes this; the seeds stand in for it).
        db.execute_unprepared(
            "INSERT INTO state_groups (id, room_id, event_id)              VALUES (1, '!room:example.org', '$join')",
        )
        .await
        .unwrap();
        for (event_type, state_key, event_id) in [
            ("m.room.create", "", "$create"),
            ("m.room.power_levels", "", "$power"),
            ("m.room.member", "@alice:example.org", "$join"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id)                  VALUES (1, '!room:example.org', '{event_type}', '{state_key}', '{event_id}')"
            ))
            .await
            .unwrap();
        }
        for event_id in ["$create", "$power", "$join", "$m1", "$m2", "$m3"] {
            db.execute_unprepared(&format!(
                "INSERT INTO event_to_state_groups (event_id, state_group)                  VALUES ('{event_id}', 1)"
            ))
            .await
            .unwrap();
        }
        // The DAG tip the send path builds on (Synapse
        // `event_forward_extremities`); without it `build_client_event`
        // refuses with "no forward extremities".
        db.execute_unprepared(
            "INSERT INTO event_forward_extremities (event_id, room_id)              VALUES ('$m3', '!room:example.org')",
        )
        .await
        .unwrap();
    }

    // -- tags -------------------------------------------------------------

    #[tokio::test]
    async fn get_room_tags_lists_tags_for_the_owner_only() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        shitpost_data::repo::account_data::add_tag_to_room(
            &ctx.database,
            "@alice:example.org",
            "!room:example.org",
            "m.favourite",
            &json!({"order": 0.5}),
        )
        .await
        .unwrap();

        let response = get_room_tags(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/user/@alice:example.org/rooms/!room:example.org/tags",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["tags"]["m.favourite"]["order"], json!(0.5));

        // Another user's token cannot read someone else's tags.
        let error = get_room_tags(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/user/@alice:example.org/rooms/!room:example.org/tags",
                Some("bob-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn get_room_tags_requires_a_known_token() {
        let ctx = test_ctx(test_db().await).await;
        let missing = get_room_tags(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/user/@alice:example.org/rooms/!room:example.org/tags",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(missing.0.status_code, http::StatusCode::UNAUTHORIZED);
        assert_eq!(errcode_of(&missing), "M_MISSING_TOKEN");

        let unknown = get_room_tags(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/user/@alice:example.org/rooms/!room:example.org/tags",
                Some("nope"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(unknown.0.status_code, http::StatusCode::UNAUTHORIZED);
        assert_eq!(errcode_of(&unknown), "M_UNKNOWN_TOKEN");
    }

    #[tokio::test]
    async fn set_room_tag_requires_membership_and_a_sane_tag() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;

        let response = set_room_tag(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/user/@alice:example.org/rooms/!room:example.org/tags/u.work",
                Some("alice-token"),
                Some(json!({ "order": 0.1 })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let stored = shitpost_data::repo::account_data::get_tags_for_room(
            &ctx.database,
            "@alice:example.org",
            "!room:example.org",
        )
        .await
        .unwrap();
        assert!(stored.contains_key("u.work"));

        // Bob has never been in the room: 403.
        let error = set_room_tag(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/user/@bob:example.org/rooms/!room:example.org/tags/u.work",
                Some("bob-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");

        // A tag over 255 bytes is 400 M_INVALID_PARAM (spec events-14).
        let long = "u.".to_owned() + &"x".repeat(300);
        let error = set_room_tag(
            &ctx,
            request(
                http::Method::PUT,
                &format!(
                    "/_matrix/client/v3/user/@alice:example.org/rooms/!room:example.org/tags/{long}"
                ),
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn delete_room_tag_removes_the_tag_and_is_idempotent() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        shitpost_data::repo::account_data::add_tag_to_room(
            &ctx.database,
            "@alice:example.org",
            "!room:example.org",
            "u.work",
            &json!({}),
        )
        .await
        .unwrap();

        for _ in 0..2 {
            let response = delete_room_tag(
                &ctx,
                request(
                    http::Method::DELETE,
                    "/_matrix/client/v3/user/@alice:example.org/rooms/!room:example.org/tags/u.work",
                    Some("alice-token"),
                    None,
                ),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
        }
        let stored = shitpost_data::repo::account_data::get_tags_for_room(
            &ctx.database,
            "@alice:example.org",
            "!room:example.org",
        )
        .await
        .unwrap();
        assert!(stored.is_empty());
    }

    // -- timestamp_to_event ------------------------------------------------

    #[tokio::test]
    async fn get_event_by_timestamp_finds_the_closest_event() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;

        let response = get_event_by_timestamp(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/timestamp_to_event?ts=2500&dir=b",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        // Backwards from 2500 the closest event at-or-before is the newest.
        assert_eq!(body["event_id"], json!("$m3"));
        assert_eq!(body["origin_server_ts"], json!(1003));

        // Nothing at-or-before a timestamp before the room: 404 M_NOT_FOUND.
        let error = get_event_by_timestamp(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/timestamp_to_event?ts=5&dir=b",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(errcode_of(&error), "M_NOT_FOUND");
    }

    /// A local miss asks the room's resident servers over the federation
    /// timestamp endpoint and serves their answer.
    #[tokio::test]
    async fn get_event_by_timestamp_asks_resident_servers_on_a_local_miss() {
        let ctx = federated_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        let (remote, seen) = spawn_stub(|_method, uri| {
            if uri.contains("/_matrix/federation/v1/timestamp_to_event/") {
                (
                    200,
                    json!({"event_id": "$remote", "origin_server_ts": 42}).to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;
        let bob = format!("@bob:{remote}");
        seed_event(
            &ctx.database,
            "$joinb",
            "!room:example.org",
            &bob,
            "m.room.member",
            Some(&bob),
            json!({"membership": "join"}),
            900,
            900,
            900,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!room:example.org",
            &bob,
            "$joinb",
            "join",
            900,
        )
        .await;

        let response = get_event_by_timestamp(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/timestamp_to_event?ts=5&dir=b",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("remote timestamp");
        let body = body_json(response).await;
        assert_eq!(body["event_id"], json!("$remote"));
        assert_eq!(body["origin_server_ts"], json!(42));
        let calls = seen.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0].1.contains("ts=5&dir=b"), "{calls:?}");
    }

    // -- /messages --------------------------------------------------------

    #[tokio::test]
    async fn get_room_events_paginates_newest_first_with_tokens() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;

        let response = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&limit=2",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().unwrap();
        assert_eq!(chunk.len(), 2);
        // Backwards: the most recent events first.
        assert_eq!(chunk[0]["event_id"], json!("$m3"));
        assert_eq!(chunk[1]["event_id"], json!("$m2"));
        assert!(body["start"].is_string());
        assert!(body["end"].is_string());
        // Pagination tokens are full Synapse StreamTokens (the room key plus
        // the other stream positions), so a `/sync` `prev_batch` round-trips.
        assert!(
            body["end"].as_str().unwrap().contains('_'),
            "end is a full StreamToken: {}",
            body["end"]
        );

        // An unauthenticated caller gets the token error, not the timeline.
        let error = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode_of(&error), "M_MISSING_TOKEN");
    }

    #[tokio::test]
    /// The unstable flag is default-off, and redact-capable authority is
    /// required even after it is enabled. The unstable query name is accepted.
    async fn unredacted_content_requires_feature_and_redact_authority() {
        let mut ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        mark_redacted_preserving_event_json(&ctx.database, "$m2").await;
        let error = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages?include_unredacted_content=true",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_UNRECOGNIZED");

        ctx.config.msc2815_enabled = true;
        let response = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&org.matrix.msc2815.include_unredacted_content=true",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);

        // Bob is a normal user (PL0), below the room's redact level 50.
        let error = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages?include_unredacted_content=true",
                Some("bob-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn messages_include_unredacted_content_only_when_requested() {
        let mut ctx = test_ctx(test_db().await).await;
        ctx.config.msc2815_enabled = true;
        standard_seed(&ctx.database).await;
        mark_redacted_preserving_event_json(&ctx.database, "$m2").await;

        for (suffix, expected_body) in [
            ("", None),
            ("&include_unredacted_content=false", None),
            ("&include_unredacted_content=true", Some("message 2")),
        ] {
            let response = get_room_events(
                &ctx,
                request(
                    http::Method::GET,
                    &format!(
                        "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&limit=10{suffix}"
                    ),
                    Some("alice-token"),
                    None,
                ),
            )
            .await
            .unwrap();
            let body = body_json(response).await;
            let event = body["chunk"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["event_id"] == "$m2")
                .expect("redacted message in chunk");
            assert_eq!(
                event["content"].get("body").and_then(Value::as_str),
                expected_body,
                "query suffix {suffix}"
            );
        }
    }

    #[tokio::test]
    async fn get_room_events_accepts_a_full_stream_token() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;

        // A /sync-style token: the room position plus the other stream keys
        // (Synapse's 13 `StreamToken` fields — `types/__init__.py:1143`).
        for token in [
            "s3_0_0_0_0_0_0_0_0_0_0_0_0",
            "t4-4_0_0_0_0_0_0_0_0_0_0_0_0",
            "s3",
            "t4-4",
        ] {
            let response = get_room_events(
                &ctx,
                request(
                    http::Method::GET,
                    &format!(
                        "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&limit=2&from={token}"
                    ),
                    Some("alice-token"),
                    None,
                ),
            )
            .await
            .unwrap_or_else(|error| panic!("token {token}: {:?}", error.0.body));
            assert_eq!(response.status(), http::StatusCode::OK);
        }
    }

    /// Synapse stream.py:536-538 leaves `not_labels` to `Filter.check_fields`
    /// after the query (pagination.py:686), and stream.py:2295-2387 picks the
    /// page (`rows[:limit]`, `end` at `rows[-1]`, `limited` off the raw row
    /// count) BEFORE that post-filter. So with `limit=10` over 20 alternating
    /// muted/normal events and `not_labels=["muted"]`, Synapse returns the 5
    /// normal events among the 10 newest RAW rows, with `end` on the 10th raw
    /// row — not a full page of the 10 newest non-muted events.
    #[tokio::test]
    async fn messages_not_labels_post_filters_after_the_page_is_picked() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        // 20 messages at streams 7..26; the odd ones carry the `muted` label.
        for n in 1..=20 {
            let stream = 6 + n;
            let event_id = format!("$n{n}");
            let muted = n % 2 == 1;
            let content = if muted {
                json!({"msgtype": "m.text", "body": "hi", "org.matrix.labels": ["muted"]})
            } else {
                json!({"msgtype": "m.text", "body": "hi"})
            };
            seed_event(
                &ctx.database,
                &event_id,
                "!room:example.org",
                "@alice:example.org",
                "m.room.message",
                None,
                content,
                1000 + n,
                stream,
                stream,
            )
            .await;
            if muted {
                ctx.database
                    .execute_unprepared(&format!(
                        "INSERT INTO event_labels (event_id, label, room_id,                          topological_ordering) VALUES ('{event_id}', 'muted',                          '!room:example.org', {stream})"
                    ))
                    .await
                    .unwrap();
            }
        }

        // Newest-first: raw rows $n20..$n11, five of them muted.
        let response = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&limit=10&filter=%7B%22org.matrix.not_labels%22%3A%5B%22muted%22%5D%7D",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        let ids: Vec<String> = body["chunk"]
            .as_array()
            .expect("chunk")
            .iter()
            .map(|event| event["event_id"].as_str().expect("event_id").to_owned())
            .collect();
        assert_eq!(
            ids,
            vec![
                "$n20".to_owned(),
                "$n18".to_owned(),
                "$n16".to_owned(),
                "$n14".to_owned(),
                "$n12".to_owned(),
            ],
            "the page is the 10 newest raw rows minus the muted ones (5 events)"
        );
        // `end` is the 10th raw row ($n11 at topo/stream 17) with the backwards
        // `stream - 1` convention (Synapse generate_next_token,
        // stream.py:304-311) — NOT the oldest surviving non-muted event.
        let end = body["end"].as_str().expect("end").to_owned();
        let session = authenticate(
            &ctx,
            &request(http::Method::GET, "/", Some("alice-token"), None),
        )
        .await
        .expect("session");
        let end_token = decode_page_token(&ctx, &session, &end)
            .await
            .expect("end token");
        assert_eq!(
            topo_bound(&end_token.room_key),
            (Some(17), 16),
            "end points at the limit-th *unfiltered* row"
        );

        // Continuing from `end` walks the remaining raw rows $n10..$n1.
        let response = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&limit=10&from={end}&filter=%7B%22org.matrix.not_labels%22%3A%5B%22muted%22%5D%7D"
                ),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        let ids: Vec<String> = body["chunk"]
            .as_array()
            .expect("chunk")
            .iter()
            .map(|event| event["event_id"].as_str().expect("event_id").to_owned())
            .collect();
        assert_eq!(
            ids,
            vec![
                "$n10".to_owned(),
                "$n8".to_owned(),
                "$n6".to_owned(),
                "$n4".to_owned(),
                "$n2".to_owned(),
            ],
            "the next page continues below the raw end token"
        );

        // `limited` is computed from the RAW rows (stream.py:2373-2387): a page
        // whose rows all fall to the post-filter is still limited when the raw
        // window overran `limit`, so `end` is served rather than "end of
        // history" (pagination.py:676-683). An explicit empty `labels`
        // allowlist rejects everything (api/filtering.py:453-456).
        let response = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&limit=10&filter=%7B%22org.matrix.labels%22%3A%5B%5D%7D",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert!(
            body["chunk"].as_array().expect("chunk").is_empty(),
            "an explicit empty labels allowlist matches nothing"
        );
        assert!(
            body["end"].is_string(),
            "the raw window overran limit, so the page is limited and end is served"
        );
    }

    /// MSC3440 `related_by_senders` / `related_by_rel_types`: keep only
    /// events that have a matching relation.
    #[tokio::test]
    async fn messages_filter_by_related_senders_and_rel_types() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        for (id, sender, stream) in [
            ("$rel-b", "@bob:example.org", 30),
            ("$rel-c", "@alice:example.org", 31),
        ] {
            seed_event(
                &ctx.database,
                id,
                "!room:example.org",
                sender,
                "m.room.message",
                None,
                json!({"msgtype": "m.text", "body": id}),
                1000,
                stream,
                stream,
            )
            .await;
        }
        for (id, stream, target) in [("$b", 32, "$rel-b"), ("$c", 33, "$rel-c")] {
            seed_event(
                &ctx.database,
                id,
                "!room:example.org",
                "@alice:example.org",
                "m.room.message",
                None,
                json!({"msgtype": "m.text", "body": id}),
                1000,
                stream,
                stream,
            )
            .await;
            let rel_type = if target == "$rel-b" {
                "m.thread"
            } else {
                "m.annotation"
            };
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
                     VALUES ('{target}', '{id}', '{rel_type}')"
                ))
                .await
                .unwrap();
        }

        let get = |filter: &str| {
            let ctx = &ctx;
            let filter = filter.to_owned();
            async move {
                get_room_events(
                    ctx,
                    request(
                        http::Method::GET,
                        &format!(
                            "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&filter={filter}"
                        ),
                        Some("alice-token"),
                        None,
                    ),
                )
                .await
            }
        };

        let response = get("%7B%22related_by_senders%22%3A%5B%22%40bob%3Aexample.org%22%5D%7D")
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(chunk_ids(&body), ["$b"]);

        let response = get("%7B%22related_by_rel_types%22%3A%5B%22m.annotation%22%5D%7D")
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(chunk_ids(&body), ["$c"]);
    }

    // -- /context ---------------------------------------------------------

    #[tokio::test]
    async fn get_event_context_centers_on_the_event() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;

        let response = get_event_context(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/context/$m2?limit=4",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["event"]["event_id"], json!("$m2"));
        assert_eq!(body["events_before"][0]["event_id"], json!("$m1"));
        assert_eq!(body["events_after"][0]["event_id"], json!("$m3"));
        assert!(body["start"].is_string());
        assert!(body["end"].is_string());
        // Full state (no lazy-load filter): the join membership at least.
        let state = body["state"].as_array().unwrap();
        assert!(
            state
                .iter()
                .any(|event| event["type"] == json!("m.room.member"))
        );

        let error = get_event_context(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/context/$missing",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn context_includes_unredacted_content_only_when_requested() {
        let mut ctx = test_ctx(test_db().await).await;
        ctx.config.msc2815_enabled = true;
        standard_seed(&ctx.database).await;
        mark_redacted_preserving_event_json(&ctx.database, "$m2").await;

        for (suffix, expected_body) in [
            ("", None),
            ("&include_unredacted_content=true", Some("message 2")),
        ] {
            let response = get_event_context(
                &ctx,
                request(
                    http::Method::GET,
                    &format!(
                        "/_matrix/client/v3/rooms/!room:example.org/context/$m2?limit=4{suffix}"
                    ),
                    Some("alice-token"),
                    None,
                ),
            )
            .await
            .unwrap();
            let body = body_json(response).await;
            assert_eq!(body["event"]["event_id"], "$m2");
            assert_eq!(
                body["event"]["content"].get("body").and_then(Value::as_str),
                expected_body,
                "query suffix {suffix}"
            );
        }
    }

    #[tokio::test]
    async fn get_event_context_filters_the_state_snapshot() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;

        // `not_types` keeps the membership out of the state snapshot while
        // the rest of the state and the window still come back.
        let response = get_event_context(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/context/$m2?limit=4&filter=%7B%22not_types%22%3A%5B%22m.room.member%22%5D%7D",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        let state = body["state"].as_array().unwrap();
        assert!(
            !state
                .iter()
                .any(|event| event["type"] == json!("m.room.member")),
            "the excluded state type must not be served: {state:?}"
        );
        assert!(
            state
                .iter()
                .any(|event| event["type"] == json!("m.room.power_levels")),
            "other state stays: {state:?}"
        );
        assert_eq!(body["events_before"][0]["event_id"], json!("$m1"));
        assert_eq!(body["events_after"][0]["event_id"], json!("$m3"));
    }

    // -- /threads ---------------------------------------------------------

    #[tokio::test]
    async fn get_thread_roots_lists_the_thread_tips() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        seed_event(
            &ctx.database,
            "$root",
            "!room:example.org",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "thread root"}),
            1500,
            10,
            10,
        )
        .await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO threads (room_id, thread_id, latest_event_id, topological_ordering, \
                 stream_ordering) VALUES ('!room:example.org', '$root', '$root', 10, 10)",
            )
            .await
            .unwrap();

        let response = get_thread_roots(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/threads",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["chunk"][0]["event_id"], json!("$root"));

        let error = get_thread_roots(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/threads?from=nonsense",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode_of(&error), "M_INVALID_PARAM");
    }

    /// `/threads?include=participated` keeps a thread the requester replied
    /// into earlier even when the latest reply (and the root) are someone
    /// else's, and drops threads they never took part in.
    #[tokio::test]
    async fn get_thread_roots_participated_keeps_earlier_reply_threads() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        for (id, sender, stream) in [
            ("$root-participated", "@bob:example.org", 40),
            ("$root-other", "@bob:example.org", 41),
            ("$alice-earlier", "@alice:example.org", 42),
            ("$bob-latest", "@bob:example.org", 43),
        ] {
            seed_event(
                &ctx.database,
                id,
                "!room:example.org",
                sender,
                "m.room.message",
                None,
                json!({"msgtype": "m.text", "body": id}),
                1000,
                stream,
                stream,
            )
            .await;
        }
        for (child, root) in [
            ("$alice-earlier", "$root-participated"),
            ("$bob-latest", "$root-participated"),
        ] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
                     VALUES ('{child}', '{root}', 'm.thread')"
                ))
                .await
                .unwrap();
        }
        ctx.database
            .execute_unprepared(
                "INSERT INTO threads (room_id, thread_id, latest_event_id, \
                 topological_ordering, stream_ordering) VALUES \
                 ('!room:example.org', '$root-participated', '$bob-latest', 40, 43), \
                 ('!room:example.org', '$root-other', '$root-other', 41, 41)",
            )
            .await
            .unwrap();

        let response = get_thread_roots(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/threads?include=participated",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(chunk_ids(&body), ["$root-participated"]);

        // Without `include`, both threads are listed.
        let response = get_thread_roots(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/threads",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["chunk"].as_array().unwrap().len(), 2);
    }

    // -- thread bundles ---------------------------------------------------

    /// A bundled thread subtracts the viewer's ignored users' replies and
    /// still reports participation from an earlier reply, not just the latest.
    #[tokio::test]
    async fn thread_bundle_subtracts_ignored_users_and_keeps_earlier_participation() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        for (id, sender, stream) in [
            ("$thread-root", "@bob:example.org", 10),
            ("$alice-earlier", "@alice:example.org", 11),
            ("$bob-latest", "@bob:example.org", 12),
        ] {
            seed_event(
                &ctx.database,
                id,
                "!room:example.org",
                sender,
                "m.room.message",
                None,
                json!({"msgtype": "m.text", "body": id}),
                1000,
                stream,
                stream,
            )
            .await;
        }
        for child in ["$alice-earlier", "$bob-latest"] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
                     VALUES ('{child}', '$thread-root', 'm.thread')"
                ))
                .await
                .unwrap();
        }
        ctx.database
            .execute_unprepared(
                "INSERT INTO ignored_users (ignorer_user_id, ignored_user_id) \
                 VALUES ('@alice:example.org', '@bob:example.org')",
            )
            .await
            .unwrap();

        let root = shitpost_data::repo::events::get_event(&ctx.database, "$thread-root")
            .await
            .unwrap()
            .expect("root");
        let bundles = bundled_aggregations(&ctx, "@alice:example.org", &root)
            .await
            .unwrap()
            .expect("bundles");
        let thread = bundles
            .iter()
            .find(|(rel, _)| rel == "m.thread")
            .map(|(_, value)| value)
            .expect("m.thread bundle");
        // Two replies, one by ignored Bob.
        assert_eq!(thread["count"], json!(1));
        assert_eq!(thread["current_user_participated"], json!(true));
    }

    // -- relations --------------------------------------------------------

    #[tokio::test]
    async fn relation_pages_return_the_related_events() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        seed_event(
            &ctx.database,
            "$reaction",
            "!room:example.org",
            "@alice:example.org",
            "m.reaction",
            None,
            json!({
                "m.relates_to": {"rel_type": "m.annotation", "event_id": "$m1", "key": "👍"},
            }),
            1100,
            5,
            20,
        )
        .await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_relations (event_id, relates_to_id, relation_type, \
                 aggregation_key) VALUES ('$reaction', '$m1', 'm.annotation', '👍')",
            )
            .await
            .unwrap();

        // Bob is not in the room and the room is not world-readable: Synapse's
        // relations handler gates on `check_user_in_room_or_world_readable`
        // (handlers/relations.py:107), whose refusal is the plain
        // `AuthError(403, "Room previews are disabled")` = `M_FORBIDDEN`
        // (api/auth/base.py:133-160) — not the not-in-room code, which only
        // `check_user_in_room` raises.
        let error = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$m1",
                Some("bob-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode_of(&error), "M_FORBIDDEN");

        // Alice passes the gate and gets the relation page back.
        let response = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$m1",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().unwrap();
        assert_eq!(chunk.len(), 1);
        assert_eq!(chunk[0]["event_id"], json!("$reaction"));

        // An unknown parent is 404 "Unknown parent event.".
        let error = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$nope",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    /// `$m1` with a six-event reply chain hanging off it, all from Alice.
    async fn seed_relation_chain(ctx: &Ctx) {
        standard_seed(&ctx.database).await;
        for (id, body, topo, stream) in [
            ("$direct", "direct", 20, 20),
            ("$indirect", "indirect", 21, 21),
            ("$deep", "deep", 22, 22),
            ("$beyond", "beyond", 23, 23),
            ("$past_bound", "past bound", 24, 24),
            ("$unbounded", "unbounded", 25, 25),
        ] {
            seed_event(
                &ctx.database,
                id,
                "!room:example.org",
                "@alice:example.org",
                "m.room.message",
                None,
                json!({"msgtype": "m.text", "body": body}),
                1200,
                topo,
                stream,
            )
            .await;
        }
        for (child, parent) in [
            ("$direct", "$m1"),
            ("$indirect", "$direct"),
            ("$deep", "$indirect"),
            ("$beyond", "$deep"),
            ("$past_bound", "$beyond"),
            ("$unbounded", "$past_bound"),
        ] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
                     VALUES ('{child}', '{parent}', 'm.in_reply_to')"
                ))
                .await
                .unwrap();
        }
    }

    fn chunk_ids(body: &Value) -> Vec<String> {
        body["chunk"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["event_id"].as_str().unwrap().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn relation_pages_do_not_recurse_by_default() {
        let ctx = test_ctx(test_db().await).await;
        seed_relation_chain(&ctx).await;

        let response = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$m1",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(chunk_ids(&body), ["$direct"]);
        assert!(body.get("recursion_depth").is_none());
    }

    #[tokio::test]
    async fn relation_pages_recurse_through_the_complete_chain_and_report_the_depth() {
        let ctx = test_ctx(test_db().await).await;
        seed_relation_chain(&ctx).await;

        let response = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$m1?recurse=true&limit=10",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        // Backwards order puts the newest, deepest event first. $unbounded is
        // the sixth row and was discarded by the former depth <= 3 walk.
        assert_eq!(
            chunk_ids(&body),
            [
                "$unbounded",
                "$past_bound",
                "$beyond",
                "$deep",
                "$indirect",
                "$direct"
            ]
        );
        assert_eq!(body["recursion_depth"], json!(3));

        // The path-scoped endpoint recurses the same way.
        let response = get_relating_events_with_rel_type(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$m1/m.in_reply_to?recurse=true&limit=10",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(
            chunk_ids(&body),
            [
                "$unbounded",
                "$past_bound",
                "$beyond",
                "$deep",
                "$indirect",
                "$direct"
            ]
        );

        // `recurse=false` explicitly stays direct-only and omits the depth.
        let response = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$m1?recurse=false",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(chunk_ids(&body), ["$direct"]);
        assert!(body.get("recursion_depth").is_none());
    }

    /// `prev_batch` names the position before the page's first relation, so
    /// feeding it back with `dir=f` resumes at the page start (Synapse's
    /// bidirectional relation pagination tokens).
    #[tokio::test]
    async fn relation_prev_batch_round_trips_to_the_page_start() {
        let ctx = test_ctx(test_db().await).await;
        seed_relation_chain(&ctx).await;

        let response = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/relations/$m1?limit=1&dir=b&recurse=true",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(chunk_ids(&body), ["$unbounded"]);
        let prev = body["prev_batch"].as_str().expect("prev_batch").to_owned();
        assert!(body.get("next_batch").is_some());

        // Forward from `prev_batch`: `from` is an exclusive minimum, so the
        // page starts at the relation `prev_batch` precedes.
        let response = get_relating_events(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v1/rooms/!room:example.org/relations/$m1?limit=1&dir=f&recurse=true&from={prev}"
                ),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(chunk_ids(&body), ["$unbounded"]);
    }

    // -- send / redact ----------------------------------------------------

    #[tokio::test]
    async fn send_message_replays_the_transaction_id() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_txn_id_device_id (event_id, room_id, user_id, device_id, \
                 txn_id, inserted_ts) VALUES ('$m1', '!room:example.org', '@alice:example.org', \
                 'ALICEDEV', 'txn-1', 0)",
            )
            .await
            .unwrap();

        let response = send_message(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/send/m.room.message/txn-1",
                Some("alice-token"),
                Some(json!({"body": "hello"})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(body_json(response).await, json!({"event_id": "$m1"}));
    }

    /// MSC3912: a redaction may also redact direct related events; permission
    /// failures on one related event do not abort the main redaction.
    #[tokio::test]
    async fn redaction_with_rel_types_redacts_related_events() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        seed_event(
            &ctx.database,
            "$edit",
            "!room:example.org",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({
                "body": "* edited",
                "msgtype": "m.text",
                "m.new_content": {"body": "edited", "msgtype": "m.text"},
                "m.relates_to": {"event_id": "$m1", "rel_type": "m.replace"}
            }),
            1010,
            22,
            22,
        )
        .await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO stream_sequences (stream_name, last_id) \
                 VALUES ('events_stream_seq', 22) ON CONFLICT (stream_name) DO UPDATE SET last_id = 22",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
                 VALUES ('$edit', '$m1', 'm.replace')",
            )
            .await
            .unwrap();
        let response = redact_event(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/redact/$m1/redact-rel",
                Some("alice-token"),
                Some(json!({"with_rel_types": ["m.replace"]})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let count: i64 = ctx
            .database
            .query_one_raw(shitpost_data::repo::sql_stmt(
                ctx.database.get_database_backend(),
                "SELECT COUNT(*) FROM events WHERE room_id = '!room:example.org' \
                 AND type = 'm.room.redaction'",
                [],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap();
        assert_eq!(count, 2);
        let related_redaction: String = ctx
            .database
            .query_one_raw(shitpost_data::repo::sql_stmt(
                ctx.database.get_database_backend(),
                "SELECT redacts FROM redactions WHERE redacts = '$edit' LIMIT 1",
                [],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap();
        assert_eq!(related_redaction, "$edit");
    }

    #[tokio::test]
    async fn redact_event_replays_and_refuses_suspended_senders() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_txn_id_device_id (event_id, room_id, user_id, device_id, \
                 txn_id, inserted_ts) VALUES ('$redact1', '!room:example.org', \
                 '@alice:example.org', 'ALICEDEV', 'redact-1', 0)",
            )
            .await
            .unwrap();

        let response = redact_event(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/redact/$m1/redact-1",
                Some("alice-token"),
                Some(json!({"reason": "spam"})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(body_json(response).await, json!({"event_id": "$redact1"}));

        // A suspended account may only redact its own events (Synapse
        // rest/client/room.py:1343-1360): redacting somebody else's event is
        // 403 `M_USER_SUSPENDED` — the wire value of
        // `Codes.USER_ACCOUNT_SUSPENDED` (api/errors.py:106).
        seed_event(
            &ctx.database,
            "$bob",
            "!room:example.org",
            "@bob:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "bob"}),
            1010,
            6,
            21,
        )
        .await;
        shitpost_data::repo::accounts::set_user_suspended_status(
            &ctx.database,
            "@alice:example.org",
            true,
        )
        .await
        .unwrap();
        let error = redact_event(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/redact/$bob/redact-2",
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");
    }

    /// A suspended account may not send room events (Synapse
    /// `create_event`, message.py:666-708): `sendMessage` is 403
    /// `M_USER_SUSPENDED` "Sending messages while account is suspended is not
    /// allowed.", while the corrective redaction of the account's own events
    /// still goes through.
    #[tokio::test]
    async fn send_message_refuses_suspended_senders() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        shitpost_data::repo::accounts::set_user_suspended_status(
            &ctx.database,
            "@alice:example.org",
            true,
        )
        .await
        .unwrap();

        let error = send_message(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/send/m.room.message/sus-1",
                Some("alice-token"),
                Some(json!({"body": "hello"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");

        // The corrective half of the gate (redact the account's own events,
        // message.py:678-691) is keyed on `content.redacts` — Synapse
        // hard-indexes `event_dict["content"]["redacts"]` (message.py:684)
        // and never reads the pre-v11 top-level `redacts` field `/redact/`
        // sets on a room before v11. With the target only in that top-level
        // field the gate raises KeyError -> 500 in Synapse, and this server
        // matches it: the request is targetless to the gate. (`/send/` with
        // the target in the body content is the shape that stays open — see
        // `send_message_enforces_redaction_ownness`.)
        let error = redact_event(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/redact/$m1/sus-2",
                Some("alice-token"),
                Some(json!({"reason": "cleanup"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.0.status_code,
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "Synapse KeyError->500s on a top-level-only redacts target (message.py:684)"
        );
    }

    #[tokio::test]
    async fn redact_event_enforces_redaction_permissions() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        // Bob joins with power level 0 (`users_default`), so he may only
        // redact his own events (Synapse `event_auth.check_redaction`).
        seed_event(
            &ctx.database,
            "$bobjoin",
            "!room:example.org",
            "@bob:example.org",
            "m.room.member",
            Some("@bob:example.org"),
            json!({"membership": "join"}),
            1005,
            6,
            20,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@bob:example.org",
            "$bobjoin",
            "join",
            20,
        )
        .await;
        // The join must also be part of the DAG state the tips resolve (state
        // group 1), not just `current_state_events`: the send path's auth
        // rules read the state at the forward extremities and would otherwise
        // see Bob as never joined (Synapse's event context is tip-state too).
        ctx.database
            .execute_unprepared(
                "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id) \
                 VALUES (1, '!room:example.org', 'm.room.member', '@bob:example.org', '$bobjoin')",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('$bobjoin', 1)",
            )
            .await
            .unwrap();

        let error = redact_event(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/redact/$m1/redact-x",
                Some("bob-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_FORBIDDEN");

        // A redaction of an unknown event is 404 once the sender lacks redact
        // rights (Synapse "Could not find event ...").
        let error = redact_event(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/redact/$nope/redact-y",
                Some("bob-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn redact_event_refuses_msc2716_events() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        for (index, (event_id, event_type)) in [
            ("$ins", "m.room.insertion"),
            ("$batch", "m.room.batch"),
            ("$marker", "m.room.marker"),
        ]
        .into_iter()
        .enumerate()
        {
            seed_event(
                &ctx.database,
                event_id,
                "!room:example.org",
                "@alice:example.org",
                event_type,
                None,
                json!({}),
                1000,
                100 + index as i64,
                100 + index as i64,
            )
            .await;
            let error = redact_event(
                &ctx,
                request(
                    http::Method::PUT,
                    &format!(
                        "/_matrix/client/v3/rooms/!room:example.org/redact/{event_id}/txn-{event_type}"
                    ),
                    Some("alice-token"),
                    Some(json!({})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
            assert_eq!(errcode_of(&error), "M_UNKNOWN");
        }
    }

    /// The `/send/m.room.redaction` shape the gap names: the target only
    /// rides in `content.redacts` and the request carries no top-level
    /// `redacts` (`send_message` passes `redacts: None`). A PL 0 sender may
    /// not censor another sender's event (Synapse `handle_new_client_event`
    /// message.py:2145-2168 + `event_auth.check_redaction`: 403 "You don't
    /// have permission to redact events"), and a suspended sender may only
    /// redact their own events (Synapse `create_event` message.py:681-691:
    /// 403 `M_USER_SUSPENDED`).
    #[tokio::test]
    async fn send_message_enforces_redaction_ownness() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        // Bob joins with power level 0 (`users_default`) and sends a message,
        // so there is a `$bobsay` the suspended gate can be pointed at.
        seed_event(
            &ctx.database,
            "$bobjoin",
            "!room:example.org",
            "@bob:example.org",
            "m.room.member",
            Some("@bob:example.org"),
            json!({"membership": "join"}),
            1005,
            6,
            20,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@bob:example.org",
            "$bobjoin",
            "join",
            20,
        )
        .await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id)                  VALUES (1, '!room:example.org', 'm.room.member', '@bob:example.org', '$bobjoin')",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('$bobjoin', 1)",
            )
            .await
            .unwrap();
        seed_event(
            &ctx.database,
            "$bobsay",
            "!room:example.org",
            "@bob:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hello"}),
            1006,
            7,
            21,
        )
        .await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('$bobsay', 1)",
            )
            .await
            .unwrap();

        // Bob (PL 0, below the `redact` level 50) cannot redact Alice's $m1.
        let error = send_message(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/send/m.room.redaction/send-red-1",
                Some("bob-token"),
                Some(json!({"redacts": "$m1", "reason": "x"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_FORBIDDEN");

        // A suspended Alice cannot redact Bob's event through `/send/` — the
        // gate reads `content.redacts` and enforces own-ness (message.py:681-691).
        shitpost_data::repo::accounts::set_user_suspended_status(
            &ctx.database,
            "@alice:example.org",
            true,
        )
        .await
        .unwrap();
        let error = send_message(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/send/m.room.redaction/send-red-2",
                Some("alice-token"),
                Some(json!({"redacts": "$bobsay", "reason": "x"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");

        // The corrective half stays open: a suspended Alice may still redact
        // her own $m1 through `/send/` (the gate falls through; the room
        // checks and persist then accept it). The allocator must hand out ids
        // past the seeded ones (`events_stream_seq` starts at 0).
        ctx.database
            .execute_unprepared(
                "INSERT INTO stream_sequences (stream_name, last_id)                  VALUES ('events_stream_seq', 21)",
            )
            .await
            .unwrap();
        let response = send_message(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/send/m.room.redaction/send-red-3",
                Some("alice-token"),
                Some(json!({"redacts": "$m1", "reason": "cleanup"})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    /// A redaction that names no target at all must never create an event.
    /// Synapse `create_event` (message.py:684) hard-indexes
    /// `event_dict["content"]["redacts"]` -> KeyError -> 500,
    /// `is_admin_redaction` (message.py:2227) asserts `redacts is not None`,
    /// and `handle_new_client_event` (message.py:2112) asserts
    /// `event.redacts is not None` — so a suspended account cannot smuggle a
    /// message through as a targetless redaction, and the same shape is
    /// refused for a non-suspended sender too.
    #[tokio::test]
    async fn send_message_refuses_targetless_redactions() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        // The allocator must hand out ids past the seeded ones for the sends
        // below to be able to persist at all (`events_stream_seq` starts at 0).
        ctx.database
            .execute_unprepared(
                "INSERT INTO stream_sequences (stream_name, last_id)                  VALUES ('events_stream_seq', 21)",
            )
            .await
            .unwrap();
        let before = event_count(&ctx.database).await;

        // Alice is account-suspended and still joined to the room. The body
        // is the spam shape from the finding: an `m.room.redaction` with no
        // `redacts` anywhere, carrying an ordinary message payload.
        shitpost_data::repo::accounts::set_user_suspended_status(
            &ctx.database,
            "@alice:example.org",
            true,
        )
        .await
        .unwrap();
        let error = send_message(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/send/m.room.redaction/txn-9",
                Some("alice-token"),
                Some(json!({
                    "reason": "hello everyone",
                    "body": "spam",
                    "msgtype": "m.text",
                })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.0.status_code,
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "Synapse raises before creating the event (message.py:684/2227/2112)"
        );
        let message = match &error.0.body {
            ruma::api::error::ErrorBody::Standard(standard) => standard.message.clone(),
            ruma::api::error::ErrorBody::Json(value) => value
                .get("error")
                .and_then(|text| text.as_str())
                .unwrap_or_default()
                .to_owned(),
            _ => String::new(),
        };
        assert!(
            message.contains("redacts"),
            "the refusal must name the missing target, got: {message}"
        );
        assert_eq!(
            event_count(&ctx.database).await,
            before,
            "no event may be persisted"
        );

        // The same shape is refused for a non-suspended sender: the later
        // redaction block raises too (message.py:2227/2112), so `/send/`
        // cannot be used to mint a targetless event at all.
        shitpost_data::repo::accounts::set_user_suspended_status(
            &ctx.database,
            "@alice:example.org",
            false,
        )
        .await
        .unwrap();
        let error = send_message(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/send/m.room.redaction/txn-10",
                Some("alice-token"),
                Some(json!({"reason": "hello everyone", "body": "spam"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.0.status_code,
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "Synapse asserts redacts is not None (message.py:2227/2112)"
        );
        assert_eq!(
            event_count(&ctx.database).await,
            before,
            "no event may be persisted"
        );
    }

    // -- initialSync ------------------------------------------------------

    #[tokio::test]
    async fn room_initial_sync_snapshots_the_room() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        shitpost_data::repo::account_data::add_tag_to_room(
            &ctx.database,
            "@alice:example.org",
            "!room:example.org",
            "u.work",
            &json!({"order": 0.9}),
        )
        .await
        .unwrap();

        let response = room_initial_sync(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/initialSync?limit=2",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["room_id"], json!("!room:example.org"));
        assert_eq!(body["membership"], json!("join"));
        let chunk = body["messages"]["chunk"].as_array().unwrap();
        assert_eq!(chunk.len(), 2, "limit is honoured");
        assert!(body["messages"]["start"].is_string());
        assert!(body["messages"]["end"].is_string());
        let state = body["state"].as_array().unwrap();
        assert!(
            state
                .iter()
                .any(|event| event["type"] == json!("m.room.member"))
        );
        let account_data = body["account_data"].as_array().unwrap();
        assert!(
            account_data
                .iter()
                .any(|entry| entry["type"] == json!("m.tag"))
        );
    }

    // -- shared request plumbing ------------------------------------------

    #[test]
    fn path_args_take_them_in_placeholder_order() {
        let args = path_args(
            "/_matrix/client/v3/rooms/{room_id}/send/{event_type}/{txn_id}",
            "/_matrix/client/v3/rooms/!room:example.org/send/m.room.message/txn%2F1",
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "!room:example.org".to_owned(),
                "m.room.message".to_owned(),
                "txn/1".to_owned()
            ]
        );
    }

    #[test]
    fn wire_json_folds_a_timeline_event_to_client_shape() {
        let stored = StoredEvent {
            event: std::sync::Arc::new(
                serde_json::from_value(json!({
                    "event_id": "$a",
                    "room_id": "!r:example.org",
                    "sender": "@a:example.org",
                    "type": "m.room.message",
                    "origin_server_ts": 1234,
                    "content": {"msgtype": "m.text", "body": "hi"},
                }))
                .unwrap(),
            ),
            stream_ordering: 7,
            topological_ordering: 7,
            replaces_state: None,
        };
        let json = message::wire_stored(&stored, &Default::default()).unwrap();
        assert_eq!(json["event_id"], json!("$a"));
        assert_eq!(json["type"], json!("m.room.message"));
        assert_eq!(json["content"]["body"], json!("hi"));
        assert_eq!(json["origin_server_ts"], json!(1234));
    }

    /// MSC2326 labels reach the shared `RoomEventFilterSql` (the single labels
    /// SQL implementation), lifted from the raw `filter=` JSON because ruma's
    /// `RoomEventFilter` has no such fields.
    #[test]
    fn labels_reach_the_shared_filter_sql() {
        // Synapse's `org.matrix.labels` spelling, in the query parameter.
        let labels = label_filter_from_query(
            "dir=b&filter=%7B%22org.matrix.labels%22%3A%5B%22pin%22%5D%2C%22org.matrix.not_labels%22%3A%5B%22spam%22%5D%7D",
        )
        .unwrap();
        assert_eq!(labels.labels, Some(vec!["pin".to_owned()]));
        assert_eq!(labels.not_labels, vec!["spam".to_owned()]);

        let sql = filter_to_sql(
            &ruma::api::client::filter::RoomEventFilter::default(),
            &labels,
        );
        assert_eq!(sql.labels, Some(vec!["pin".to_owned()]));
        // Synapse stream.py:536-538 pushes ONLY the positive `labels` clause
        // into SQL ("applying the not_labels filter via a SQL query is
        // non-trivial") and leaves `not_labels` to `Filter.check_fields`
        // after the query (pagination.py:686). RoomEventFilterSql therefore
        // has no negative-label field at all: NOT EXISTS would shrink the row
        // count behind LIMIT and move the page's end token off Synapse's.
        // The clause must be non-empty so the pagination query actually
        // restricts (Synapse `stream.py:filter_to_clause`).
        let (clause, _args) = sql.to_sql();
        assert!(clause.contains("label = ?"), "got {clause}");
        assert!(
            !clause.contains("NOT EXISTS"),
            "not_labels must not be applied in SQL: {clause}"
        );

        // The spec-flavoured `labels` spelling is NOT what Synapse reads
        // (`Filter.__init__`, api/filtering.py:349-350 consults only
        // `org.matrix.labels` / `org.matrix.not_labels`), so it must not
        // restrict anything here either.
        let labels =
            label_filter_from_query("filter=%7B%22labels%22%3A%5B%22pin%22%5D%7D").unwrap();
        assert_eq!(
            labels.labels, None,
            "a bare `labels` key is silently ignored, like Synapse"
        );

        // No filter parameter: no restriction.
        let labels = label_filter_from_query("dir=b").unwrap();
        assert!(labels.labels.is_none());
        assert!(labels.not_labels.is_empty());
    }

    /// Synapse `check_valid_filter`: a non-array labels value (and a
    /// non-object filter body) is a 400, not a silently-empty allowlist.
    #[test]
    fn labels_filter_validation_rejects_wrong_shapes() {
        for query in [
            // `org.matrix.labels` is a string, not an array.
            "filter=%7B%22org.matrix.labels%22%3A%22pin%22%7D",
            // An array with a non-string item.
            "filter=%7B%22org.matrix.not_labels%22%3A%5B1%5D%7D",
            // Not a JSON object at all.
            "filter=%5B%5D",
        ] {
            let error = label_filter_from_query(query).unwrap_err();
            assert_eq!(error.0.status_code, axum::http::StatusCode::BAD_REQUEST);
            let response = error.0.try_into_http_response::<Vec<u8>>().unwrap();
            let body: Value = serde_json::from_slice(response.body()).unwrap();
            assert_eq!(body["errcode"], "M_INVALID_PARAM");
        }
    }

    // -- limit caps --------------------------------------------------------

    /// `count` bulk messages after `standard_seed`'s events, each with its own
    /// state-group reference so visibility filtering keeps them.
    async fn seed_bulk_messages(db: &DatabaseConnection, count: usize) {
        let mut events = String::new();
        let mut jsons = String::new();
        let mut groups = String::new();
        for n in 0..count {
            let id = format!("$bulk{n}");
            let topo = 1000 + n as i64;
            events.push_str(&format!(
                "({topo}, '{id}', 'm.room.message', '!room:example.org', 0, {topo}, \
                 1000, '@alice:example.org', {topo}, NULL),"
            ));
            jsons.push_str(&format!(
                "('{id}', '!room:example.org', '{{}}', '{}'),",
                json!({
                    "event_id": id,
                    "room_id": "!room:example.org",
                    "sender": "@alice:example.org",
                    "type": "m.room.message",
                    "origin_server_ts": 1000,
                    "content": {"msgtype": "m.text", "body": "bulk"},
                })
                .to_string()
                .replace('\'', "''")
            ));
            groups.push_str(&format!("('{id}', 1),"));
        }
        for sql in [
            format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, \
                 depth, origin_server_ts, sender, stream_ordering, state_key) VALUES {}",
                events.trim_end_matches(',')
            ),
            format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json) VALUES {}",
                jsons.trim_end_matches(',')
            ),
            format!(
                "INSERT INTO event_to_state_groups (event_id, state_group) VALUES {}",
                groups.trim_end_matches(',')
            ),
        ] {
            db.execute_unprepared(&sql).await.expect("bulk seed");
        }
    }

    #[tokio::test]
    async fn get_room_events_caps_the_page_at_1000() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        seed_bulk_messages(&ctx.database, 1005).await;

        let response = get_room_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/messages?dir=b&limit=5000",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["chunk"].as_array().unwrap().len(), 1000);
        assert_eq!(body["limited"], json!(true));
    }

    #[tokio::test]
    async fn get_event_context_caps_the_context_at_100() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        seed_bulk_messages(&ctx.database, 105).await;

        let response = get_event_context(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/context/$bulk50?limit=1000",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        let before = body["events_before"].as_array().unwrap().len();
        let after = body["events_after"].as_array().unwrap().len();
        assert!(before + after <= 100, "{before} + {after}");
        assert_eq!(before + after, 100);
    }

    #[tokio::test]
    async fn get_thread_roots_caps_the_page_at_100() {
        let ctx = test_ctx(test_db().await).await;
        standard_seed(&ctx.database).await;
        seed_bulk_messages(&ctx.database, 105).await;
        let mut threads = String::new();
        for n in 0..105 {
            let id = format!("$bulk{n}");
            let topo = 1000 + n as i64;
            threads.push_str(&format!(
                "('!room:example.org', '{id}', '{id}', {topo}, {topo}),"
            ));
        }
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO threads (room_id, thread_id, latest_event_id, \
                 topological_ordering, stream_ordering) VALUES {}",
                threads.trim_end_matches(',')
            ))
            .await
            .unwrap();

        let response = get_thread_roots(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/rooms/!room:example.org/threads?limit=5000",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["chunk"].as_array().unwrap().len(), 100);
        assert!(body["next_batch"].is_string());
    }
}
