//! The deprecated v1 event-stream and initial-sync operations.
//!
//! Synapse's own cut puts these next to `/sync` (`rest/client/events.py`
//! serves both `getEvents` and `peekEvents`; `rest/client/initial_sync.py`
//! serves `initialSync`; `handlers/events.py:EventStreamHandler` and
//! `handlers/initial_sync.py:InitialSyncHandler` sit beside `SyncHandler`).
//! ruma dropped the pre-v3 request types, so the request is parsed from the
//! query string and the response is assembled as client-format JSON — the
//! same client format [`crate::message::wire_json`] produces for `/sync`.
//!
//! `peekEvents` differs from `getEvents` only in the peeking flags: Synapse
//! requires a `room_id` for a guest and marks `is_peeking`, which
//! [`crate::visibility`] then honours. `getOneEvent` shares Synapse's
//! `EventHandler.get_event` with `rooms.getOneRoomEvent`.
//!
//! Long-poll for `getEvents` is the same durable-token poll `/sync` uses.

use std::collections::HashSet;
use std::time::Duration;

use axum::response::Response;
use bytes::Bytes;
use http::Request as HttpRequest;
use ruma::events::room::member::MembershipState;
use serde_json::{Value, json};
use shitpost_core::types::{Session, StoredEvent};
use shitpost_core::{ApiError, Result, RoomStreamToken, StreamToken};

use crate::Ctx;
use crate::message::{UnsignedExtras, wire_stored};
use crate::sync::{db, percent_decode, stream_instances, token_error};
use crate::visibility;

/// `GET /_matrix/client/v3/events` — getEvents (and the merged `peekEvents`).
///
/// Synapse: `rest/client/events.py:EventStreamRestServlet` +
/// `handlers/events.py:EventStreamHandler.get_stream`.
pub async fn get_events(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    event_stream(ctx, request, false).await
}

/// `GET /_matrix/client/v3/events` — peekEvents (merged into `getEvents`).
pub async fn peek_events(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    event_stream(ctx, request, true).await
}

/// The shared implementation of `getEvents` / `peekEvents`.
///
/// Synapse `rest/client/events.py:EventStreamRestServlet.on_GET` (53-59):
/// `room_id` is optional — only a guest is told it must specify one. With no
/// `room_id` the stream covers every room the user can see
/// (`handlers/events.py:EventStreamHandler.get_stream` -> the user's joined
/// rooms).
async fn event_stream(ctx: &Ctx, request: HttpRequest<Bytes>, peeking: bool) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let query = query_pairs(request.uri().query().unwrap_or(""));
    let room_id = query.get("room_id").cloned().filter(|id| !id.is_empty());
    // Synapse: `if requester.is_guest: if b"room_id" not in args: raise
    // SynapseError(400, "Guest users must specify room_id param")` — the rule
    // is guest-only, and it is `missing_param`, not `forbidden`.
    if session.is_guest && room_id.is_none() {
        return Err(ApiError::missing_param("room_id"));
    }

    let instances = stream_instances(ctx).await?;
    let from = match query.get("from") {
        Some(raw) => Some(StreamToken::decode(raw, &instances).map_err(token_error)?),
        None => None,
    };
    let timeout = query
        .get("timeout")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    // Synapse `EventStreamRestServlet`: `PaginationConfig.from_request(self.store,
    // request, default_limit=10)` — an explicit `limit=` is honoured and the
    // page is cut at `events[:limit]` (handlers/room.py:2281-2293).
    let limit: i64 = query
        .get("limit")
        .and_then(|value| value.parse().ok())
        .filter(|limit| *limit > 0)
        .unwrap_or(10);

    // Long-poll on the same process-local/Redis stream hints as /sync. The
    // outer timer keeps a short poll short even when the helper's fallback
    // interval (five seconds with Redis) is longer than the requested wait.
    let wait = Duration::from_millis(timeout).min(super::MAX_WAIT);
    let mut now = current_token(ctx).await?;
    if !wait.is_zero() && from.as_ref() == Some(&now) {
        if let Ok(waited) = tokio::time::timeout(
            wait,
            super::wait_for_stream_progress(ctx, &from, &now, wait),
        )
        .await
        {
            waited?;
        }
        now = current_token(ctx).await?;
    }

    let from_key = from
        .as_ref()
        .map(|token| token.room_key.clone())
        .unwrap_or_default();

    // Synapse `_get_room_ids`: an explicit `room_id` is honoured when the user
    // is joined or the room is world-readable; without one the stream covers
    // the user's joined rooms.
    let (events, next) = match room_id {
        Some(room_id) => {
            let membership = crate::event_auth::check_user_in_room_or_world_readable(
                ctx,
                &room_id,
                session.user_id.as_ref(),
                true,
            )
            .await?;
            let is_peeking = peeking || membership.1.is_none();
            let (events, next, _limited) =
                shitpost_data::repo::events::paginate_room_events_by_stream_ordering(
                    &ctx.database,
                    &room_id,
                    &from_key,
                    Some(&now.room_key),
                    ruma::api::Direction::Forward,
                    limit,
                )
                .await
                .map_err(db)?;
            let filtered = visibility::filter_and_transform_events_for_client(
                ctx,
                session.user_id.as_ref(),
                events,
                is_peeking,
                &HashSet::new(),
            )
            .await?;
            (filtered, next)
        }
        None => {
            // Synapse `handlers/room.py:RoomEventSource.get_new_events`: the
            // user's own membership changes (invites/bans/leaves of rooms they
            // are not joined to) are PREPENDED to one page per joined room,
            // then merged by `stream_ordering` and cut at `limit`; the end
            // token is the last event's stream position.
            let room_ids: Vec<String> = shitpost_data::repo::rooms::get_rooms_for_user(
                &ctx.database,
                session.user_id.as_str(),
            )
            .await
            .map_err(db)?
            .into_iter()
            .collect();
            let membership_changes = shitpost_data::repo::events::get_membership_changes_for_user(
                &ctx.database,
                session.user_id.as_str(),
                &from_key,
                &now.room_key,
            )
            .await
            .map_err(db)?;
            let per_room = shitpost_data::repo::events::get_room_events_stream_for_rooms(
                &ctx.database,
                &room_ids,
                from_key.clone(),
                Some(now.room_key.clone()),
                ruma::api::Direction::Forward,
                limit,
            )
            .await
            .map_err(db)?;
            let mut merged: Vec<StoredEvent> = membership_changes;
            merged.extend(
                per_room
                    .into_values()
                    .flat_map(|(events, _next, _limited)| events),
            );
            merged.sort_by_key(|event| event.stream_ordering);
            // A membership event of a joined room is in both sources; the
            // chunk carries each event once.
            let mut seen = HashSet::new();
            merged.retain(|event| seen.insert(event.event.event_id().to_string()));
            merged.truncate(limit as usize);
            let next = merged
                .last()
                .map(|event| RoomStreamToken::live(event.stream_ordering))
                .unwrap_or_else(|| now.room_key.clone());
            let filtered = visibility::filter_and_transform_events_for_client(
                ctx,
                session.user_id.as_ref(),
                merged,
                false,
                &HashSet::new(),
            )
            .await?;
            (filtered, next)
        }
    };

    let delayed = crate::sync::delayed_for(ctx, &events).await?;
    let mut chunk = Vec::with_capacity(events.len());
    for event in &events {
        chunk.push(client_event_json(
            event,
            session.user_id.as_str(),
            &delayed,
        )?);
    }
    let next_batch = next.encode(&instances).map_err(token_error)?;

    let body = json!({
        "start": from
            .as_ref()
            .map(|token| token.encode(&instances))
            .transpose()
            .map_err(token_error)?
            .unwrap_or_default(),
        "end": next_batch,
        "chunk": chunk,
    });
    json_response(&body)
}

/// `GET /_matrix/client/v3/events/{eventId}` — getOneEvent
///
/// Synapse: `rest/client/events.py:EventRestServlet` +
/// `handlers/events.py:EventHandler.get_event`.
pub async fn get_one_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let path = request.uri().path().to_owned();
    let event_id = path
        .rsplit('/')
        .next()
        .filter(|segment| !segment.is_empty())
        .map(percent_decode)
        .ok_or_else(|| ApiError::missing_param("eventId"))?;
    let event_id = event_id.as_str();

    let stored = shitpost_data::repo::events::get_event(&ctx.database, event_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Event not found"))?;

    let membership = crate::event_auth::check_user_in_room_or_world_readable(
        ctx,
        stored.event.room_id().as_str(),
        session.user_id.as_ref(),
        true,
    )
    .await?;
    let is_peeking = membership.1.is_none();
    let filtered = visibility::filter_and_transform_events_for_client(
        ctx,
        session.user_id.as_ref(),
        vec![stored],
        is_peeking,
        &HashSet::new(),
    )
    .await?;
    let Some(event) = filtered.into_iter().next() else {
        return Err(ApiError::not_found("Event not found"));
    };
    let delayed = crate::sync::delayed_for(ctx, std::slice::from_ref(&event)).await?;
    json_response(&client_event_json(
        &event,
        session.user_id.as_str(),
        &delayed,
    )?)
}

/// `GET /_matrix/client/v3/initialSync` — initialSync
///
/// Synapse: `rest/client/initial_sync.py:InitialSyncRestServlet` +
/// `handlers/initial_sync.py:InitialSyncHandler._snapshot_all_rooms` (131-298).
///
/// The v1 payload is `{"end", "presence", "rooms", "receipts", "account_data"}`
/// and `rooms` is an ARRAY of `RoomInfo` (specs old_sync.yaml), not a map. Each
/// entry carries `room_id`, `membership`, `visibility`, and for a join/leave a
/// `messages` `PaginationChunk` (`{chunk, start, end}` — the /messages paging
/// pair, not the /sync timeline shape), `state`, and `account_data`. Invites
/// carry `inviter` + `invite` only. Synapse's snapshot has no per-room
/// ephemeral and no unread_notifications block. `archived=true` adds the rooms
/// the user has left (Synapse `include_archived`).
pub async fn initial_sync(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    let (parts, _body) = request.into_parts();
    let query = query_pairs(parts.uri.query().unwrap_or(""));
    let limit: usize = query
        .get("limit")
        .and_then(|value| value.parse().ok())
        .unwrap_or(10);
    // Synapse `rest/client/initial_sync.py:46`: `archived` defaults to false
    // (INVITE+JOIN); true adds LEAVE.
    let include_archived = query
        .get("archived")
        .is_some_and(|value| matches!(value.as_str(), "true" | "yes" | "1" | "on"));

    let instances = stream_instances(ctx).await?;
    let now = current_token(ctx).await?;
    let end = now.encode(&instances).map_err(token_error)?;

    // Synapse `_snapshot_all_rooms`: INVITE+JOIN, plus LEAVE when archived.
    let mut memberships = vec![MembershipState::Invite, MembershipState::Join];
    if include_archived {
        memberships.push(MembershipState::Leave);
    }
    let room_list = shitpost_data::repo::rooms::get_rooms_for_local_user_where_membership_is(
        &ctx.database,
        &user_id,
        &memberships,
    )
    .await
    .map_err(db)?;

    let public: HashSet<String> = shitpost_data::repo::rooms::get_public_room_ids(&ctx.database)
        .await
        .map_err(db)?
        .into_iter()
        .collect();
    let tags_by_room =
        shitpost_data::repo::account_data::get_tags_for_user(&ctx.database, &user_id)
            .await
            .map_err(db)?;

    // Synapse `rooms_ret`: an ARRAY of RoomInfo, one entry per room.
    let mut rooms: Vec<Value> = Vec::new();
    let mut joined_rooms: Vec<String> = Vec::new();
    for (room_id, member_stream, _topo) in room_list {
        let (_, membership) =
            shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                &ctx.database,
                &user_id,
                &room_id,
            )
            .await
            .map_err(db)?
            .unwrap_or_else(|| (String::new(), String::new()));
        let mut d = serde_json::Map::new();
        d.insert("room_id".to_owned(), json!(room_id));
        d.insert("membership".to_owned(), json!(membership));
        // Synapse: `"public" if event.room_id in public_room_ids else "private"`.
        d.insert(
            "visibility".to_owned(),
            json!(if public.contains(&room_id) {
                "public"
            } else {
                "private"
            }),
        );

        if membership == "invite" {
            // Synapse: `d["inviter"] = event.sender` and the serialized invite
            // event under `invite`.
            if let Some((event_id, _)) =
                shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                    &ctx.database,
                    &user_id,
                    &room_id,
                )
                .await
                .map_err(db)?
                && let Some(stored) =
                    shitpost_data::repo::events::get_event(&ctx.database, &event_id)
                        .await
                        .map_err(db)?
            {
                d.insert(
                    "inviter".to_owned(),
                    json!(stored.event.sender().to_string()),
                );
                let delayed = crate::sync::delayed_for(ctx, std::slice::from_ref(&stored)).await?;
                d.insert(
                    "invite".to_owned(),
                    client_event_json(&stored, &user_id, &delayed)?,
                );
            }
            rooms.push(Value::Object(d));
            continue;
        }
        if membership != "join" && membership != "leave" {
            continue;
        }
        if membership == "join" {
            joined_rooms.push(room_id.clone());
        }
        rooms.push(Value::Object(d));
        let Some(d) = rooms.last_mut().and_then(Value::as_object_mut) else {
            continue;
        };

        // Synapse: for a leave the snapshot ends at the departure
        // (`RoomStreamToken(stream=event.event_pos.stream)`).
        let end_token = if membership == "leave" {
            RoomStreamToken::live(member_stream)
        } else {
            now.room_key.clone()
        };
        // Synapse `get_recent_events_for_room`: backwards from `end_token`,
        // the page returned in ascending order plus a token at the start of
        // the returned events.
        let (events, page_start, _limited) =
            shitpost_data::repo::events::paginate_room_events_by_stream_ordering(
                &ctx.database,
                &room_id,
                &end_token,
                None,
                ruma::api::Direction::Backward,
                limit as i64,
            )
            .await
            .map_err(db)?;
        let mut events: Vec<StoredEvent> = events;
        events.reverse();
        let filtered = visibility::filter_and_transform_events_for_client(
            ctx,
            &user_id,
            events,
            false,
            &HashSet::new(),
        )
        .await?;
        let delayed = crate::sync::delayed_for(ctx, &filtered).await?;
        let mut chunk = Vec::with_capacity(filtered.len());
        for event in &filtered {
            chunk.push(client_event_json(event, &user_id, &delayed)?);
        }

        // Synapse: current state for a join, the state at the departure for a
        // leave (`_state_storage_controller.get_state_for_events`).
        let state_ids = if membership == "leave" {
            let (event_id, _) =
                shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                    &ctx.database,
                    &user_id,
                    &room_id,
                )
                .await
                .map_err(db)?
                .unwrap_or_default();
            if event_id.is_empty() {
                Default::default()
            } else {
                shitpost_data::repo::state::get_state_ids_for_event(
                    &ctx.database,
                    &event_id,
                    Default::default(),
                )
                .await
                .map_err(db)?
            }
        } else {
            shitpost_data::repo::state::get_current_state_ids(
                &ctx.database,
                &room_id,
                Default::default(),
            )
            .await
            .map_err(db)?
        };
        let mut state_ids: Vec<String> = state_ids.into_values().map(|id| id.to_string()).collect();
        state_ids.sort();
        let state_events =
            shitpost_data::repo::events::get_events_as_list(&ctx.database, &state_ids)
                .await
                .map_err(db)?
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
        let state_events = visibility::filter_and_transform_events_for_client(
            ctx,
            &user_id,
            state_events,
            false,
            &HashSet::new(),
        )
        .await?;
        let delayed = crate::sync::delayed_for(ctx, &state_events).await?;
        let mut state = Vec::with_capacity(state_events.len());
        for event in &state_events {
            state.push(client_event_json(event, &user_id, &delayed)?);
        }

        // Room account data (incl. `m.tag`) — Synapse `account_data_events`.
        let mut account_events: Vec<Value> = Vec::new();
        if let Some(tags) = tags_by_room.get(&room_id) {
            account_events.push(json!({ "type": "m.tag", "content": { "tags": tags } }));
        }
        let room_account = shitpost_data::repo::account_data::get_account_data_for_room(
            &ctx.database,
            &user_id,
            &room_id,
        )
        .await
        .map_err(db)?;
        for (account_data_type, content) in room_account {
            account_events.push(json!({ "type": account_data_type, "content": content }));
        }

        // Synapse `d["messages"]` is a PaginationChunk: `start`/`end` are the
        // full stream tokens with the room key replaced
        // (`now_token.copy_and_replace(ROOM, …)`), so `/messages?from=start`
        // continues the history exactly where the snapshot stopped.
        let start = with_room_key(&now, &page_start, &instances)?;
        let end = with_room_key(&now, &end_token, &instances)?;
        d.insert(
            "messages".to_owned(),
            json!({
                "chunk": chunk,
                "start": start,
                "end": end,
            }),
        );
        d.insert("state".to_owned(), Value::Array(state));
        d.insert("account_data".to_owned(), Value::Array(account_events));
    }

    let account_data = shitpost_data::repo::account_data::get_global_account_data_for_user(
        &ctx.database,
        &user_id,
    )
    .await
    .map_err(db)?;
    let mut account_events = Vec::new();
    for (account_data_type, content) in account_data {
        account_events.push(json!({ "type": account_data_type, "content": content }));
    }

    // Synapse `_snapshot_all_rooms` presence: `format_user_presence_state(event,
    // now)` (with `user_id` inside the content) for the users whose presence the
    // requester may see.
    let presence = snapshot_presence(ctx, &user_id).await?;

    // Synapse's top-level `receipts` block: every joined room's linearized
    // receipts at `now_token.receipt_key`, private ones stripped.
    let mut joined_refs: Vec<&ruma::RoomId> = Vec::with_capacity(joined_rooms.len());
    for room_id in &joined_rooms {
        let parsed: &ruma::RoomId = room_id
            .as_str()
            .try_into()
            .map_err(|error| ApiError::internal_error(format!("room_id {room_id}: {error}")))?;
        joined_refs.push(parsed);
    }
    let receipts = shitpost_data::repo::ephemeral::get_linearized_receipts_for_rooms(
        &ctx.database,
        &joined_refs,
        &now.receipt_key,
        None,
    )
    .await
    .map_err(db)?;
    let receipts = crate::room_events::filter_out_private_receipts(receipts, &user_id);

    let body = json!({
        "end": end,
        "rooms": rooms,
        "account_data": account_events,
        "presence": presence,
        "receipts": receipts,
    });
    json_response(&body)
}

/// `template.copy_and_replace(StreamKeyType.ROOM, room)` — the full stream
/// token with only the room key swapped (Synapse's per-room pagination
/// tokens).
fn with_room_key(
    template: &StreamToken,
    room: &RoomStreamToken,
    instances: &shitpost_core::StreamInstances,
) -> Result<String> {
    let mut token = template.clone();
    token.room_key = room.clone();
    token.encode(instances).map_err(token_error)
}

/// Synapse `_snapshot_all_rooms`'s top-level presence block: the requester's own
/// presence plus every non-offline user who shares a room with them, formatted
/// with `format_user_presence_state(event, now)` (`include_user_id=True`, the
/// initial-sync shape).
async fn snapshot_presence(ctx: &Ctx, user_id: &str) -> Result<Vec<Value>> {
    let states = shitpost_data::repo::ephemeral::get_presence_for_all_users(&ctx.database, false)
        .await
        .map_err(db)?;
    let now = super::now_ms();
    let mut out = Vec::new();
    for (other, state) in states {
        if other.as_str() != user_id
            && !shitpost_data::repo::rooms::do_users_share_a_room(
                &ctx.database,
                user_id,
                other.as_str(),
            )
            .await
            .map_err(db)?
        {
            continue;
        }
        out.push(json!({
            "type": "m.presence",
            "content": snapshot_presence_content(&state, now),
        }));
    }
    Ok(out)
}

/// `format_user_presence_state(state, now)` for the initial-sync block
/// (`include_user_id=True`): `user_id` lives in the content here, unlike the
/// `/sync` EDU which carries it as `sender`.
fn snapshot_presence_content(state: &shitpost_core::types::UserPresenceState, now: i64) -> Value {
    let mut content = json!({
        "presence": state.state,
        "user_id": state.user_id,
    });
    if state.last_active_ts > 0 {
        content["last_active_ago"] = json!(now.saturating_sub(state.last_active_ts));
    }
    if let Some(status_msg) = &state.status_msg {
        content["status_msg"] = json!(status_msg);
    }
    if state.state == "online" {
        content["currently_active"] = json!(state.currently_active);
    }
    content
}

// ---------------------------------------------------------------------------
// shared
// ---------------------------------------------------------------------------

async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    crate::auth::login::authenticate_route(ctx, request).await
}

async fn current_token(ctx: &Ctx) -> Result<StreamToken> {
    crate::sync::current_stream_token(ctx).await
}

/// Client-format JSON for one event, with `unsigned.age` added.
///
/// The sender of an MSC4140 delayed event sees `unsigned.delay_id` instead of
/// `unsigned.transaction_id`; everyone else sees the ordinary event.
fn client_event_json(
    event: &StoredEvent,
    user_id: &str,
    delayed: &std::collections::HashMap<String, (String, String)>,
) -> Result<Value> {
    let mut extras = UnsignedExtras::new();
    extras.insert(
        "age".to_owned(),
        json!(
            shitpost_data::repo::auth::now_ms()
                - crate::event_auth::millis_as_i64(event.event.origin_server_ts())
        ),
    );
    let event_id = event.event.event_id().to_string();
    let is_delayed = delayed
        .get(&event_id)
        .is_some_and(|(owner, _)| owner == user_id);
    if let Some((_, delay_id)) = delayed.get(&event_id).filter(|_| is_delayed) {
        extras.insert("delay_id".to_owned(), json!(delay_id));
        extras.insert("org.matrix.msc4140.delay_id".to_owned(), json!(delay_id));
    }
    let mut json = wire_stored(event, &extras)?;
    if is_delayed && let Some(unsigned) = json.get_mut("unsigned").and_then(Value::as_object_mut) {
        unsigned.remove("transaction_id");
    }
    Ok(json)
}

pub(crate) fn json_response(body: &Value) -> Result<Response> {
    let bytes = serde_json::to_vec(body)
        .map_err(|error| ApiError::internal_error(format!("response encode: {error}")))?;
    http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(bytes))
        .map_err(|error| ApiError::internal_error(format!("response build: {error}")))
}

/// `?key=value&...` with percent-decoding.
pub(crate) fn query_pairs(query: &str) -> std::collections::BTreeMap<String, String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (percent_decode(key), percent_decode(value)))
        .collect()
}

#[cfg(test)]
mod tests {
    //! The deprecated v1 endpoints against SQLite: the `getEvents` room_id
    //! rule and the `initialSync` snapshot shape.

    use super::*;
    use shitpost_data::sea_orm::{
        ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait,
    };

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../../shitpost-data/src/migrations/1200_media.sql"),
            include_str!("../../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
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
        // The seeds write `events.stream_ordering` directly; the events
        // sequence has to know about them or `current_stream_token` reads 0
        // and every `to` bound clips the page to nothing.
        db.execute_unprepared(
            "INSERT INTO stream_sequences (stream_name, last_id)              VALUES ('events_stream_seq', 1000)",
        )
        .await
        .expect("events sequence");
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
            Some(key) => format!("'{}'", key.replace('\'', "''")),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES ({stream}, '{event_id}', '{event_type}', '{room_id}', 0, {stream}, 1000, \
             '{sender}', {stream}, {state_key_sql})"
        ))
        .await
        .expect("events row");
        let mut json = serde_json::Map::new();
        json.insert("event_id".to_owned(), json!(event_id));
        json.insert("room_id".to_owned(), json!(room_id));
        json.insert("sender".to_owned(), json!(sender));
        json.insert("type".to_owned(), json!(event_type));
        json.insert("origin_server_ts".to_owned(), json!(1000));
        json.insert("content".to_owned(), content);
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
    }

    fn request(method: http::Method, uri: &str, token: Option<&str>) -> HttpRequest<Bytes> {
        let mut builder = http::Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Bytes::new()).unwrap()
    }

    async fn body_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// The state group the visibility gate reads (the persist path writes it;
    /// these tests seed the rows directly).
    async fn seed_state_group(
        db: &DatabaseConnection,
        group: i64,
        room_id: &str,
        member_event: &str,
        events: &[&str],
    ) {
        db.execute_unprepared(&format!(
            "INSERT INTO state_groups (id, room_id, event_id) VALUES ({group}, '{room_id}', '{member_event}')"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id) \
             VALUES ({group}, '{room_id}', 'm.room.member', '@alice:example.org', '{member_event}')"
        ))
        .await
        .unwrap();
        for event_id in events {
            db.execute_unprepared(&format!(
                "INSERT INTO event_to_state_groups (event_id, state_group) \
                 VALUES ('{event_id}', {group})"
            ))
            .await
            .unwrap();
        }
    }

    /// Synapse `rest/client/events.py:EventStreamRestServlet.on_GET` (53-59):
    /// `room_id` is optional for a non-guest; a guest without one is 400.
    #[tokio::test]
    async fn event_stream_without_room_id_covers_every_visible_room() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "A").await;
        for (group, room, stream) in [
            (1i64, "!one:example.org", 10i64),
            (2, "!two:example.org", 20),
        ] {
            seed_room(&db, room, "@alice:example.org").await;
            seed_membership(&db, room, "@alice:example.org", "$j", "join", 1).await;
            seed_event(
                &db,
                &format!("$msg{group}"),
                room,
                "@alice:example.org",
                "m.room.message",
                None,
                json!({ "msgtype": "m.text", "body": room }),
                stream,
            )
            .await;
            seed_state_group(&db, group, room, "$j", &[&format!("$msg{group}")]).await;
        }

        // No `room_id`: the classic "stream everything" call must succeed.
        let response = get_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/events?timeout=0",
                Some("alice-token"),
            ),
        )
        .await
        .expect("getEvents without room_id");
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().expect("chunk");
        assert_eq!(chunk.len(), 2, "both visible rooms are streamed");
        let mut rooms: Vec<&str> = chunk
            .iter()
            .map(|e| e["room_id"].as_str().unwrap_or_default())
            .collect();
        rooms.sort_unstable();
        assert_eq!(rooms, vec!["!one:example.org", "!two:example.org"]);

        // A guest still has to name the room (Synapse's guest rule).
        shitpost_data::repo::accounts::register_user(
            &db,
            "@guest:example.org",
            None,
            false,
            true,
            None,
            None,
            false,
        )
        .await
        .expect("guest");
        shitpost_data::repo::auth::add_access_token_to_user(
            &db,
            "@guest:example.org",
            "guest-token",
            Some("G"),
            None,
            None,
            None,
        )
        .await
        .expect("guest token");
        let err = get_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/events?timeout=0",
                Some("guest-token"),
            ),
        )
        .await
        .expect_err("a guest must specify room_id");
        assert_eq!(err.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(err.errcode().as_str(), "M_MISSING_PARAM");
    }

    /// Synapse `RoomEventSource.get_new_events` (room.py:2255-2299) merges
    /// `get_membership_changes_for_user` into the chunk: an invite to a room
    /// the user is not joined to must arrive in the no-`room_id` stream.
    #[tokio::test]
    async fn event_stream_carries_membership_changes_for_unjoined_rooms() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "A").await;

        // Alice is invited to a room where she has no `membership='join'` row,
        // so the joined-room pages alone would never mention it.
        seed_room(&db, "!new:example.org", "@bob:example.org").await;
        seed_event(
            &db,
            "$invite",
            "!new:example.org",
            "@bob:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({ "membership": "invite" }),
            30,
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO room_memberships (event_id, user_id, sender, room_id, membership, \
             event_stream_ordering) VALUES ('$invite', '@alice:example.org', '@bob:example.org', \
             '!new:example.org', 'invite', 30)",
        )
        .await
        .unwrap();
        seed_membership(
            &db,
            "!new:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            30,
        )
        .await;

        let response = get_events(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/events?timeout=0",
                Some("alice-token"),
            ),
        )
        .await
        .expect("getEvents without room_id");
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().expect("chunk");
        assert!(
            chunk
                .iter()
                .any(|event| event["event_id"] == json!("$invite")),
            "the invite arrives via get_membership_changes_for_user: {chunk:?}"
        );
    }

    /// Synapse `handlers/initial_sync.py:_snapshot_all_rooms`: the room list
    /// covers invites, each entry carries `room_id`/`visibility`/unread counts,
    /// and the top-level presence block is not a hard-coded `[]`.
    #[tokio::test]
    async fn initial_sync_snapshot_covers_invites_and_room_details() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "A").await;
        seed_user(&db, "@bob:example.org", "bob-token", "B").await;

        // A joined room with a tag, a receipt-worthy message and an unread.
        seed_room(&db, "!joined:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!joined:example.org",
            "@alice:example.org",
            "$j",
            "join",
            1,
        )
        .await;
        seed_event(
            &db,
            "$m1",
            "!joined:example.org",
            "@bob:example.org",
            "m.room.message",
            None,
            json!({ "msgtype": "m.text", "body": "hi" }),
            5,
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
             stream_ordering, topological_ordering, notif, highlight, unread, thread_id) \
             VALUES ('!joined:example.org', '$m1', '@alice:example.org', '[\"notify\"]', 5, 5, \
             1, 0, 1, 'main')",
        )
        .await
        .unwrap();
        shitpost_data::repo::account_data::add_tag_to_room(
            &db,
            "@alice:example.org",
            "!joined:example.org",
            "m.favourite",
            &json!({}),
        )
        .await
        .expect("tag");

        // An invite room.
        seed_room(&db, "!invited:example.org", "@bob:example.org").await;
        seed_event(
            &db,
            "$invite",
            "!invited:example.org",
            "@bob:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({ "membership": "invite" }),
            6,
        )
        .await;
        seed_membership(
            &db,
            "!invited:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            6,
        )
        .await;

        // Presence for the requester, so the block has something to show.
        let ts = shitpost_data::repo::auth::now_ms();
        shitpost_data::repo::ephemeral::update_presence(
            &db,
            &[shitpost_core::types::UserPresenceState {
                user_id: "@alice:example.org".to_owned(),
                state: "online".to_owned(),
                last_active_ts: ts,
                last_user_sync_ts: ts,
                status_msg: Some("here".to_owned()),
                currently_active: true,
            }],
        )
        .await
        .unwrap();

        let response = initial_sync(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/initialSync?limit=10",
                Some("alice-token"),
            ),
        )
        .await
        .expect("initialSync");
        let body = body_json(response).await;

        assert!(body["end"].as_str().is_some(), "top-level end token");
        assert!(
            body["receipts"].as_array().is_some(),
            "the top-level receipts block exists (Synapse _snapshot_all_rooms)"
        );
        // Synapse builds `rooms_ret` as a LIST of RoomInfo (handlers/initial_sync.py:166,
        // 256) — not a map keyed by room id.
        let rooms = body["rooms"].as_array().expect("rooms array");
        let find = |room_id: &str| {
            rooms
                .iter()
                .find(|room| room["room_id"] == json!(room_id))
                .unwrap_or_else(|| panic!("room {room_id} in the snapshot"))
        };
        let joined = find("!joined:example.org");
        assert_eq!(joined["membership"], json!("join"));
        assert_eq!(joined["visibility"], json!("private"));
        // Synapse `d["messages"]` is a PaginationChunk: a `chunk` array plus
        // the `/messages` `start`/`end` paging tokens (not the /sync timeline
        // shape).
        let messages = joined["messages"].as_object().expect("messages chunk");
        let chunk = messages["chunk"].as_array().expect("messages.chunk array");
        assert!(
            chunk.iter().any(|event| event["event_id"] == json!("$m1")),
            "the recent events are in messages.chunk"
        );
        let start = messages["start"].as_str().expect("messages.start token");
        let end = messages["end"].as_str().expect("messages.end token");
        assert!(start.contains('_'), "start is a full stream token");
        assert!(end.contains('_'), "end is a full stream token");
        assert!(joined["state"].as_array().is_some());
        assert!(
            joined["account_data"]
                .as_array()
                .is_some_and(|events| events.iter().any(|e| e["type"] == json!("m.tag"))),
            "m.tag is room account data in the snapshot"
        );
        // Synapse's snapshot has no per-room ephemeral and no
        // unread_notifications block.
        assert!(joined.get("ephemeral").is_none());
        assert!(joined.get("unread_notifications").is_none());
        assert!(joined.get("timeline").is_none());

        let invited = find("!invited:example.org");
        assert_eq!(invited["membership"], json!("invite"));
        assert_eq!(invited["inviter"], json!("@bob:example.org"));
        assert!(invited["invite"].is_object(), "the invite event is sent");

        let presence = body["presence"].as_array().expect("presence list");
        assert!(!presence.is_empty(), "presence is not a hard-coded []");
        assert_eq!(presence[0]["type"], json!("m.presence"));
        assert_eq!(
            presence[0]["content"]["user_id"],
            json!("@alice:example.org")
        );
        assert_eq!(presence[0]["content"]["presence"], json!("online"));
    }

    /// The token returned by `initialSync` seeds `/events`; a committed event
    /// hint wakes that long-poll immediately rather than at the old 500 ms tick.
    #[tokio::test]
    async fn events_wake_from_an_initial_sync_token_without_polling() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "A").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_event(
            &db,
            "$join",
            "!room:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            1,
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        seed_state_group(&db, 1, "!room:example.org", "$join", &["$join"]).await;

        let response = initial_sync(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/initialSync?limit=1",
                Some("alice-token"),
            ),
        )
        .await
        .expect("initialSync");
        let snapshot = body_json(response).await;
        assert!(snapshot["rooms"].is_array(), "v1 rooms remain an array");
        let from = snapshot["end"]
            .as_str()
            .expect("initialSync end")
            .to_owned();

        let started = tokio::time::Instant::now();
        let waiting = get_events(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/events?from={from}&timeout=2000"),
                Some("alice-token"),
            ),
        );
        let publish = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            seed_event(
                &db,
                "$wake",
                "!room:example.org",
                "@alice:example.org",
                "m.room.message",
                None,
                json!({"msgtype": "m.text", "body": "wake"}),
                1001,
            )
            .await;
            db.execute_unprepared(
                "UPDATE stream_sequences SET last_id = 1001 \
                 WHERE stream_name = 'events_stream_seq'",
            )
            .await
            .expect("advance events frontier");
            seed_state_group(&db, 2, "!room:example.org", "$join", &["$wake"]).await;
            ctx.notify.publish("events");
        };
        let (response, ()) = tokio::join!(waiting, publish);
        let body = body_json(response.expect("getEvents")).await;

        assert!(
            started.elapsed() < Duration::from_millis(500),
            "hint woke the poll in {:?}",
            started.elapsed()
        );
        assert_eq!(body["chunk"].as_array().expect("chunk").len(), 1);
        assert_eq!(body["chunk"][0]["event_id"], json!("$wake"));
        assert_ne!(body["end"], json!(from));
    }

    /// MSC4140: the sender of a delayed event sees `unsigned.delay_id`
    /// instead of `unsigned.transaction_id` on every legacy read; everyone
    /// else sees the ordinary transaction id.
    #[tokio::test]
    async fn legacy_reads_show_the_sender_delay_id_not_the_transaction_id() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "A").await;
        seed_user(&db, "@bob:example.org", "bob-token", "B").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        for (event_id, user) in [("$ja", "@alice:example.org"), ("$jb", "@bob:example.org")] {
            seed_membership(&db, "!room:example.org", user, event_id, "join", 1).await;
        }
        seed_event(
            &db,
            "$delayed",
            "!room:example.org",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({ "msgtype": "m.text", "body": "later" }),
            5,
        )
        .await;
        db.execute_unprepared(
            "UPDATE event_json SET json = REPLACE(json, '\"content\"', \
             '\"unsigned\":{\"transaction_id\":\"txn-1\"},\"content\"') \
             WHERE event_id = '$delayed'",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO delayed_events (delay_id, user_id, room_id, event_type, content_json, \
             delay_ms, running_since, due_ts, region, status, event_id, created_ts) \
             VALUES ('delay-1', '@alice:example.org', '!room:example.org', 'm.room.message', \
             '{}', 1000, 1, 2, 'local', 'finalised', '$delayed', 1)",
        )
        .await
        .unwrap();
        // The state group both memberships and the event resolve through.
        db.execute_unprepared(
            "INSERT INTO state_groups (id, room_id, event_id) \
             VALUES (1, '!room:example.org', '$ja')",
        )
        .await
        .unwrap();
        for event_id in ["$ja", "$jb"] {
            db.execute_unprepared(&format!(
                "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id) \
                 VALUES (1, '!room:example.org', 'm.room.member', '{}', '{}')",
                if event_id == "$ja" {
                    "@alice:example.org"
                } else {
                    "@bob:example.org"
                },
                event_id
            ))
            .await
            .unwrap();
        }
        db.execute_unprepared(
            "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('$delayed', 1)",
        )
        .await
        .unwrap();

        let chunk_event = |token: &'static str| {
            let ctx = &ctx;
            async move {
                let response = get_events(
                    ctx,
                    request(
                        http::Method::GET,
                        "/_matrix/client/v3/events?timeout=0",
                        Some(token),
                    ),
                )
                .await
                .expect("getEvents");
                let body = body_json(response).await;
                body["chunk"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|event| event["event_id"] == json!("$delayed"))
                    .cloned()
                    .expect("delayed event in the stream")
            }
        };

        let sender = chunk_event("alice-token").await;
        assert_eq!(sender["unsigned"]["delay_id"], json!("delay-1"));
        assert_eq!(
            sender["unsigned"]["org.matrix.msc4140.delay_id"],
            json!("delay-1")
        );
        assert!(sender["unsigned"].get("transaction_id").is_none());

        let other = chunk_event("bob-token").await;
        assert_eq!(other["unsigned"]["transaction_id"], json!("txn-1"));
        assert!(other["unsigned"].get("delay_id").is_none());

        // getOneEvent takes the same serializer.
        let response = get_one_event(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/events/$delayed",
                Some("alice-token"),
            ),
        )
        .await
        .expect("getOneEvent");
        let body = body_json(response).await;
        assert_eq!(body["unsigned"]["delay_id"], json!("delay-1"));
        assert_eq!(
            body["unsigned"]["org.matrix.msc4140.delay_id"],
            json!("delay-1")
        );
        assert!(body["unsigned"].get("transaction_id").is_none());

        // ...and so does the initialSync snapshot.
        let response = initial_sync(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/initialSync?limit=10",
                Some("alice-token"),
            ),
        )
        .await
        .expect("initialSync");
        let body = body_json(response).await;
        let event = body["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|room| room["room_id"] == json!("!room:example.org"))
            .and_then(|room| room["messages"]["chunk"].as_array())
            .unwrap()
            .iter()
            .find(|event| event["event_id"] == json!("$delayed"))
            .cloned()
            .expect("delayed event in the snapshot");
        assert_eq!(event["unsigned"]["delay_id"], json!("delay-1"));
        assert_eq!(
            event["unsigned"]["org.matrix.msc4140.delay_id"],
            json!("delay-1")
        );
        assert!(event["unsigned"].get("transaction_id").is_none());
    }
}
