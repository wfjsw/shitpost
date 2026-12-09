//! `rooms` service group. One function per operationId.
//!
//! Synapse cuts: `rest/client/room.py` (RoomSummaryRestServlet,
//! RoomEventServlet, JoinedRoomMemberListRestServlet, RoomMemberListRestServlet,
//! RoomStateRestServlet, RoomStateEventRestServlet, RoomCreateRestServlet),
//! `rest/client/room_upgrade_rest_servlet.py`, and their handlers —
//! `handlers/room_summary.py`, `handlers/events.py`, `handlers/message.py`,
//! `handlers/room.py`.
//!
//! The shared summary builder lives in [`space`] (RESOLVED.md `space-hierarchy`).

use std::collections::BTreeMap;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::Request as HttpRequest;
use ruma::api::IncomingRequestExt;
use ruma::api::OutgoingResponseExt;
use serde_json::{Value, json};
use shitpost_core::types::{Session, StateMap};
use shitpost_core::{ApiError, Permission, Result};
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;
use crate::event_auth;
use crate::message::{self, ClientEventRequest};

pub mod background;
pub mod space;

// ---------------------------------------------------------------------------
// request plumbing: auth, path args, responses
// ---------------------------------------------------------------------------

async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    crate::auth::login::authenticate_route(ctx, request).await
}

/// Like [`authenticate`], but a token is optional: `None` for an anonymous
/// caller (MSC3266 allows unauthenticated summaries of world-readable rooms).
async fn authenticate_optional(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Option<Session>> {
    if let Some(session) = crate::internal::session(ctx, request).await? {
        return Ok(Some(session));
    }
    let Some(_token) = bearer_token(request) else {
        return Ok(None);
    };
    crate::auth::login::authenticate_route(ctx, request)
        .await
        .map(Some)
}

fn bearer_token(request: &HttpRequest<Bytes>) -> Option<String> {
    if let Some(header) = request.headers().get(http::header::AUTHORIZATION)
        && let Ok(value) = header.to_str()
        && let Some(token) = value.strip_prefix("Bearer ")
    {
        return Some(token.to_owned());
    }
    let query = request.uri().query()?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == "access_token").then(|| percent_decode(value))
    })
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
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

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
    if rest != pattern
        && !(rest.is_empty() && pattern.is_empty())
        && rest.trim_end_matches('/') != pattern.trim_end_matches('/')
    {
        return Err(ApiError::unrecognized(format!(
            "path {path:?} does not match {route:?}"
        )));
    }
    Ok(args)
}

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

fn respond<R: OutgoingResponseExt>(response: R) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(Body::from))
}

/// A response body that is plain JSON (MSC3266 fields ruma's types drop).
fn respond_json(value: &Value) -> Result<Response> {
    let body = serde_json::to_vec(value)
        .map_err(|error| ApiError::internal_error(format!("response body: {error}")))?;
    http::Response::builder()
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|error| ApiError::internal_error(format!("response build: {error}")))
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

fn now_ms() -> i64 {
    shitpost_data::repo::auth::now_ms()
}

// ---------------------------------------------------------------------------
// getRoomSummary
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/room_summary/{roomIdOrAlias}` — getRoomSummary
///
/// Synapse: synapse/rest/client/room.py:RoomSummaryRestServlet +
/// synapse/handlers/room_summary.py:get_room_summary (MSC3266).
pub async fn get_room_summary(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate_optional(ctx, &request).await?;
    let request = parse_request::<ruma::api::client::room::get_summary::v1::Request>(
        request,
        "/_matrix/client/v1/room_summary/{room_id_or_alias}",
    )?;

    let requester = session.as_ref().map(|session| session.user_id.as_str());
    let via = request.via.clone();
    let (room_id, via) =
        resolve_summary_room_id(ctx, request.room_id_or_alias.as_str(), via).await?;

    let mut summary = if space::is_local_room_accessible(ctx, &room_id, requester).await? {
        Some(space::build_room_entry(ctx, &room_id).await?)
    } else {
        None
    };
    if summary.is_none() {
        // A room can be known locally without being accessible to this
        // requester (or fully hosted here). Ask the room's server and the
        // `via` servers before declaring it missing.
        summary = space::fetch_remote_room_entry(ctx, &room_id, &via).await?;
    }
    let Some(mut summary) = summary else {
        return Err(ApiError::not_found("Room not found or is not accessible"));
    };
    // Anonymous callers only ever see world-readable or publicly joinable
    // rooms, never one reachable through a membership.
    if session.is_none() && !space::summary_is_public(&summary) {
        return Err(ApiError::not_found("Room not found or is not accessible"));
    }

    if let Some(session) = &session {
        let membership = shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
            &ctx.database,
            session.user_id.as_str(),
            &room_id,
        )
        .await
        .map_err(db)?
        .map(|(_, membership)| membership)
        .unwrap_or_else(|| "leave".to_owned());
        summary
            .as_object_mut()
            .map(|object| object.insert("membership".to_owned(), json!(membership)));
    }
    respond_json(&summary)
}

/// Resolve a summary's room-or-alias. An unknown local alias is queried at
/// the alias's own server over the federation directory, whose `servers`
/// join the `via` candidates.
async fn resolve_summary_room_id(
    ctx: &Ctx,
    room_id_or_alias: &str,
    via: Vec<ruma::OwnedServerName>,
) -> Result<(String, Vec<ruma::OwnedServerName>)> {
    if room_id_or_alias.starts_with('!') {
        return Ok((room_id_or_alias.to_owned(), via));
    }
    let mapping = shitpost_data::repo::rooms::get_association_from_room_alias(
        &ctx.database,
        room_id_or_alias,
    )
    .await
    .map_err(db)?;
    if let Some(mapping) = mapping {
        return Ok((mapping.room_id, via));
    }
    let alias: ruma::OwnedRoomAliasId = room_id_or_alias
        .parse()
        .map_err(|_| ApiError::not_found(format!("Room alias {room_id_or_alias} not found")))?;
    if alias.server_name().as_str() == ctx.config.server_name.as_str() {
        return Err(ApiError::not_found(format!(
            "Room alias {room_id_or_alias} not found"
        )));
    }
    let (room_id, servers) = crate::directory::query_remote_alias(ctx, &alias).await?;
    let mut via = via;
    for server in servers {
        if !via.iter().any(|seen| seen == &server) {
            via.push(server);
        }
    }
    Ok((room_id.to_string(), via))
}

// ---------------------------------------------------------------------------
// getOneRoomEvent
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/rooms/{roomId}/event/{eventId}` — getOneRoomEvent
///
/// Synapse: synapse/rest/client/room.py:RoomEventServlet +
/// synapse/handlers/events.py:EventHandler.get_event.
pub async fn get_one_room_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let room_id_for_unredacted = path_args(
        "/_matrix/client/v3/rooms/{room_id}/event/{event_id}",
        request.uri().path(),
    )?
    .remove(0);
    let include_unredacted_content = crate::room_events::include_unredacted_content(
        ctx,
        &request,
        session.user_id.as_str(),
        &room_id_for_unredacted,
    )
    .await?;
    let request = parse_request::<ruma::api::client::room::get_room_event::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/event/{event_id}",
    )?;

    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        true,
    )
    .await?;

    let Some(stored) =
        shitpost_data::repo::events::get_event(&ctx.database, request.event_id.as_str())
            .await
            .map_err(db)?
    else {
        return Err(ApiError::not_found("Event not found."));
    };
    if stored.event.room_id() != request.room_id {
        return Err(ApiError::not_found("Event not found."));
    }

    let visible = crate::visibility::filter_and_transform_events_for_client(
        ctx,
        session.user_id.as_str(),
        vec![stored],
        false,
        &std::collections::HashSet::new(),
    )
    .await?;
    let Some(event) = visible.into_iter().next() else {
        return Err(ApiError::not_found("Event not found."));
    };
    let _ = (membership, member_event_id);

    let mut json = crate::message::wire_stored(&event, &Default::default())?;
    if include_unredacted_content {
        crate::room_events::restore_unredacted_content(ctx, &event, &mut json).await?;
    }
    let raw = serde_json::value::to_raw_value(&json)
        .map_err(|error| ApiError::internal_error(format!("event raw: {error}")))?;
    respond(ruma::api::client::room::get_room_event::v3::Response::new(
        ruma::serde::Raw::from_json(raw),
    ))
}

// ---------------------------------------------------------------------------
// getJoinedMembersByRoom
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/rooms/{roomId}/joined_members` — getJoinedMembersByRoom
///
/// Synapse: rest/client/room.py:JoinedRoomMemberListRestServlet +
/// handlers/message.py:get_joined_members.
pub async fn get_joined_members_by_room(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<ruma::api::client::membership::joined_members::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/joined_members",
    )?;

    // Application services may see any room's joined members (Synapse's AS
    // branch); a real user must currently be joined.
    if session.appservice_id.is_none() {
        let (membership, _) = event_auth::check_user_in_room(
            ctx,
            request.room_id.as_str(),
            session.user_id.as_str(),
            false,
        )
        .await?;
        if membership != "join" {
            return Err(ApiError::forbidden(
                "Getting joined members while not being a current member of the room is forbidden.",
            ));
        }
    }

    let profiles = shitpost_data::repo::rooms::get_users_in_room_with_profiles(
        &ctx.database,
        request.room_id.as_str(),
    )
    .await
    .map_err(db)?;
    let mut joined: BTreeMap<
        ruma::OwnedUserId,
        ruma::api::client::membership::joined_members::v3::RoomMember,
    > = BTreeMap::new();
    for profile in profiles {
        let Ok(user_id) = profile.user_id.parse::<ruma::OwnedUserId>() else {
            continue;
        };
        let mut member = ruma::api::client::membership::joined_members::v3::RoomMember::new();
        member.display_name = profile.display_name;
        member.avatar_url = profile.avatar_url.as_deref().map(|url| url.into());
        joined.insert(user_id, member);
    }
    respond(ruma::api::client::membership::joined_members::v3::Response::new(joined))
}

// ---------------------------------------------------------------------------
// getMembersByRoom
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/rooms/{roomId}/members` — getMembersByRoom
///
/// Synapse: rest/client/room.py:RoomMemberListRestServlet (:741-745 parses
/// `?at=`) -> handlers/message.py:get_state_events with a member-only state
/// filter. With `at`, membership is served as of the last event at or before
/// the token's room position and gated by `_user_can_see_state_at_event`
/// (the documented use: membership as of a `/sync` `since` token). That
/// explicit snapshot takes precedence over the requester's current membership;
/// without `at`, a joined caller gets the live set and a departed caller gets
/// the set frozen at their departure.
pub async fn get_members_by_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<ruma::api::client::membership::get_member_events::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/members",
    )?;

    let member_events = match &request.at {
        Some(at) => {
            // Synapse `get_state_events(at_token=…)`: the state as of the
            // last event at or before the token, if the user may see it.
            let at_token = decode_stream_token(ctx, at).await?;
            let Some(last_event_id) =
                last_event_id_at_or_before(ctx, request.room_id.as_str(), &at_token.room_key)
                    .await?
            else {
                return Err(ApiError::not_found(format!(
                    "Can't find event for token {at}"
                )));
            };
            if !user_can_see_state_at_event(
                ctx,
                session.user_id.as_str(),
                request.room_id.as_str(),
                &last_event_id,
            )
            .await?
            {
                return Err(ApiError::forbidden(format!(
                    "User {} not allowed to view events in room {} at token {}",
                    session.user_id, request.room_id, at
                )));
            }
            state_at_event(ctx, request.room_id.as_str(), &last_event_id, None)
                .await?
                .into_iter()
                .filter(|value| value.get("type").and_then(Value::as_str) == Some("m.room.member"))
                .collect()
        }
        None => {
            let (membership, membership_event_id) =
                event_auth::check_user_in_room_or_world_readable(
                    ctx,
                    request.room_id.as_str(),
                    session.user_id.as_str(),
                    true,
                )
                .await?;
            if membership == "leave" {
                // Synapse `get_state_events(at_token=None)`'s LEAVE branch
                // (handlers/message.py:256-266): the member set is served as
                // of the departed user's own membership event, not the live
                // set — anyone who joined after the departure is not listed.
                // `check_user_in_room_or_world_readable` only returns `leave`
                // with a membership event id (event_auth.rs:196-202).
                let membership_event_id = membership_event_id.ok_or_else(|| {
                    ApiError::internal_error("leave membership without an event id")
                })?;
                state_at_event(ctx, request.room_id.as_str(), &membership_event_id, None)
                    .await?
                    .into_iter()
                    .filter(|value| {
                        value.get("type").and_then(Value::as_str) == Some("m.room.member")
                    })
                    .collect()
            } else {
                current_state_events_filtered(ctx, request.room_id.as_str(), Some("m.room.member"))
                    .await?
            }
        }
    };

    let mut chunk = Vec::new();
    for event in member_events {
        let content = event.get("content").cloned().unwrap_or(Value::Null);
        let membership = content.get("membership").and_then(|v| v.as_str());
        // Synapse's `RoomMemberListRestServlet` passes both cuts to
        // `get_state_events`, which keeps an event when the positive
        // `membership` matches *or* the `not_membership` negative holds. With
        // neither present the whole member set is served.
        let keep = match (request.membership.as_ref(), request.not_membership.as_ref()) {
            (None, None) => true,
            (included, not_excluded) => {
                included.is_some_and(|wanted| membership == Some(wanted.as_str()))
                    || not_excluded.is_some_and(|excluded| membership != Some(excluded.as_str()))
            }
        };
        if !keep {
            continue;
        }
        chunk.push(event);
    }

    let raws: Result<Vec<ruma::serde::Raw<ruma::events::room::member::RoomMemberEvent>>> = chunk
        .into_iter()
        .map(|value| {
            serde_json::value::to_raw_value(&value)
                .map(ruma::serde::Raw::from_json)
                .map_err(|error| ApiError::internal_error(format!("member event raw: {error}")))
        })
        .collect();
    respond(ruma::api::client::membership::get_member_events::v3::Response::new(raws?))
}

// ---------------------------------------------------------------------------
// getRoomState / getRoomStateWithKey
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/rooms/{roomId}/state` — getRoomState
///
/// Synapse: rest/client/room.py:RoomStateRestServlet +
/// handlers/message.py:get_state_events (FilteredEvent, membership=None).
pub async fn get_room_state(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<ruma::api::client::state::get_state_events::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/state",
    )?;

    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        true,
    )
    .await?;

    let state = if membership == "join" {
        current_state_events_filtered(ctx, request.room_id.as_str(), None).await?
    } else {
        // A departed user sees the state as of their membership event
        // (Synapse `get_state_events`'s LEAVE branch).
        let Some(member_event_id) = member_event_id else {
            return Err(ApiError::forbidden("User not in room"));
        };
        state_at_event(ctx, request.room_id.as_str(), &member_event_id, None).await?
    };

    let raws: Result<Vec<ruma::serde::Raw<ruma::events::AnyStateEvent>>> = state
        .into_iter()
        .map(|value| {
            serde_json::value::to_raw_value(&value)
                .map(ruma::serde::Raw::from_json)
                .map_err(|error| ApiError::internal_error(format!("state event raw: {error}")))
        })
        .collect();
    respond(ruma::api::client::state::get_state_events::v3::Response::new(raws?))
}

/// Whether a state URI carries the optional trailing state key.
fn state_path_has_key(request: &HttpRequest<Bytes>) -> bool {
    request
        .uri()
        .path()
        .split_once("/state/")
        .map(|(_, rest)| rest.split('/').filter(|part| !part.is_empty()).count() >= 2)
        .unwrap_or(true)
}

/// `GET /_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}` — getRoomStateWithKey
///
/// Synapse: rest/client/room.py:RoomStateEventRestServlet.on_GET +
/// handlers/message.py:get_room_data. `?format=event` returns the whole
/// event; the default `content` form returns just the content object.
pub async fn get_room_state_with_key(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let has_key = state_path_has_key(&request);
    let mut request =
        parse_request::<ruma::api::client::state::get_state_event_for_key::v3::Request>(
            request,
            if has_key {
                "/_matrix/client/v3/rooms/{room_id}/state/{event_type}/{state_key}"
            } else {
                "/_matrix/client/v3/rooms/{room_id}/state/{event_type}"
            },
        )?;
    if !has_key {
        request.state_key = String::new();
    }
    if has_key && request.state_key.len() > 255 {
        return Err(ApiError::invalid_param(
            "state_key must not exceed 255 bytes",
        ));
    }

    let (membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        true,
    )
    .await?;

    let key = (request.event_type.to_string(), request.state_key.clone());
    let event = if membership == "join" {
        current_state_event(ctx, request.room_id.as_str(), &key).await?
    } else {
        let Some(member_event_id) = member_event_id else {
            return Err(ApiError::forbidden("User not in room"));
        };
        state_at_event(ctx, request.room_id.as_str(), &member_event_id, Some(&key))
            .await?
            .into_iter()
            .next()
    };

    let Some(event) = event else {
        return Err(ApiError::not_found("Event not found."));
    };

    match request.format {
        ruma::api::client::state::get_state_event_for_key::v3::StateEventFormat::Event => {
            let raw = serde_json::value::to_raw_value(&event)
                .map_err(|error| ApiError::internal_error(format!("state event raw: {error}")))?;
            respond(ruma::api::client::state::get_state_event_for_key::v3::Response::new(raw))
        }
        _ => {
            let content = event.get("content").cloned().unwrap_or_else(|| json!({}));
            let raw = serde_json::value::to_raw_value(&content)
                .map_err(|error| ApiError::internal_error(format!("state content raw: {error}")))?;
            respond(ruma::api::client::state::get_state_event_for_key::v3::Response::new(raw))
        }
    }
}

// ---------------------------------------------------------------------------
// setRoomStateWithKey
// ---------------------------------------------------------------------------

/// `PUT /_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}` — setRoomStateWithKey
///
/// Synapse: rest/client/room.py:RoomStateEventRestServlet.on_PUT +
/// handlers/message.py (`create_and_send_nonmember_event`).
pub async fn set_room_state_with_key(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let has_key = state_path_has_key(&request);
    let mut request = parse_request::<ruma::api::client::state::send_state_event::v3::Request>(
        request,
        if has_key {
            "/_matrix/client/v3/rooms/{room_id}/state/{event_type}/{state_key}"
        } else {
            "/_matrix/client/v3/rooms/{room_id}/state/{event_type}"
        },
    )?;
    if !has_key {
        request.state_key = String::new();
    }
    if has_key && request.state_key.len() > 255 {
        return Err(ApiError::invalid_param(
            "state_key must not exceed 255 bytes",
        ));
    }

    let content: Value = serde_json::from_str(request.body.json().get())?;

    let result = message::create_and_send_nonmember_event(
        ctx,
        &ClientEventRequest {
            room_id: request.room_id.to_string(),
            sender: session.user_id.to_string(),
            device_id: session.device_id.as_ref().map(|id| id.to_string()),
            event_type: request.event_type.to_string(),
            state_key: Some(request.state_key.clone()),
            content,
            txn_id: None,
            origin_server_ts: request
                .timestamp
                .map(event_auth::millis_as_i64)
                .filter(|_| session.appservice_id.is_some()),
            redacts: None,
            sticky_duration_ms: None,
        },
    )
    .await?;

    let event_id = result
        .event_ids
        .first()
        .ok_or_else(|| ApiError::internal_error("persist returned no event id"))?;
    respond(
        ruma::api::client::state::send_state_event::v3::Response::new(
            event_id.parse().map_err(|error| {
                ApiError::internal_error(format!("persisted event_id: {error}"))
            })?,
        ),
    )
}

// ---------------------------------------------------------------------------
// createRoom
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/createRoom` — createRoom
///
/// Synapse: rest/client/room.py:RoomCreateRestServlet +
/// handlers/room.py:RoomCreationHandler.create_room. Unknown or disabled
/// versions are refused (`M_UNSUPPORTED_ROOM_VERSION`); the allowlist is
/// versions 1–12 (+ the experimental MSC4242 gate). Version 1 resolves with
/// the local v1 resolver, 2+ with ruma's v2 (docs/design/algo-event-persist.json).
pub async fn create_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    crate::idp::permissions::require(ctx, session.user_id.as_str(), Permission::CreateRooms)
        .await?;
    let request = parse_request::<ruma::api::client::room::create_room::v3::Request>(
        request,
        "/_matrix/client/v3/createRoom",
    )?;

    if let Some(name) = request.room_alias_name.as_deref() {
        validate_room_alias_name(name, ctx.config.server_name.as_str())?;
    }

    let config = RoomCreationConfig::from_request(&request)?;
    if config.room_version == shitpost_core::room_version::MSC4242
        && !crate::experimental_features::enabled(
            &ctx.database,
            session.user_id.as_str(),
            "org.matrix.msc4242",
            true,
        )
        .await?
    {
        return Err(event_auth::custom_code_error(
            http::StatusCode::BAD_REQUEST,
            "M_UNSUPPORTED_ROOM_VERSION",
            "Room version org.matrix.msc4242 is not enabled for this user",
        ));
    }
    let rules = event_auth::room_version_rules(&config.room_version)?;
    let now = now_ms();
    let alias = config
        .room_alias_name
        .as_ref()
        .map(|name| format!("#{name}:{}", ctx.config.server_name));
    let events = config.initial_events(&session.user_id, alias.as_deref())?;

    // v12 derives the room ID from the create event, so the event content and
    // timestamp are fixed before the rooms row exists. Older versions keep the
    // random, domain-bearing ID.
    let room_id = if rules.event_format.require_room_create_room_id {
        generate_room_id(ctx.config.server_name.as_ref())
    } else {
        let create = events
            .first()
            .ok_or_else(|| ApiError::internal_error("room create event missing"))?;
        message::create_room_id(
            session.user_id.as_str(),
            &create.content,
            now,
            &rules,
            shitpost_core::room_version::is_state_dag(&config.room_version),
        )?
        .to_string()
    };
    ctx.place_room(&room_id).await?;

    // The rooms row must exist before the first event (the persist txn's
    // per-room lock reads it).
    shitpost_data::repo::rooms::store_room(
        &ctx.database,
        &room_id,
        session.user_id.as_str(),
        config.is_public,
        &config.room_version,
    )
    .await
    .map_err(db)?;
    if config.is_public {
        shitpost_data::repo::rooms::set_room_is_public(&ctx.database, &room_id, true)
            .await
            .map_err(db)?;
    }

    if let Some(alias) = &alias {
        associate_room_alias(ctx, &room_id, alias, session.user_id.as_str()).await?;
        // Synapse's directory handler reserves the alias in the cluster
        // directory; a refusal must undo the local association. The directory
        // endpoint answers 409, `createRoom` 400.
        if let Err(error) = crate::directory::reserve_alias(ctx, alias, &room_id).await {
            let _ = shitpost_data::repo::rooms::delete_room_alias(&ctx.database, alias).await;
            crate::directory::release_alias(ctx, alias, &room_id).await;
            return Err(if error.0.status_code == http::StatusCode::CONFLICT {
                event_auth::custom_code_error(
                    http::StatusCode::BAD_REQUEST,
                    "M_ROOM_IN_USE",
                    format!("Room alias {alias} already exists"),
                )
            } else {
                error
            });
        }
    }

    let result = message::create_and_send_new_client_events(
        ctx,
        &room_creation_request(&session, &room_id, Some(now)),
        &events,
        true,
    )
    .await?;

    for invitee in &config.invite {
        if invitee.server_name() != ctx.config.server_name.as_str() {
            // Remote invitee: the invite PDU goes over federation and the
            // resident's returned event is persisted by the invite path.
            crate::room_membership::update_membership(
                ctx,
                &crate::room_membership::MembershipRequest {
                    requester: session.user_id.to_string(),
                    target: invitee.to_string(),
                    room_id: room_id.clone(),
                    remote_room_hosts: Vec::new(),
                    action: "invite".to_owned(),
                    txn_id: None,
                    content: json!({}),
                    prev_event_ids: None,
                    new_room: false,
                    ratelimit: true,
                    device_id: session.device_id.as_ref().map(|id| id.to_string()),
                },
            )
            .await?;
            continue;
        }
        message::create_and_send_new_client_events(
            ctx,
            &room_creation_request(&session, &room_id, Some(now)),
            &[message::NewRoomEvent {
                event_type: "m.room.member".to_owned(),
                state_key: Some(invitee.to_string()),
                content: if config.is_direct {
                    json!({ "membership": "invite", "is_direct": true })
                } else {
                    json!({ "membership": "invite" })
                },
            }],
            true,
        )
        .await?;
    }
    for third_party in &config.invite_3pid {
        crate::room_membership::invite_3pid_core(
            ctx,
            &session,
            &room_id,
            third_party.medium.as_str(),
            &third_party.address,
            &third_party.id_server,
            &third_party.id_access_token,
            config.is_direct,
        )
        .await?;
    }
    let _ = result;

    let mut body = serde_json::Map::new();
    body.insert("room_id".to_owned(), json!(room_id));
    if let Some(alias) = &alias {
        body.insert("room_alias".to_owned(), json!(alias));
    }
    respond_json(&Value::Object(body))
}

/// What a `/createRoom` body asks for, resolved against the Synapse presets
/// (`handlers/room.py:RoomCreationHandler._presets`).
struct RoomCreationConfig {
    room_version: String,
    is_public: bool,
    preset: String,
    name: Option<String>,
    topic: Option<String>,
    room_alias_name: Option<String>,
    initial_state: Vec<Value>,
    invite: Vec<ruma::OwnedUserId>,
    invite_3pid: Vec<ruma::api::client::membership::Invite3pid>,
    is_direct: bool,
    power_level_content_override: Option<Value>,
    creation_content: Value,
}

impl RoomCreationConfig {
    fn from_request(request: &ruma::api::client::room::create_room::v3::Request) -> Result<Self> {
        let room_version = request
            .room_version
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| crate::discovery::DEFAULT_ROOM_VERSION.to_owned());
        validate_new_room_version(&room_version)?;

        let preset = match request.preset.as_ref() {
            Some(ruma::api::client::room::create_room::v3::RoomPreset::PublicChat) => "public_chat",
            Some(ruma::api::client::room::create_room::v3::RoomPreset::TrustedPrivateChat) => {
                "trusted_private_chat"
            }
            Some(_) => "private_chat",
            None => match request.visibility {
                ruma::api::client::room::Visibility::Public => "public_chat",
                _ => "private_chat",
            },
        }
        .to_owned();

        let is_public = request.visibility == ruma::api::client::room::Visibility::Public;

        let creation_content: Value = request
            .creation_content
            .as_ref()
            .map(|raw| serde_json::from_str(raw.json().get()))
            .transpose()
            .map_err(|error| ApiError::bad_json(format!("creation_content: {error}")))?
            .unwrap_or_else(|| json!({}));

        let mut initial_state = Vec::new();
        for raw in &request.initial_state {
            let value: Value = serde_json::from_str(raw.json().get())
                .map_err(|error| ApiError::bad_json(format!("initial_state: {error}")))?;
            initial_state.push(value);
        }
        // Synapse indexes `initial_state` by `val["type"]` and `val["content"]`
        // without defaulting, so a missing key is a 400 (`M_INVALID_ROOM_STATE`
        // in the spec's error vocabulary for this endpoint).
        for value in &initial_state {
            if value.get("type").and_then(Value::as_str).is_none() || value.get("content").is_none()
            {
                return Err(invalid_room_state(
                    "initial_state events must have a `type` and a `content`",
                ));
            }
        }

        let power_level_content_override = request
            .power_level_content_override
            .as_ref()
            .map(|raw| serde_json::from_str::<Value>(raw.json().get()))
            .transpose()
            .map_err(|error| {
                ApiError::bad_json(format!("power_level_content_override: {error}"))
            })?;

        let mut invite = request.invite.clone();
        // 3PID invites go through the identity server, one
        // `m.room.third_party_invite` each.
        invite.sort();
        invite.dedup();
        let invite_3pid = request.invite_3pid.clone();

        Ok(Self {
            room_version,
            is_public,
            preset,
            name: request.name.clone(),
            topic: request.topic.clone(),
            room_alias_name: request.room_alias_name.clone(),
            initial_state,
            invite,
            invite_3pid,
            is_direct: request.is_direct,
            power_level_content_override,
            creation_content,
        })
    }

    /// The event list Synapse's `_send_events_for_new_room` produces:
    /// create → creator join → power levels → canonical alias → preset state →
    /// initial_state → name/topic. The canonical alias lands before
    /// `initial_state` so a supplied `m.room.canonical_alias` overrides it.
    fn initial_events(
        &self,
        creator: &ruma::UserId,
        alias: Option<&str>,
    ) -> Result<Vec<message::NewRoomEvent>> {
        let mut events = vec![
            message::NewRoomEvent {
                event_type: "m.room.create".to_owned(),
                state_key: Some(String::new()),
                content: {
                    let mut content = self.creation_content.clone();
                    if let Some(object) = content.as_object_mut() {
                        // The client may forge these; the server's values win.
                        object.insert("creator".to_owned(), json!(creator));
                        object.insert("room_version".to_owned(), json!(self.room_version));
                        // Trusted private chats make the invitees additional
                        // creators where the version has creator power
                        // (MSC4289). Dedupe against a client-supplied list.
                        if self.preset == "trusted_private_chat"
                            && !self.invite.is_empty()
                            && event_auth::room_version_rules(&self.room_version)?
                                .authorization
                                .additional_room_creators
                        {
                            let mut creators: Vec<String> = object
                                .get("additional_creators")
                                .and_then(Value::as_array)
                                .map(|list| {
                                    list.iter()
                                        .filter_map(|value| value.as_str().map(str::to_owned))
                                        .collect()
                                })
                                .unwrap_or_default();
                            for invitee in &self.invite {
                                let invitee = invitee.to_string();
                                if !creators.contains(&invitee) {
                                    creators.push(invitee);
                                }
                            }
                            object.insert("additional_creators".to_owned(), json!(creators));
                        }
                    }
                    content
                },
            },
            message::NewRoomEvent {
                event_type: "m.room.member".to_owned(),
                state_key: Some(creator.to_string()),
                content: json!({ "membership": "join" }),
            },
            message::NewRoomEvent {
                event_type: "m.room.power_levels".to_owned(),
                state_key: Some(String::new()),
                content: self.power_levels(creator),
            },
            message::NewRoomEvent {
                event_type: "m.room.join_rules".to_owned(),
                state_key: Some(String::new()),
                content: json!({ "join_rule": self.join_rule() }),
            },
            message::NewRoomEvent {
                event_type: "m.room.history_visibility".to_owned(),
                state_key: Some(String::new()),
                content: json!({ "history_visibility": "shared" }),
            },
            message::NewRoomEvent {
                event_type: "m.room.guest_access".to_owned(),
                state_key: Some(String::new()),
                content: json!({ "guest_access": self.guest_access() }),
            },
        ];

        if let Some(alias) = alias {
            events.push(message::NewRoomEvent {
                event_type: "m.room.canonical_alias".to_owned(),
                state_key: Some(String::new()),
                content: json!({ "alias": alias }),
            });
        }

        // User-supplied initial state overrides the preset events it names.
        for value in &self.initial_state {
            events.push(state_event_from_json(value)?);
        }

        // The name and topic convenience keys win over initial_state
        // (Synapse sends them last).
        if let Some(name) = &self.name {
            events.push(message::NewRoomEvent {
                event_type: "m.room.name".to_owned(),
                state_key: Some(String::new()),
                content: json!({ "name": name }),
            });
        }
        if let Some(topic) = &self.topic {
            events.push(message::NewRoomEvent {
                event_type: "m.room.topic".to_owned(),
                state_key: Some(String::new()),
                content: json!({ "topic": topic }),
            });
        }
        Ok(events)
    }

    fn join_rule(&self) -> &'static str {
        match self.preset.as_str() {
            "public_chat" => "public",
            _ => "invite",
        }
    }

    /// The spec's preset table: private presets let guests join, public chats
    /// forbid them.
    fn guest_access(&self) -> &'static str {
        match self.preset.as_str() {
            "public_chat" => "forbidden",
            _ => "can_join",
        }
    }

    /// Synapse's default `power_level_content` plus the preset tweaks and the
    /// request's `power_level_content_override`.
    fn power_levels(&self, creator: &ruma::UserId) -> Value {
        let rules = event_auth::room_version_rules(&self.room_version).ok();
        // Room versions with creator power (MSC4289, v12+) leave the creator
        // out of `users`: the create event's sender and `additional_creators`
        // carry the privilege.
        let creator_power = rules
            .as_ref()
            .map(|rules| rules.authorization.additional_room_creators)
            .unwrap_or(false);
        let mut users = serde_json::Map::new();
        if !creator_power {
            users.insert(creator.to_string(), json!(100));
            // Trusted private chats give the invitees the creator's level —
            // but only below v12, where the same users are additional
            // creators and must not also sit in `users`.
            if self.preset == "trusted_private_chat" {
                for invitee in &self.invite {
                    users.insert(invitee.to_string(), json!(100));
                }
            }
        }
        let mut content = json!({
            "users": users,
            "users_default": 0,
            "events": {
                "m.room.name": 50,
                "m.room.power_levels": 100,
                "m.room.history_visibility": 100,
                "m.room.canonical_alias": 50,
                "m.room.avatar": 50,
                "m.room.tombstone": if creator_power { 150 } else { 100 },
                "m.room.server_acl": 100,
                "m.room.encryption": 100
            },
            "events_default": 0,
            "state_default": 50,
            "ban": 50,
            "kick": 50,
            "redact": 50,
            "invite": 50,
            "historical": 100
        });
        if self.preset == "public_chat" {
            content["invite"] = json!(0);
        }
        if self.preset == "trusted_private_chat" {
            content["invite"] = json!(100);
        }
        if let Some(object) = content.as_object_mut()
            && let Some(overrides) = self.power_level_content_override.as_ref()
            && let Some(overrides) = overrides.as_object()
        {
            // Synapse's `power_level_content_override`: keys replace the
            // defaults wholesale (not a deep merge).
            for (key, value) in overrides {
                object.insert(key.clone(), value.clone());
            }
        }
        if creator_power {
            // v12's tombstone must outrank `state_default`, even when the
            // request overrode it, or the next upgrade is unsendable.
            let state_default = content
                .get("state_default")
                .and_then(Value::as_i64)
                .unwrap_or(50);
            let floor = (state_default + 1).max(100);
            if let Some(events) = content.get_mut("events").and_then(Value::as_object_mut) {
                let current = events
                    .get("m.room.tombstone")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if current < floor {
                    events.insert("m.room.tombstone".to_owned(), json!(floor));
                }
            }
            // The creator (nor invitees) cannot be in the `users` map: strip
            // whoever an override put back.
            let mut creator_ids: Vec<String> = vec![creator.to_string()];
            creator_ids.extend(self.invite.iter().map(ToString::to_string));
            if let Some(users) = content.get_mut("users").and_then(Value::as_object_mut) {
                for creator_id in creator_ids {
                    users.remove(&creator_id);
                }
            }
        }
        content
    }
}

fn invalid_room_state(message: impl Into<String>) -> ApiError {
    event_auth::custom_code_error(
        http::StatusCode::BAD_REQUEST,
        "M_INVALID_ROOM_STATE",
        message,
    )
}

fn state_event_from_json(value: &Value) -> Result<message::NewRoomEvent> {
    let event_type = value
        .get("type")
        .and_then(|value| value.as_str())
        .ok_or_else(|| invalid_room_state("initial_state event missing `type`"))?
        .to_owned();
    let state_key = value
        .get("state_key")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_owned();
    let content = value
        .get("content")
        .cloned()
        .ok_or_else(|| invalid_room_state("initial_state event missing `content`"))?;
    Ok(message::NewRoomEvent {
        event_type,
        state_key: Some(state_key),
        content,
    })
}

/// Unknown and unrecognised room versions are refused. Version 1 runs the
/// local state-resolution v1 resolver; 2+ run ruma's v2. The allowlist is
/// [`crate::discovery::AVAILABLE_ROOM_VERSIONS`] — the same set
/// `getCapabilities` advertises, so the two cannot drift apart.
fn validate_new_room_version(room_version: &str) -> Result<()> {
    if crate::discovery::AVAILABLE_ROOM_VERSIONS
        .iter()
        .any(|(version, _)| *version == room_version)
    {
        return Ok(());
    }
    Err(event_auth::custom_code_error(
        http::StatusCode::BAD_REQUEST,
        "M_UNSUPPORTED_ROOM_VERSION",
        format!("Room version {room_version} is not supported"),
    ))
}

/// Synapse `RoomCreationHandler.create_room`'s `room_alias_name` checks: the
/// name is a single alias local part (non-empty, no `:`/NUL) and the whole
/// `#localpart:server` alias fits in 255 bytes. Parsing through ruma enforces
/// the local part grammar and the length in one step.
fn validate_room_alias_name(name: &str, server_name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(ApiError::invalid_param("Room alias name must not be empty"));
    }
    format!("#{name}:{server_name}")
        .parse::<ruma::OwnedRoomAliasId>()
        .map_err(|_| ApiError::invalid_param("Room alias name invalid"))?;
    Ok(())
}

fn generate_room_id(server_name: &str) -> String {
    let mut bytes = [0u8; 18];
    getrandom::fill(&mut bytes).unwrap_or_else(|_| {
        // No entropy source: fall back to the clock, still unique per process
        // invocation (the UNIQUE constraint on rooms is the backstop).
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = (nanos >> (i % 8 * 8)) as u8;
        }
    });
    let mut id = String::from("!");
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id.push(':');
    id.push_str(server_name);
    id
}

async fn associate_room_alias(ctx: &Ctx, room_id: &str, alias: &str, creator: &str) -> Result<()> {
    shitpost_data::repo::rooms::create_room_alias_association(
        &ctx.database,
        alias,
        room_id,
        creator,
    )
    .await
    .map_err(|error| match error {
        shitpost_data::sea_orm::DbErr::Exec(_)
        | shitpost_data::sea_orm::DbErr::RecordNotInserted => event_auth::custom_code_error(
            http::StatusCode::BAD_REQUEST,
            "M_ROOM_IN_USE",
            format!("Room alias {alias} already exists"),
        ),
        other => db(other),
    })?;
    Ok(())
}

fn room_creation_request(
    session: &Session,
    room_id: &str,
    origin_server_ts: Option<i64>,
) -> ClientEventRequest {
    ClientEventRequest {
        room_id: room_id.to_owned(),
        sender: session.user_id.to_string(),
        device_id: session.device_id.as_ref().map(|id| id.to_string()),
        event_type: String::new(),
        state_key: None,
        content: Value::Null,
        txn_id: None,
        origin_server_ts,
        redacts: None,
        sticky_duration_ms: None,
    }
}

// ---------------------------------------------------------------------------
// upgradeRoom
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/rooms/{roomId}/upgrade` — upgradeRoom
///
/// Synapse: rest/client/room_upgrade_rest_servlet.py +
/// handlers/room.py:upgrade_room: tombstone the old room first (its event id
/// becomes `predecessor.event_id` in the replacement's `m.room.create`), then
/// create the replacement room with the old room's state and move the local
/// members over.
pub async fn upgrade_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<ruma::api::client::room::upgrade_room::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{room_id}/upgrade",
    )?;

    let new_version = request.new_version.to_string();
    validate_new_room_version(&new_version)?;
    // Same per-user gate as `createRoom`: capabilities and this handler must
    // agree on whether the version is available.
    if new_version == shitpost_core::room_version::MSC4242
        && !crate::experimental_features::enabled(
            &ctx.database,
            session.user_id.as_str(),
            "org.matrix.msc4242",
            true,
        )
        .await?
    {
        return Err(event_auth::custom_code_error(
            http::StatusCode::BAD_REQUEST,
            "M_UNSUPPORTED_ROOM_VERSION",
            "Room version org.matrix.msc4242 is not enabled for this user",
        ));
    }

    // The user must be able to send the tombstone (`m.room.tombstone`'s PL,
    // default 100) in the old room (Synapse checks this before building).
    event_auth::check_user_in_room(
        ctx,
        request.room_id.as_str(),
        session.user_id.as_str(),
        false,
    )
    .await?;
    let state_before = current_state_ids(ctx, request.room_id.as_str()).await?;
    // A second upgrade would tombstone an already replaced room.
    if state_before.contains_key(&("m.room.tombstone".to_owned(), String::new())) {
        return Err(ApiError::invalid_param("Room is already upgraded"));
    }
    let user_level =
        event_auth::user_power_level(ctx, session.user_id.as_str(), &state_before).await?;
    let needed = event_auth::named_power_level(ctx, "m.room.tombstone", 100, &state_before).await?;
    if user_level < needed {
        return Err(ApiError::forbidden(
            "You don't have permission to upgrade this room",
        ));
    }

    // Build the replacement room: the old room's state is replicated as
    // `initial_state` (Synapse `types_to_copy`), with power levels fixed up.
    let old_state_events =
        current_state_events_filtered(ctx, request.room_id.as_str(), None).await?;
    let mut initial_state: Vec<Value> = Vec::new();
    let types_to_copy = [
        "m.room.join_rules",
        "m.room.name",
        "m.room.topic",
        "m.room.history_visibility",
        "m.room.guest_access",
        "m.room.avatar",
        "m.room.encryption",
        "m.room.server_acl",
        "m.room.power_levels",
    ];
    for event in old_state_events {
        let event_type = event.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let state_key = event
            .get("state_key")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !types_to_copy.contains(&event_type) && event_type != "m.space.child" {
            continue;
        }
        if event_type == "m.space.child"
            && event
                .get("content")
                .map(|c| c.as_object().map(|o| o.is_empty()).unwrap_or(false))
                .unwrap_or(false)
        {
            continue;
        }
        let _ = state_key;
        initial_state.push(json!({
            "type": event_type,
            "state_key": state_key,
            "content": event.get("content").cloned().unwrap_or_else(|| json!({})),
        }));
    }

    let v12 = !event_auth::room_version_rules(&new_version)?
        .event_format
        .require_room_create_room_id;
    let now = now_ms();
    let mut new_room_id = if v12 {
        None
    } else {
        Some(generate_room_id(ctx.config.server_name.as_ref()))
    };
    if let Some(new_room_id) = &new_room_id {
        ctx.place_room(new_room_id).await?;
    }

    // v11 needs the tombstone event ID in `predecessor.event_id`, so it plans
    // the tombstone before building the create content. v12 omits that field
    // (MSC4291) to break the tombstone-ID/create-ID cycle and plans the
    // tombstone after the replacement ID is known.
    let mut tombstone_plan = None;
    let tombstone_event_id = if let Some(new_room_id) = &new_room_id {
        let (event_id, plan) =
            plan_tombstone(ctx, &session, request.room_id.as_str(), new_room_id).await?;
        tombstone_plan = Some(plan);
        Some(event_id)
    } else {
        None
    };

    // Synapse `_calculate_upgraded_room_creation_content` (room.py:530-558).
    let old_create = current_state_event(
        ctx,
        request.room_id.as_str(),
        &("m.room.create".to_owned(), String::new()),
    )
    .await?
    .and_then(|event| event.get("content").cloned())
    .unwrap_or_else(|| json!({}));
    let additional_creators: Vec<String> = request
        .additional_creators
        .iter()
        .map(|u| u.to_string())
        .collect();
    let predecessor = match &tombstone_event_id {
        Some(event_id) => json!({"room_id": request.room_id, "event_id": event_id}),
        None => json!({"room_id": request.room_id}),
    };
    let creation_content = upgraded_room_creation_content(
        &old_create,
        &new_version,
        &predecessor,
        &additional_creators,
    )?;

    let mut events = vec![
        message::NewRoomEvent {
            event_type: "m.room.create".to_owned(),
            state_key: Some(String::new()),
            content: {
                let mut content = creation_content.clone();
                if let Some(object) = content.as_object_mut() {
                    object.insert("creator".to_owned(), json!(session.user_id));
                    object.insert("room_version".to_owned(), json!(new_version));
                }
                content
            },
        },
        message::NewRoomEvent {
            event_type: "m.room.member".to_owned(),
            state_key: Some(session.user_id.to_string()),
            content: json!({ "membership": "join" }),
        },
    ];
    if v12 {
        let creators: Vec<String> = std::iter::once(session.user_id.to_string())
            .chain(additional_creators.iter().cloned())
            .collect();
        for value in &mut initial_state {
            if value.get("type").and_then(Value::as_str) != Some("m.room.power_levels") {
                continue;
            }
            let Some(content) = value.get_mut("content").and_then(Value::as_object_mut) else {
                continue;
            };
            // v12's tombstone must outrank `state_default`, even one the old
            // room overrode, or the replacement can never be upgraded again.
            let state_default = content
                .get("state_default")
                .and_then(Value::as_i64)
                .unwrap_or(50);
            let floor = (state_default + 1).max(100);
            if let Some(events) = content.get_mut("events").and_then(Value::as_object_mut) {
                let current = events
                    .get("m.room.tombstone")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if current < floor {
                    events.insert("m.room.tombstone".to_owned(), json!(floor));
                }
            }
            if let Some(users) = content.get_mut("users").and_then(Value::as_object_mut) {
                for creator in &creators {
                    users.remove(creator);
                }
            }
        }
    }

    for value in initial_state {
        events.push(state_event_from_json(&value)?);
    }

    if new_room_id.is_none() {
        let create = events
            .first()
            .ok_or_else(|| ApiError::internal_error("replacement create event missing"))?;
        let id = message::create_room_id(
            session.user_id.as_str(),
            &create.content,
            now,
            &event_auth::room_version_rules(&new_version)?,
            shitpost_core::room_version::is_state_dag(&new_version),
        )?
        .to_string();
        ctx.place_room(&id).await?;
        new_room_id = Some(id);
    }
    let new_room_id = new_room_id.expect("replacement room id");
    if tombstone_plan.is_none() {
        let (_, plan) =
            plan_tombstone(ctx, &session, request.room_id.as_str(), &new_room_id).await?;
        tombstone_plan = Some(plan);
    }

    shitpost_data::repo::rooms::store_room(
        &ctx.database,
        &new_room_id,
        session.user_id.as_str(),
        false,
        &new_version,
    )
    .await
    .map_err(db)?;

    message::create_and_send_new_client_events(
        ctx,
        &room_creation_request(&session, &new_room_id, Some(now)),
        &events,
        true,
    )
    .await?;

    // Now send the tombstone (Synapse handlers/room.py:402-405): the old room
    // only declares the replacement once the replacement actually exists.
    let txn = ctx.database.begin().await.map_err(db)?;
    message::persist_planned_client_event(
        &txn,
        tombstone_plan.ok_or_else(|| ApiError::internal_error("tombstone plan missing"))?,
    )
    .await?;
    txn.commit().await.map_err(db)?;

    // Copy bans and re-join local members (Synapse's `auto_member`).
    copy_memberships(ctx, &session, request.room_id.as_str(), &new_room_id).await?;

    // Re-point every alias at the replacement, canonical alias first
    // (Synapse `_move_aliases_to_new_room`). The database move is one UPDATE
    // in one transaction, so the old room never keeps an alias the new one
    // has not claimed.
    let mut aliases =
        shitpost_data::repo::rooms::get_aliases_for_room(&ctx.database, request.room_id.as_str())
            .await
            .map_err(db)?;
    if let Some(canonical) = current_state_event(
        ctx,
        request.room_id.as_str(),
        &("m.room.canonical_alias".to_owned(), String::new()),
    )
    .await?
    .and_then(|event| event.get("content").cloned())
    {
        let mut preferred: Vec<String> = Vec::new();
        if let Some(alias) = canonical.get("alias").and_then(Value::as_str) {
            preferred.push(alias.to_owned());
        }
        if let Some(alt_aliases) = canonical.get("alt_aliases").and_then(Value::as_array) {
            preferred.extend(
                alt_aliases
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned),
            );
        }
        let mut ordered = Vec::with_capacity(aliases.len());
        for alias in preferred {
            if let Some(index) = aliases.iter().position(|candidate| *candidate == alias) {
                ordered.push(aliases.remove(index));
            }
        }
        ordered.append(&mut aliases);
        aliases = ordered;
    }
    let txn = ctx.database.begin().await.map_err(db)?;
    shitpost_data::repo::rooms::update_aliases_for_room(
        &txn,
        request.room_id.as_str(),
        &new_room_id,
    )
    .await
    .map_err(db)?;
    txn.commit().await.map_err(db)?;
    for alias in &aliases {
        crate::directory::release_alias(ctx, alias, request.room_id.as_str()).await;
        if let Err(error) = crate::directory::reserve_alias(ctx, alias, &new_room_id).await {
            tracing::warn!(%error, %alias, "reserve upgraded alias");
        }
    }

    respond_json(&json!({ "replacement_room": new_room_id }))
}

async fn plan_tombstone(
    ctx: &Ctx,
    session: &Session,
    old_room_id: &str,
    new_room_id: &str,
) -> Result<(String, message::ClientEventPlan)> {
    let request = ClientEventRequest {
        room_id: old_room_id.to_owned(),
        sender: session.user_id.to_string(),
        device_id: session.device_id.as_ref().map(|id| id.to_string()),
        event_type: "m.room.tombstone".to_owned(),
        state_key: Some(String::new()),
        content: json!({
            "body": "This room has been replaced",
            "replacement_room": new_room_id,
        }),
        txn_id: None,
        origin_server_ts: None,
        redacts: None,
        sticky_duration_ms: None,
    };
    let plan = message::plan_client_event(ctx, &request).await?;
    let event_id = match &plan {
        message::ClientEventPlan::Done(result) => result
            .event_ids
            .first()
            .cloned()
            .ok_or_else(|| ApiError::internal_error("tombstone plan returned no event id"))?,
        message::ClientEventPlan::Persist(prepared) => prepared.event_id().to_owned(),
    };
    Ok((event_id, plan))
}

/// Synapse `_calculate_upgraded_room_creation_content` (handlers/room.py:530-
/// 558): the predecessor pointer, `additional_creators` only when the new room
/// version enables MSC4289 creator power (`additional_room_creators` — v12+,
/// `rust/src/room_versions.rs`), the old create's `m.federate` carried over
/// when falsy, and `room_type` copied (MSC3818).
fn upgraded_room_creation_content(
    old_create: &Value,
    new_version: &str,
    predecessor: &Value,
    additional_creators: &[String],
) -> Result<Value> {
    let mut creation_content = json!({ "predecessor": predecessor });
    let new_rules = event_auth::room_version_rules(new_version)?;
    if !additional_creators.is_empty() && new_rules.authorization.additional_room_creators {
        creation_content["additional_creators"] = json!(additional_creators);
    }
    // `if not old_room_create_event.content.get(FEDERATE, True)`
    // (handlers/room.py:551-553): Python TRUTHINESS, not a bool-only test.
    // Absent defaults to `True` (federatable); any FALSY value carries over as
    // `false`, so `0`, `""`, `[]`, `{}` and `null` carry over, while truthy
    // non-bools (`1`, `"false"`, `[1]`) leave the replacement federatable.
    let federate_falsy = match old_create.get("m.federate") {
        None => false,
        Some(Value::Null) => true,
        Some(Value::Bool(b)) => !*b,
        Some(Value::Number(n)) => n.as_f64() == Some(0.0),
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(o)) => o.is_empty(),
    };
    if federate_falsy {
        creation_content["m.federate"] = json!(false);
    }
    // Copy the room type as per MSC3818 (room.py:556-558).
    if let Some(room_type) = old_create.get("room_type").filter(|t| !t.is_null()) {
        creation_content["room_type"] = room_type.clone();
    }
    Ok(creation_content)
}

/// Synapse `upgrade_room`'s membership transfer: bans are copied verbatim and
/// local joined users join the new room directly.
async fn copy_memberships(
    ctx: &Ctx,
    session: &Session,
    old_room_id: &str,
    new_room_id: &str,
) -> Result<()> {
    let member_events =
        current_state_events_filtered(ctx, old_room_id, Some("m.room.member")).await?;
    for event in member_events {
        let state_key = event
            .get("state_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let content = event.get("content").cloned().unwrap_or_else(|| json!({}));
        let membership = content
            .get("membership")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if membership != "ban" && membership != "join" {
            continue;
        }
        if membership == "join" && state_key == session.user_id.as_str() {
            continue; // already joined at create
        }
        if state_key
            .rsplit_once(':')
            .map(|(_, server)| server != ctx.config.server_name.as_str())
            .unwrap_or(true)
            && membership == "join"
        {
            // A remote joined member is invited into the replacement over
            // federation; only that server can make its user join.
            crate::room_membership::update_membership(
                ctx,
                &crate::room_membership::MembershipRequest {
                    requester: session.user_id.to_string(),
                    target: state_key.clone(),
                    room_id: new_room_id.to_owned(),
                    remote_room_hosts: Vec::new(),
                    action: "invite".to_owned(),
                    txn_id: None,
                    content: content.clone(),
                    prev_event_ids: None,
                    new_room: false,
                    ratelimit: false,
                    device_id: session.device_id.as_ref().map(|id| id.to_string()),
                },
            )
            .await?;
            continue;
        }
        message::create_and_send_new_client_events(
            ctx,
            &room_creation_request(session, new_room_id, None),
            &[message::NewRoomEvent {
                event_type: "m.room.member".to_owned(),
                state_key: Some(state_key),
                content,
            }],
            true,
        )
        .await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// shared state readers
// ---------------------------------------------------------------------------

/// `(type, state_key) -> event_id` of the current state, narrowed to one type
/// when `only_type` names one.
async fn current_state_ids(ctx: &Ctx, room_id: &str) -> Result<StateMap<String>> {
    let ids = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    Ok(ids
        .into_iter()
        .map(|((event_type, state_key), event_id)| ((event_type, state_key), event_id.to_string()))
        .collect())
}

/// Current state as raw wire-JSON events.
async fn current_state_events_filtered(
    ctx: &Ctx,
    room_id: &str,
    only_type: Option<&str>,
) -> Result<Vec<Value>> {
    let ids = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    let mut out = Vec::new();
    for ((event_type, _state_key), event_id) in ids {
        if let Some(only_type) = only_type
            && event_type != only_type
        {
            continue;
        }
        if let Some(json) = wire_json_for(ctx, event_id.as_str()).await? {
            out.push(json);
        }
    }
    Ok(out)
}

async fn current_state_event(
    ctx: &Ctx,
    room_id: &str,
    key: &(String, String),
) -> Result<Option<Value>> {
    let event_id = shitpost_data::repo::state::get_current_state_event_id(
        &ctx.database,
        room_id,
        &key.0,
        &key.1,
    )
    .await
    .map_err(db)?;
    match event_id {
        Some(event_id) => wire_json_for(ctx, event_id.as_str()).await,
        None => Ok(None),
    }
}

/// State at one event's state group (the LEAVE branch of `get_state_events`).
async fn state_at_event(
    ctx: &Ctx,
    room_id: &str,
    event_id: &str,
    only_key: Option<&(String, String)>,
) -> Result<Vec<Value>> {
    let filter = shitpost_core::types::StateFilter {
        types: only_key
            .map(|(ty, key)| vec![(Some(ty.clone()), Some(key.clone()))])
            .unwrap_or_default(),
    };
    let ids = shitpost_data::repo::state::get_state_ids_for_event(&ctx.database, event_id, filter)
        .await
        .map_err(db)?;
    let mut out = Vec::new();
    for ((_event_type, _state_key), id) in ids {
        if let Some(json) = wire_json_for(ctx, id.as_str()).await? {
            out.push(json);
        }
    }
    let _ = room_id;
    Ok(out)
}

/// The raw stored PDU as client-format JSON (Synapse serves `event_json.json`
/// verbatim; unknown content keys survive).
async fn wire_json_for(ctx: &Ctx, event_id: &str) -> Result<Option<Value>> {
    let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let mut value: Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("event_json {event_id}: {error}")))?;
    // v12 stores the create PDU without `room_id`; clients still receive it as
    // the create event ID with the `!` sigil.
    if value.get("type").and_then(Value::as_str) == Some("m.room.create")
        && !value
            .as_object()
            .is_some_and(|object| object.contains_key("room_id"))
        && let Some(hash) = event_id.strip_prefix('$')
    {
        value
            .as_object_mut()
            .expect("create PDU is an object")
            .insert("room_id".to_owned(), json!(format!("!{hash}")));
    }
    // The stored PDU already carries `unsigned.redacted_because` after a
    // redaction; add the `age` annotation clients expect (Synapse
    // `SerializeEvent`).
    if let Some(object) = value.as_object_mut() {
        let ts = object
            .get("origin_server_ts")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let age = (now_ms() - ts).max(0);
        object
            .entry("unsigned".to_owned())
            .or_insert_with(|| json!({}));
        if let Some(unsigned) = object.get_mut("unsigned").and_then(|v| v.as_object_mut()) {
            unsigned
                .entry("age".to_owned())
                .or_insert_with(|| json!(age));
        }
    }
    Ok(Some(value))
}

// ---------------------------------------------------------------------------
// `?at=` window helpers (Synapse `handlers/message.py:get_state_events`)
// ---------------------------------------------------------------------------

/// Decode an `?at=` / pagination token as a Synapse [`StreamToken`]. A bare
/// room token still decodes: the missing trailing keys read as zero.
async fn decode_stream_token(ctx: &Ctx, token: &str) -> Result<shitpost_core::StreamToken> {
    shitpost_core::StreamToken::decode(token, &crate::stream_instances(ctx).await?)
        .map_err(|error| ApiError::invalid_param(format!("Invalid stream token: {error}")))
}

/// Synapse `get_last_event_id_in_room_before_stream_ordering`
/// (`storage/databases/main/stream.py:1497`): the newest event in the room at
/// or before the token's room position, via one backwards stream page.
async fn last_event_id_at_or_before(
    ctx: &Ctx,
    room_id: &str,
    at: &shitpost_core::RoomStreamToken,
) -> Result<Option<String>> {
    let (events, _, _) = shitpost_data::repo::events::paginate_room_events_by_stream_ordering(
        &ctx.database,
        room_id,
        at,
        None,
        ruma::api::Direction::Backward,
        1,
    )
    .await
    .map_err(db)?;
    Ok(events
        .into_iter()
        .next()
        .map(|stored| stored.event.event_id().to_string()))
}

/// Synapse `handlers/message.py:_user_can_see_state_at_event`: could the user
/// see the room's state as of `event_id`? Member-at-the-time wins; otherwise
/// the history visibility in effect then, and for `shared` a subsequent join.
async fn user_can_see_state_at_event(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    event_id: &str,
) -> Result<bool> {
    let state = state_at_event(ctx, room_id, event_id, None).await?;
    let mut membership = None;
    let mut visibility = None;
    for value in &state {
        let event_type = value.get("type").and_then(Value::as_str).unwrap_or("");
        let state_key = value.get("state_key").and_then(Value::as_str).unwrap_or("");
        let content = value.get("content").cloned().unwrap_or(Value::Null);
        if event_type == "m.room.member" && state_key == user_id {
            membership = content
                .get("membership")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        if event_type == "m.room.history_visibility" && state_key.is_empty() {
            visibility = content
                .get("history_visibility")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }

    // If the user was a member of the room at the time of the event, they can
    // see it.
    if membership.as_deref() == Some("join") {
        return Ok(true);
    }

    // Otherwise it depends on the history visibility
    // (`get_effective_room_visibility_from_state`: invalid or missing is
    // `shared`).
    let visibility = match visibility.as_deref() {
        Some("invited") | Some("joined") | Some("world_readable") | Some("shared") => visibility,
        _ => Some("shared".to_owned()),
    };
    if visibility.as_deref() == Some("joined") {
        return Ok(false);
    }
    // Otherwise *invited* is good enough.
    if membership.as_deref() == Some("invite") {
        return Ok(true);
    }
    if visibility.as_deref() == Some("invited") {
        return Ok(false);
    }
    if visibility.as_deref() == Some("world_readable") {
        return Ok(true);
    }
    // `shared`, and the user was not a member at the time: visible only if
    // they have subsequently joined (Synapse's XXX: a later join-then-leave is
    // treated as never joined).
    let current = shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
        &ctx.database,
        user_id,
        room_id,
    )
    .await
    .map_err(db)?;
    Ok(current
        .map(|(_, membership)| membership == "join")
        .unwrap_or(false))
}

#[cfg(test)]
mod tests {
    //! Handler-level tests against SQLite in-memory: the `?at=` membership
    //! window (Synapse `get_state_events(at_token=…)`), the `createRoom`
    //! default room version, and `upgradeRoom`'s predecessor pointer.

    use super::*;
    use base64::Engine as _;
    use shitpost_cluster::Cluster;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_data::sea_orm::{
        ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait,
    };
    use std::sync::{Arc, Mutex};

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

    /// Empty state keys are addressable without a trailing path segment.
    /// Both handlers must parse that shape and substitute an empty key.
    #[test]
    fn state_path_without_a_key_parses_an_empty_key() {
        let base = "/_matrix/client/v3/rooms/!r:example.org/state/m.room.topic";
        let get = HttpRequest::builder()
            .method("GET")
            .uri(base)
            .body(Bytes::new())
            .unwrap();
        assert!(!state_path_has_key(&get));
        let mut parsed = parse_request::<
            ruma::api::client::state::get_state_event_for_key::v3::Request,
        >(get, "/_matrix/client/v3/rooms/{room_id}/state/{event_type}")
        .unwrap();
        parsed.state_key = String::new();
        assert_eq!(parsed.event_type.to_string(), "m.room.topic");
        assert_eq!(parsed.state_key, String::new());

        let put = HttpRequest::builder()
            .method("PUT")
            .uri(base)
            .header("content-type", "application/json")
            .body(Bytes::from_static(b"{}"))
            .unwrap();
        let mut parsed = parse_request::<ruma::api::client::state::send_state_event::v3::Request>(
            put,
            "/_matrix/client/v3/rooms/{room_id}/state/{event_type}",
        )
        .unwrap();
        parsed.state_key = String::new();
        assert_eq!(parsed.event_type.to_string(), "m.room.topic");
        assert_eq!(parsed.state_key, String::new());

        let keyed = HttpRequest::builder()
            .method("PUT")
            .uri("/_matrix/client/v3/rooms/!r:example.org/state/m.room.topic/x")
            .body(Bytes::new())
            .unwrap();
        assert!(state_path_has_key(&keyed));
    }

    /// A state key from the path is limited to 255 UTF-8 bytes (400
    /// `M_INVALID_PARAM`); the boundary itself is accepted.
    #[tokio::test]
    async fn state_key_over_255_bytes_is_invalid_param() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token").await;
        seed_room(&db, "!r:example.org", "@alice:example.org", "10").await;
        seed_membership(
            &db,
            "!r:example.org",
            "@alice:example.org",
            "$join",
            "join",
            2,
        )
        .await;

        // 128 `é` = 256 UTF-8 bytes.
        let too_long = "%C3%A9".repeat(128);
        let error = get_room_state_with_key(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/rooms/!r:example.org/state/m.room.topic/{too_long}"),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_INVALID_PARAM");

        let error = set_room_state_with_key(
            &ctx,
            request(
                http::Method::PUT,
                &format!("/_matrix/client/v3/rooms/!r:example.org/state/m.room.topic/{too_long}"),
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_INVALID_PARAM");

        // 127 `é` (254 bytes) + one ASCII byte = exactly 255: accepted, so
        // the failure is the missing state event rather than the key.
        let boundary = format!("{}x", "%C3%A9".repeat(127));
        let error = get_room_state_with_key(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/rooms/!r:example.org/state/m.room.topic/{boundary}"),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
    }

    /// Synapse `_validate_canonical_alias` (message.py:1435-1466): invalid
    /// alias syntax is `M_INVALID_PARAM`; a valid alias mapped to a different
    /// room is `M_BAD_ALIAS`; an unmapped alias is accepted.
    #[tokio::test]
    async fn canonical_alias_state_validates_syntax_and_mapping() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token").await;
        seed_room(&db, "!r:example.org", "@alice:example.org", "10").await;
        seed_membership(
            &db,
            "!r:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // Enough DAG state for the accepted write: create + join state and a
        // forward extremity to build on.
        seed_event(
            &db,
            "$create",
            "!r:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "10"}),
            1,
        )
        .await;
        seed_event(
            &db,
            "$join",
            "!r:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            2,
        )
        .await;
        seed_state_snapshot(
            &db,
            1,
            "!r:example.org",
            "$join",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$join"),
            ],
        )
        .await;
        seed_extremity(&db, "!r:example.org", "$join").await;
        db.execute_unprepared(
            "INSERT OR REPLACE INTO stream_sequences (stream_name, last_id)              VALUES ('events_stream_seq', 2)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT OR REPLACE INTO stream_sequences (stream_name, last_id) \
             VALUES ('state_group_id_seq', 1)",
        )
        .await
        .unwrap();

        let put = |alias: &str| {
            request(
                http::Method::PUT,
                "/_matrix/client/v3/rooms/!r:example.org/state/m.room.canonical_alias/",
                Some("alice-token"),
                Some(json!({ "alias": alias })),
            )
        };

        let error = set_room_state_with_key(&ctx, put("not-an-alias"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_INVALID_PARAM");

        shitpost_data::repo::rooms::create_room_alias_association(
            &db,
            "#taken:example.org",
            "!other:example.org",
            "@alice:example.org",
        )
        .await
        .unwrap();
        let error = set_room_state_with_key(&ctx, put("#taken:example.org"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_BAD_ALIAS");
        assert!(message_of(&error).contains("does not point to this room"));

        let response = set_room_state_with_key(&ctx, put("#free:example.org"))
            .await
            .expect("unmapped alias is allowed");
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    /// The fixture `send_message`/`redact_event` persist through: accounts,
    /// auth, rooms, events, state, streams and the fan-out tables.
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
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/1700_threads.sql"),
            include_str!("../../shitpost-data/src/migrations/2200_federation_outbox.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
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
            media: shitpost_core::config::MediaConfig::default(),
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
        responder: impl Fn(&str, &str, &str) -> (u16, String) + Send + Sync + Clone + 'static,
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
                    .push((method.clone(), uri.clone(), body.clone()));
                let (status, response) = responder(&method, &uri, &body);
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

    async fn seed_user(db: &DatabaseConnection, user_id: &str, token: &str) {
        shitpost_data::repo::accounts::register_user(
            db, user_id, None, false, false, None, None, false,
        )
        .await
        .expect("register");
        shitpost_data::repo::auth::add_access_token_to_user(
            db,
            user_id,
            token,
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .expect("token");
    }

    async fn seed_room(db: &DatabaseConnection, room_id: &str, creator: &str, version: &str) {
        shitpost_data::repo::rooms::store_room(db, room_id, creator, false, version)
            .await
            .expect("room");
    }

    /// The `room_stats_*` rows the summary builder reads.
    async fn seed_stats(db: &DatabaseConnection, room_id: &str, name: Option<&str>) {
        db.execute_unprepared(&format!(
            "INSERT INTO room_stats_current (room_id, current_state_events, joined_members, \
             invited_members, left_members, banned_members, local_users_in_room, \
             completed_delta_stream_id) VALUES ('{room_id}', 1, 1, 0, 0, 0, 1, 0)"
        ))
        .await
        .expect("stats current");
        db.execute_unprepared(&format!(
            "INSERT INTO room_stats_state (room_id, name) VALUES ('{room_id}', {})",
            name.map(|name| format!("'{}'", name.replace('\'', "''")))
                .unwrap_or_else(|| "NULL".to_owned())
        ))
        .await
        .expect("stats state");
    }

    /// One seeded timeline event: `events` + `event_json` (+ the
    /// `current_state_events` row when it is state).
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
        json.insert("content".to_owned(), content.clone());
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
        if state_key.is_some() {
            let membership = if event_type == "m.room.member" {
                format!(
                    "'{}'",
                    content
                        .get("membership")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .replace('\'', "''")
                )
            } else {
                "NULL".to_owned()
            };
            // A later event at the same key replaces the earlier one.
            db.execute_unprepared(&format!(
                "INSERT OR REPLACE INTO current_state_events (event_id, room_id, type, state_key, \
                 membership, event_stream_ordering) VALUES ('{event_id}', '{room_id}', \
                 '{event_type}', '{}', {membership}, {stream})",
                state_key.unwrap_or("")
            ))
            .await
            .expect("current state row");
        }
    }

    /// The `local_current_membership` row `check_user_in_room` reads.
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

    /// A full state snapshot on `event_id`'s own state group (no chain): what
    /// [`state_at_event`] / `get_state_ids_for_event` walks.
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

    async fn seed_extremity(db: &DatabaseConnection, room_id: &str, event_id: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO event_forward_extremities (event_id, room_id) VALUES ('{event_id}', '{room_id}')"
        ))
        .await
        .expect("extremity row");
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

    async fn body_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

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

    fn message_of(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => value
                .get("error")
                .and_then(|message| message.as_str())
                .unwrap_or_default()
                .to_owned(),
            _ => String::new(),
        }
    }

    /// A full Synapse `StreamToken` whose room position is `stream`.
    fn stream_token_at(stream: i64) -> String {
        let token = shitpost_core::StreamToken {
            room_key: shitpost_core::RoomStreamToken::live(stream),
            ..Default::default()
        };
        token
            .encode(&shitpost_core::StreamInstances::default())
            .unwrap()
    }

    /// `?at=` names the membership window: the member set as of the token,
    /// not the live one (Synapse
    /// `rest/client/room.py:RoomMemberListRestServlet` -> `get_state_events`
    /// with `at_token`).
    #[tokio::test]
    async fn get_members_by_room_honours_at_token() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_user(&ctx.database, "@carol:example.org", "carol-token").await;
        seed_room(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "11",
        )
        .await;

        seed_event(
            &ctx.database,
            "$create",
            "!room:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            1,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!room:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            2,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joinb",
            "!room:example.org",
            "@bob:example.org",
            "m.room.member",
            Some("@bob:example.org"),
            json!({"membership": "join"}),
            3,
        )
        .await;
        seed_event(
            &ctx.database,
            "$leaveb",
            "!room:example.org",
            "@bob:example.org",
            "m.room.member",
            Some("@bob:example.org"),
            json!({"membership": "leave"}),
            4,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            2,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@bob:example.org",
            "$leaveb",
            "leave",
            4,
        )
        .await;

        // State as of `$joinb` (the `at` target): Bob is joined there.
        seed_state_snapshot(
            &ctx.database,
            1,
            "!room:example.org",
            "$joinb",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.member", "@bob:example.org", "$joinb"),
            ],
        )
        .await;
        // State as of `$leaveb`: Bob has left.
        seed_state_snapshot(
            &ctx.database,
            2,
            "!room:example.org",
            "$leaveb",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.member", "@bob:example.org", "$leaveb"),
            ],
        )
        .await;

        // As of stream 3 (Bob's join): two joined members.
        let response = get_members_by_room(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/rooms/!room:example.org/members?at={}",
                    stream_token_at(3)
                ),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("members at stream 3");
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().expect("chunk").clone();
        let mut joined: Vec<String> = Vec::new();
        for event in &chunk {
            if event["content"]["membership"] == json!("join") {
                joined.push(event["state_key"].as_str().unwrap_or("").to_owned());
            }
        }
        joined.sort();
        assert_eq!(joined, vec!["@alice:example.org", "@bob:example.org"]);

        // As of stream 4 (Bob's leave): only Alice is joined — and Bob's row
        // is the leave, not the join.
        let response = get_members_by_room(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/rooms/!room:example.org/members?at={}&membership=join",
                    stream_token_at(4)
                ),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("members at stream 4");
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().expect("chunk");
        assert_eq!(chunk.len(), 1);
        assert_eq!(chunk[0]["state_key"], json!("@alice:example.org"));

        // Without `at` the live member set is served (Bob has left).
        let response = get_members_by_room(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/members",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("members live");
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().expect("chunk");
        let bob = chunk
            .iter()
            .find(|event| event["state_key"] == json!("@bob:example.org"))
            .expect("bob row");
        assert_eq!(bob["content"]["membership"], json!("leave"));

        // A user who cannot see the state at that event gets 403 (Synapse's
        // `_user_can_see_state_at_event` gate: shared history, never joined).
        let error = get_members_by_room(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/rooms/!room:example.org/members?at={}",
                    stream_token_at(3)
                ),
                Some("carol-token"),
                None,
            ),
        )
        .await
        .expect_err("carol must not see the window");
        assert_eq!(errcode_of(&error), "M_FORBIDDEN");
    }

    /// Without `?at`, a caller who has *left* is served the member set as of
    /// their departure event (Synapse `get_state_events`'s LEAVE branch,
    /// handlers/message.py:256-266) — not the live set, which would include
    /// everyone who joined after they left.
    #[tokio::test]
    async fn get_members_by_room_freezes_set_for_departed_user() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_user(&ctx.database, "@carol:example.org", "carol-token").await;
        seed_room(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "11",
        )
        .await;

        seed_event(
            &ctx.database,
            "$create",
            "!room:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            1,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!room:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            2,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joinb",
            "!room:example.org",
            "@bob:example.org",
            "m.room.member",
            Some("@bob:example.org"),
            json!({"membership": "join"}),
            3,
        )
        .await;
        seed_event(
            &ctx.database,
            "$leavea",
            "!room:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "leave"}),
            4,
        )
        .await;
        // Carol joins after Alice's departure — she must not appear.
        seed_event(
            &ctx.database,
            "$joinc",
            "!room:example.org",
            "@carol:example.org",
            "m.room.member",
            Some("@carol:example.org"),
            json!({"membership": "join"}),
            5,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "$leavea",
            "leave",
            4,
        )
        .await;
        // `room_memberships` is what `did_forget` reads: Synapse's persist
        // writes both tables for every membership event, and a departed user
        // is only "departed" (not "forgotten") when the row is non-forgotten.
        ctx.database
            .execute_unprepared(
                "INSERT INTO room_memberships \
                 (event_id, user_id, sender, room_id, membership, forgotten, event_stream_ordering) \
                 VALUES ('$leavea', '@alice:example.org', '@alice:example.org', \
                 '!room:example.org', 'leave', 0, 4)",
            )
            .await
            .expect("room_memberships row");
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@bob:example.org",
            "$joinb",
            "join",
            3,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@carol:example.org",
            "$joinc",
            "join",
            5,
        )
        .await;
        // State at Alice's departure: Bob is in, Carol does not exist yet.
        seed_state_snapshot(
            &ctx.database,
            1,
            "!room:example.org",
            "$leavea",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$leavea"),
                ("m.room.member", "@bob:example.org", "$joinb"),
            ],
        )
        .await;
        // An explicit `at` before Alice's departure must select this earlier
        // snapshot, not the departure snapshot used by the no-`at` branch.
        seed_state_snapshot(
            &ctx.database,
            2,
            "!room:example.org",
            "$joinb",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.member", "@bob:example.org", "$joinb"),
            ],
        )
        .await;
        // `seed_event` keeps `current_state_events` current, so the live set
        // (the larger one the bug used to serve) already includes Carol.

        let response = get_members_by_room(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/members",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("members for the departed user");
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().expect("chunk").clone();
        let mut members: Vec<String> = Vec::new();
        for event in &chunk {
            members.push(event["state_key"].as_str().unwrap_or("").to_owned());
        }
        members.sort();
        assert_eq!(
            members,
            vec!["@alice:example.org", "@bob:example.org"],
            "Carol joined after Alice left and must not appear in Alice's member set"
        );

        // `at` has precedence over Alice's current LEAVE membership: at Bob's
        // join Alice is still joined, and the departure event is not imposed
        // on the historical snapshot.
        let response = get_members_by_room(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/rooms/!room:example.org/members?at={}",
                    stream_token_at(3)
                ),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("historical members for departed user");
        let body = body_json(response).await;
        let chunk = body["chunk"].as_array().expect("chunk");
        assert_eq!(chunk.len(), 2, "Carol is not in the historical set");
        assert!(
            chunk
                .iter()
                .all(|event| event["content"]["membership"] == json!("join")),
            "Alice's later leave must not replace her historical join: {chunk:?}"
        );
    }

    /// Member `state_key`s for one `/members` query, sorted.
    async fn member_state_keys(ctx: &Ctx, token: &str, query: &str) -> Vec<String> {
        let response = get_members_by_room(
            ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/rooms/!room:example.org/members{query}"),
                Some(token),
                None,
            ),
        )
        .await
        .expect("member list");
        let body = body_json(response).await;
        let mut keys: Vec<String> = body["chunk"]
            .as_array()
            .expect("chunk")
            .iter()
            .filter_map(|event| event["state_key"].as_str().map(str::to_owned))
            .collect();
        keys.sort();
        keys
    }

    /// `membership` and `not_membership` are ORed, not ANDed: each cut works
    /// alone, and together the served set is the union — `membership=join`
    /// keeps the joined member while `not_membership=leave` keeps everyone who
    /// is not left (Synapse `RoomMemberListRestServlet` -> `get_state_events`).
    #[tokio::test]
    async fn get_members_by_room_membership_filters_are_or() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "11",
        )
        .await;
        seed_event(
            &ctx.database,
            "$create",
            "!room:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            1,
        )
        .await;
        for (stream, user, membership) in [
            (2, "@alice:example.org", "join"),
            (3, "@bob:example.org", "leave"),
            (4, "@carol:example.org", "invite"),
            (5, "@dave:example.org", "ban"),
        ] {
            seed_event(
                &ctx.database,
                &format!("${stream}"),
                "!room:example.org",
                "@alice:example.org",
                "m.room.member",
                Some(user),
                json!({ "membership": membership }),
                stream,
            )
            .await;
        }
        seed_membership(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "$2",
            "join",
            2,
        )
        .await;

        // The positive cut alone.
        assert_eq!(
            member_state_keys(&ctx, "alice-token", "?membership=join").await,
            vec!["@alice:example.org"]
        );
        assert_eq!(
            member_state_keys(&ctx, "alice-token", "?membership=invite").await,
            vec!["@carol:example.org"]
        );

        // The negative cut alone.
        assert_eq!(
            member_state_keys(&ctx, "alice-token", "?not_membership=leave").await,
            vec![
                "@alice:example.org",
                "@carol:example.org",
                "@dave:example.org"
            ]
        );

        // Combined: the union of the two cuts, not their intersection.
        assert_eq!(
            member_state_keys(&ctx, "alice-token", "?membership=join&not_membership=leave").await,
            vec![
                "@alice:example.org",
                "@carol:example.org",
                "@dave:example.org"
            ]
        );
    }

    /// A locked account is refused at the shared route authority with
    /// `401 M_USER_LOCKED` + `soft_logout`, not only on token minting.
    #[tokio::test]
    async fn locked_account_is_refused_on_room_routes() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        ctx.database
            .execute_unprepared("UPDATE users SET locked = TRUE WHERE name = '@alice:example.org'")
            .await
            .expect("lock");

        let error = get_members_by_room(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/members",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect_err("locked account");
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
        let ruma::api::error::ErrorBody::Json(body) = &error.0.body else {
            panic!("UserLockedError is a raw JSON body: {:?}", error.0.body);
        };
        assert_eq!(body["errcode"], json!("M_USER_LOCKED"));
        assert_eq!(body["soft_logout"], json!(true));
    }

    /// The CS-visible account expiry predicate (`ORG_MATRIX_EXPIRED_ACCOUNT`)
    /// applies on the same routes. Synapse defines it as `403`, unlike the
    /// locked account's `401`.
    #[tokio::test]
    async fn expired_account_is_refused_on_room_routes() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO account_validity (user_id, expiration_ts_ms, email_sent) \
                 VALUES ('@alice:example.org', 1, FALSE)",
            )
            .await
            .expect("account_validity");

        let error = get_room_state(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!room:example.org/state",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect_err("expired account");
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        let ruma::api::error::ErrorBody::Json(body) = &error.0.body else {
            panic!("expired account is a raw JSON body: {:?}", error.0.body);
        };
        assert_eq!(body["errcode"], json!("ORG_MATRIX_EXPIRED_ACCOUNT"));
    }

    /// A `createRoom` body without `room_version` must land on the version
    /// `getCapabilities` advertises as default (Synapse
    /// `config/server.py:DEFAULT_ROOM_VERSION` = 12 for both).
    #[tokio::test]
    async fn create_room_defaults_to_capabilities_version() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .expect("createRoom");
        let body = body_json(response).await;
        let room_id = body["room_id"].as_str().expect("room_id").to_owned();

        let version = shitpost_data::repo::rooms::get_room_version(&ctx.database, &room_id)
            .await
            .unwrap()
            .expect("room version row");
        assert_eq!(version, crate::discovery::DEFAULT_ROOM_VERSION);
        assert_eq!(version, "12");
    }

    #[tokio::test]
    async fn create_room_honours_a_per_user_msc4242_disable() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4242', FALSE)",
            )
            .await
            .unwrap();

        let error = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"room_version": "org.matrix.msc4242"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_UNSUPPORTED_ROOM_VERSION");

        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4242'",
            )
            .await
            .unwrap();
        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"room_version": "org.matrix.msc4242"})),
            ),
        )
        .await
        .expect("enabled create");
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    /// The upgrade gate honours the same per-user MSC4242 switch as
    /// `createRoom` and capabilities.
    #[tokio::test]
    async fn upgrade_room_honours_a_per_user_msc4242_disable() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;
        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_state_snapshot(
            &ctx.database,
            101,
            "!old:example.org",
            "$joina",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
            ],
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$joina").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4242', FALSE)",
            )
            .await
            .unwrap();

        async fn upgrade(ctx: &Ctx) -> Result<Response> {
            upgrade_room(
                ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                    Some("alice-token"),
                    Some(json!({"new_version": "org.matrix.msc4242"})),
                ),
            )
            .await
        }
        let error = upgrade(&ctx).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_UNSUPPORTED_ROOM_VERSION");

        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4242'",
            )
            .await
            .unwrap();
        upgrade(&ctx).await.expect("enabled upgrade");
    }

    /// v12 create IDs are the create event reference hash with `!`; storage
    /// omits `room_id` and the client serializer restores it (MSC4291).
    #[tokio::test]
    async fn create_room_v12_derives_the_id_and_hides_room_id_in_storage() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"room_version": "12"})),
            ),
        )
        .await
        .expect("createRoom");
        let body = body_json(response).await;
        let room_id = body["room_id"].as_str().expect("room_id").to_owned();
        assert!(!room_id.contains(':'), "{room_id}");

        let create_id = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            &room_id,
            "m.room.create",
            "",
        )
        .await
        .unwrap()
        .expect("create event");
        assert_eq!(room_id, format!("!{}", &create_id.as_str()[1..]));

        let raw = shitpost_data::repo::events::get_event_json(&ctx.database, create_id.as_str())
            .await
            .unwrap()
            .expect("stored create");
        let stored: Value = serde_json::from_str(&raw).unwrap();
        assert!(stored.get("room_id").is_none(), "{stored}");

        let wire = wire_json_for(&ctx, create_id.as_str())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wire["room_id"], json!(room_id));
    }

    /// The spec's preset table: private presets let guests join, public chats
    /// forbid guest access.
    #[tokio::test]
    async fn create_room_presets_set_guest_access_per_the_table() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        for (preset, expected) in [
            ("private_chat", "can_join"),
            ("trusted_private_chat", "can_join"),
            ("public_chat", "forbidden"),
        ] {
            let response = create_room(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/createRoom",
                    Some("alice-token"),
                    Some(json!({"preset": preset})),
                ),
            )
            .await
            .expect("createRoom");
            let room_id = body_json(response).await["room_id"]
                .as_str()
                .expect("room_id")
                .to_owned();
            let event = current_state_event(
                &ctx,
                &room_id,
                &("m.room.guest_access".to_owned(), String::new()),
            )
            .await
            .unwrap()
            .expect("guest_access event");
            assert_eq!(
                event["content"]["guest_access"],
                json!(expected),
                "{preset}"
            );
        }
    }

    /// trusted_private_chat promotes every invitee to the creator's power
    /// level: in `users` below v12, as `additional_creators` (MSC4289) from v12
    /// on, where the `users` map no longer carries creators.
    #[tokio::test]
    async fn create_room_trusted_preset_promotes_invitees() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({
                    "preset": "trusted_private_chat",
                    "invite": ["@bob:example.org"],
                    "room_version": "11",
                })),
            ),
        )
        .await
        .expect("v11 createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let pl = current_state_event(
            &ctx,
            &room_id,
            &("m.room.power_levels".to_owned(), String::new()),
        )
        .await
        .unwrap()
        .expect("power levels");
        assert_eq!(pl["content"]["users"]["@bob:example.org"], json!(100));
        let create =
            current_state_event(&ctx, &room_id, &("m.room.create".to_owned(), String::new()))
                .await
                .unwrap()
                .expect("create event");
        assert!(
            create["content"].get("additional_creators").is_none(),
            "additional_creators is v12+"
        );

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({
                    "preset": "trusted_private_chat",
                    "invite": ["@bob:example.org"],
                    "room_version": "12",
                })),
            ),
        )
        .await
        .expect("v12 createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let create =
            current_state_event(&ctx, &room_id, &("m.room.create".to_owned(), String::new()))
                .await
                .unwrap()
                .expect("create event");
        assert_eq!(
            create["content"]["additional_creators"],
            json!(["@bob:example.org"])
        );
        let pl = current_state_event(
            &ctx,
            &room_id,
            &("m.room.power_levels".to_owned(), String::new()),
        )
        .await
        .unwrap()
        .expect("power levels");
        assert!(
            pl["content"]["users"].get("@bob:example.org").is_none(),
            "v12 invitees are creators, not users entries"
        );
    }

    /// `is_direct` rides on the invite content it was requested with.
    #[tokio::test]
    async fn create_room_is_direct_marks_local_invites() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"invite": ["@bob:example.org"], "is_direct": true})),
            ),
        )
        .await
        .expect("createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let event = current_state_event(
            &ctx,
            &room_id,
            &("m.room.member".to_owned(), "@bob:example.org".to_owned()),
        )
        .await
        .unwrap()
        .expect("invite");
        assert_eq!(event["content"]["membership"], json!("invite"));
        assert_eq!(event["content"]["is_direct"], json!(true));
    }

    /// `is_direct` also lands on the `m.room.third_party_invite` content.
    #[tokio::test]
    async fn create_room_is_direct_marks_third_party_invites() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let (id_server, _seen) = spawn_stub(|method, uri, _body| {
            if method == "POST" && uri.contains("/_matrix/identity/v2/store-invite") {
                (
                    200,
                    json!({
                        "token": "tok-direct",
                        "display_name": "Bob",
                        "public_keys": [
                            {"public_key": "pkey", "validity_url": "https://id/key"}
                        ],
                    })
                    .to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({
                    "is_direct": true,
                    "invite_3pid": [{
                        "id_server": format!("http://{id_server}"),
                        "id_access_token": "secret",
                        "medium": "email",
                        "address": "bob@example.org",
                    }],
                })),
            ),
        )
        .await
        .expect("createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let event_id = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            &room_id,
            "m.room.third_party_invite",
            "tok-direct",
        )
        .await
        .unwrap()
        .expect("third party invite");
        let raw = shitpost_data::repo::events::get_event_json(&ctx.database, event_id.as_str())
            .await
            .unwrap()
            .expect("stored event");
        let stored: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(stored["content"]["is_direct"], json!(true));
    }

    /// The canonical alias is sent before `initial_state`, so a supplied
    /// `m.room.canonical_alias` wins over the request's `room_alias_name`.
    #[tokio::test]
    async fn create_room_initial_state_canonical_alias_overrides_the_alias() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({
                    "room_alias_name": "generated",
                    "initial_state": [{
                        "type": "m.room.canonical_alias",
                        "state_key": "",
                        "content": {"alias": "#supplied:example.org"},
                    }],
                })),
            ),
        )
        .await
        .expect("createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let event = current_state_event(
            &ctx,
            &room_id,
            &("m.room.canonical_alias".to_owned(), String::new()),
        )
        .await
        .unwrap()
        .expect("canonical alias");
        assert_eq!(
            event["content"]["alias"],
            json!("#supplied:example.org"),
            "initial_state must override the request alias"
        );
    }

    /// Client `creator`/`room_version` in `creation_content` are overwritten.
    #[tokio::test]
    async fn create_room_overwrites_forged_creator_and_room_version() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({
                    "creation_content": {
                        "creator": "@forged:example.org",
                        "room_version": "1",
                    },
                })),
            ),
        )
        .await
        .expect("createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let event =
            current_state_event(&ctx, &room_id, &("m.room.create".to_owned(), String::new()))
                .await
                .unwrap()
                .expect("create event");
        assert_eq!(event["content"]["creator"], json!("@alice:example.org"));
        assert_eq!(
            event["content"]["room_version"],
            json!(crate::discovery::DEFAULT_ROOM_VERSION)
        );
    }

    /// `room_alias_name` must be a valid, non-empty alias local part that fits
    /// in 255 bytes; anything else is a 400 `M_INVALID_PARAM`.
    #[tokio::test]
    async fn create_room_rejects_invalid_alias_names() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        // # + 250 + : + example.org (11) = 262 bytes.
        let long = "a".repeat(250);
        for name in ["", "has:colon", long.as_str()] {
            let error = create_room(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/createRoom",
                    Some("alice-token"),
                    Some(json!({"room_alias_name": name})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST, "{name}");
            assert_eq!(errcode_of(&error), "M_INVALID_PARAM", "{name}");
        }
    }

    /// A taken alias is a 400 `M_ROOM_IN_USE`.
    #[tokio::test]
    async fn create_room_alias_collision_is_room_in_use() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"room_alias_name": "taken"})),
            ),
        )
        .await
        .expect("first createRoom");
        let error = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"room_alias_name": "taken"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_ROOM_IN_USE");
    }

    /// `initial_state` entries without `type` or `content` are a 400
    /// `M_INVALID_ROOM_STATE`.
    #[tokio::test]
    async fn create_room_initial_state_missing_keys_is_invalid_room_state() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        for broken in [
            json!({"state_key": "", "content": {}}),
            json!({"type": "m.room.topic", "state_key": ""}),
        ] {
            let error = create_room(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/createRoom",
                    Some("alice-token"),
                    Some(json!({"initial_state": [broken]})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
            assert_eq!(errcode_of(&error), "M_INVALID_ROOM_STATE");
        }
    }

    /// v12 keeps the tombstone power above an overridden `state_default` and
    /// strips the creator from an overridden `users` map.
    #[tokio::test]
    async fn create_room_v12_power_levels_protect_the_tombstone() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({
                    "room_version": "12",
                    "power_level_content_override": {
                        "state_default": 200,
                        "users": {"@alice:example.org": 100},
                    },
                })),
            ),
        )
        .await
        .expect("createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let pl = current_state_event(
            &ctx,
            &room_id,
            &("m.room.power_levels".to_owned(), String::new()),
        )
        .await
        .unwrap()
        .expect("power levels");
        assert_eq!(
            pl["content"]["events"]["m.room.tombstone"],
            json!(201),
            "tombstone must outrank the overridden state_default"
        );
        assert!(
            pl["content"]["users"].get("@alice:example.org").is_none(),
            "the v12 creator cannot be in users"
        );
    }

    /// A createRoom alias is reserved in the cluster directory.
    #[tokio::test]
    async fn create_room_reserves_the_alias_through_the_cluster() {
        let db = test_db().await;
        let ctx = federated_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"room_alias_name": "reserved"})),
            ),
        )
        .await
        .expect("createRoom");
        let room_id = body_json(response).await["room_id"]
            .as_str()
            .expect("room_id")
            .to_owned();
        let cluster = ctx.cluster.as_ref().expect("cluster");
        assert_eq!(
            cluster
                .resolve_alias("#reserved:example.org")
                .await
                .unwrap(),
            Some(room_id)
        );
    }

    /// A refused cluster reservation undoes the local association.
    #[tokio::test]
    async fn create_room_releases_a_refused_cluster_reservation() {
        let db = test_db().await;
        let ctx = federated_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        let cluster = ctx.cluster.as_ref().expect("cluster");
        cluster
            .reserve_alias("#reserved:example.org", "!other:example.org")
            .await
            .unwrap();

        let error = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"room_alias_name": "reserved"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_ROOM_IN_USE");
        assert!(
            shitpost_data::repo::rooms::get_association_from_room_alias(
                &ctx.database,
                "#reserved:example.org"
            )
            .await
            .unwrap()
            .is_none(),
            "local association must be released"
        );
        assert_eq!(
            cluster
                .resolve_alias("#reserved:example.org")
                .await
                .unwrap(),
            Some("!other:example.org".to_owned())
        );
    }

    /// An upgrade re-points every alias at the replacement (canonical alias
    /// first) and releases the old room's associations.
    #[tokio::test]
    async fn upgrade_room_moves_aliases_to_the_replacement() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;

        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_event(
            &ctx.database,
            "$canon",
            "!old:example.org",
            "@alice:example.org",
            "m.room.canonical_alias",
            Some(""),
            json!({"alias": "#canon:example.org"}),
            103,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_state_snapshot(
            &ctx.database,
            101,
            "!old:example.org",
            "$canon",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.canonical_alias", "", "$canon"),
            ],
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$canon").await;
        for alias in ["#canon:example.org", "#other:example.org"] {
            shitpost_data::repo::rooms::create_room_alias_association(
                &ctx.database,
                alias,
                "!old:example.org",
                "@alice:example.org",
            )
            .await
            .unwrap();
        }

        let response = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({"new_version": "11"})),
            ),
        )
        .await
        .expect("upgrade");
        let new_room_id = body_json(response).await["replacement_room"]
            .as_str()
            .expect("replacement_room")
            .to_owned();

        for alias in ["#canon:example.org", "#other:example.org"] {
            let mapping =
                shitpost_data::repo::rooms::get_association_from_room_alias(&ctx.database, alias)
                    .await
                    .unwrap()
                    .expect("alias mapping");
            assert_eq!(mapping.room_id, new_room_id, "{alias}");
        }
        assert!(
            shitpost_data::repo::rooms::get_aliases_for_room(&ctx.database, "!old:example.org")
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// `upgradeRoom` sends the tombstone first and points the replacement's
    /// `predecessor.event_id` at it (Synapse `handlers/room.py:upgrade_room` ->
    /// `_calculate_upgraded_room_creation_content`).
    #[tokio::test]
    async fn upgrade_room_predecessor_carries_tombstone_event_id() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;

        // Stream orderings and state group ids sit above the persist
        // allocator (it hands out 1, 2, … from the sequence rows).
        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_event(
            &ctx.database,
            "$name",
            "!old:example.org",
            "@alice:example.org",
            "m.room.name",
            Some(""),
            json!({"name": "Old"}),
            103,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_state_snapshot(
            &ctx.database,
            101,
            "!old:example.org",
            "$name",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.name", "", "$name"),
            ],
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$name").await;

        let response = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({"new_version": "11"})),
            ),
        )
        .await
        .expect("upgrade");
        let body = body_json(response).await;
        let new_room_id = body["replacement_room"]
            .as_str()
            .expect("replacement_room")
            .to_owned();
        assert_ne!(new_room_id, "!old:example.org");

        // The tombstone in the old room.
        let tombstone_id: Option<String> = {
            let row = ctx
                .database
                .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                    ctx.database.get_database_backend(),
                    "SELECT event_id FROM events \
                     WHERE room_id = '!old:example.org' AND type = 'm.room.tombstone'",
                ))
                .await
                .unwrap();
            row.map(|row| row.try_get("", "event_id").unwrap())
        };
        let tombstone_id = tombstone_id.expect("tombstone persisted");

        // The replacement's m.room.create must carry it as predecessor.event_id.
        let create_body: Value = {
            let row = ctx
                .database
                .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                    ctx.database.get_database_backend(),
                    format!(
                        "SELECT json FROM event_json WHERE event_id IN (
                             SELECT event_id FROM events
                             WHERE room_id = '{new_room_id}' AND type = 'm.room.create')"
                    ),
                ))
                .await
                .unwrap();
            let raw: String = row.expect("create event row").try_get("", "json").unwrap();
            serde_json::from_str(&raw).unwrap()
        };
        let predecessor = &create_body["content"]["predecessor"];
        assert_eq!(predecessor["room_id"], json!("!old:example.org"));
        assert_eq!(
            predecessor["event_id"],
            json!(tombstone_id),
            "predecessor.event_id must be the tombstone, not null"
        );
    }

    /// v12 upgrade: the replacement ID is its create hash, the stored create
    /// omits `room_id`, predecessor.event_id is omitted (MSC4291) and creators
    /// are stripped from the copied power levels.
    #[tokio::test]
    async fn upgrade_room_v12_uses_hash_id_and_omits_predecessor_event_id() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;
        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_event(
            &ctx.database,
            "$pl",
            "!old:example.org",
            "@alice:example.org",
            "m.room.power_levels",
            Some(""),
            json!({"users": {"@alice:example.org": 100}, "events_default": 0}),
            103,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_state_snapshot(
            &ctx.database,
            101,
            "!old:example.org",
            "$pl",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.power_levels", "", "$pl"),
            ],
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$pl").await;

        let response = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({"new_version": "12"})),
            ),
        )
        .await
        .expect("upgrade");
        let body = body_json(response).await;
        let new_room_id = body["replacement_room"]
            .as_str()
            .expect("replacement_room")
            .to_owned();
        assert!(!new_room_id.contains(':'), "{new_room_id}");

        let row = ctx
            .database
            .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                ctx.database.get_database_backend(),
                format!(
                    "SELECT event_id, json FROM event_json WHERE event_id IN (
                         SELECT event_id FROM events
                         WHERE room_id = '{new_room_id}' AND type = 'm.room.create')"
                ),
            ))
            .await
            .unwrap()
            .expect("create event row");
        let create_id: String = row.try_get("", "event_id").unwrap();
        let create: Value =
            serde_json::from_str(row.try_get::<String>("", "json").unwrap().as_str()).unwrap();
        assert_eq!(new_room_id, format!("!{}", &create_id[1..]));
        assert!(create.get("room_id").is_none(), "{create}");
        assert_eq!(
            create["content"]["predecessor"]["room_id"],
            json!("!old:example.org")
        );
        assert!(create["content"]["predecessor"].get("event_id").is_none());

        let pl: Value = {
            let row = ctx
                .database
                .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                    ctx.database.get_database_backend(),
                    format!(
                        "SELECT json FROM event_json WHERE event_id IN (
                             SELECT event_id FROM events
                             WHERE room_id = '{new_room_id}' AND type = 'm.room.power_levels')"
                    ),
                ))
                .await
                .unwrap()
                .expect("power levels row");
            serde_json::from_str(row.try_get::<String>("", "json").unwrap().as_str()).unwrap()
        };
        assert!(pl["content"]["users"].get("@alice:example.org").is_none());
    }

    /// Synapse `_calculate_upgraded_room_creation_content` (room.py:530-558)
    /// carries `m.federate: false` and `room_type` over from the old create,
    /// and writes `additional_creators` only when the new room version enables
    /// MSC4289 creator power (v12+, `rust/src/room_versions.rs`).
    #[tokio::test]
    async fn upgrade_room_creation_content_matches_synapse() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;

        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({
                "creator": "@alice:example.org",
                "room_version": "11",
                "m.federate": false,
                "room_type": "m.space",
            }),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_state_snapshot(
            &ctx.database,
            101,
            "!old:example.org",
            "$joina",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
            ],
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$joina").await;

        // v11: copies land, `additional_creators` does not (no MSC4289).
        let response = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({
                    "new_version": "11",
                    "additional_creators": ["@bob:example.org"],
                })),
            ),
        )
        .await
        .expect("upgrade to 11");
        let body = body_json(response).await;
        let v11_room = body["replacement_room"].as_str().expect("room").to_owned();
        let create = replacement_create_content(&ctx, &v11_room).await;
        assert_eq!(
            create["m.federate"],
            json!(false),
            "m.federate not carried over"
        );
        assert_eq!(
            create["room_type"],
            json!("m.space"),
            "room_type not carried over"
        );
        assert!(
            create.get("additional_creators").is_none(),
            "additional_creators written for v11 (MSC4289 is v12+)"
        );
    }

    /// `additional_creators` is written only for room versions with MSC4289
    /// creator power (v12+). Pure: a real v12 upgrade would need MSC4291
    /// create events (no `room_id` field, `ruma-state-res`'s
    /// `room_create_event_id_as_room_id` rule), which this port does not build.
    #[tokio::test]
    async fn upgraded_creation_content_gates_additional_creators_on_v12() {
        let old_create = json!({"creator": "@alice:example.org", "room_version": "11"});
        let predecessor = json!({"room_id": "!old:example.org", "event_id": "$tombstone"});
        let creators = vec!["@bob:example.org".to_owned()];

        let v11 = upgraded_room_creation_content(&old_create, "11", &predecessor, &creators)
            .expect("v11 content");
        assert!(
            v11.get("additional_creators").is_none(),
            "additional_creators written for v11 (MSC4289 is v12+)"
        );

        let v12 = upgraded_room_creation_content(&old_create, "12", &predecessor, &creators)
            .expect("v12 content");
        assert_eq!(
            v12["additional_creators"],
            json!(["@bob:example.org"]),
            "additional_creators missing for v12"
        );
    }

    /// Synapse `handlers/room.py:551` tests the old create's `m.federate`
    /// with Python truthiness: only falsy values (`false`, `0`, `""`, `[]`,
    /// `{}`, `null`) carry over as `false`; truthy non-bools (`1`, `"false"`,
    /// `[1]`) leave the replacement federatable.
    #[tokio::test]
    async fn upgraded_creation_content_m_federate_uses_python_truthiness() {
        let predecessor = json!({"room_id": "!old:example.org", "event_id": "$tombstone"});
        let creators: Vec<String> = vec![];

        for falsy in [
            json!(false),
            json!(0),
            json!(0.0),
            json!(""),
            json!([]),
            json!({}),
            json!(null),
        ] {
            let old_create = json!({ "m.federate": falsy });
            let content =
                upgraded_room_creation_content(&old_create, "11", &predecessor, &creators)
                    .expect("content");
            assert_eq!(
                content["m.federate"],
                json!(false),
                "falsy {falsy:?} must carry over as false"
            );
        }

        for truthy in [
            json!(true),
            json!(1),
            json!("false"),
            json!([1]),
            json!({"a": 1}),
        ] {
            let old_create = json!({ "m.federate": truthy });
            let content =
                upgraded_room_creation_content(&old_create, "11", &predecessor, &creators)
                    .expect("content");
            assert!(
                content.get("m.federate").is_none(),
                "truthy {truthy:?} must leave the replacement federatable"
            );
        }
    }

    /// A room that already carries a tombstone cannot be upgraded again.
    #[tokio::test]
    async fn upgrade_room_already_tombstoned_is_400() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;
        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_event(
            &ctx.database,
            "$tombstone",
            "!old:example.org",
            "@alice:example.org",
            "m.room.tombstone",
            Some(""),
            json!({"replacement_room": "!new:example.org"}),
            103,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_state_snapshot(
            &ctx.database,
            102,
            "!old:example.org",
            "$tombstone",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.tombstone", "", "$tombstone"),
            ],
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$tombstone").await;

        let error = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({"new_version": "11"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
    }

    /// The per-user MSC4242 switch gates `upgradeRoom` exactly as
    /// `getCapabilities` advertises it.
    #[tokio::test]
    async fn upgrade_room_msc4242_switch_matches_capabilities() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;
        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_state_snapshot(
            &ctx.database,
            101,
            "!old:example.org",
            "$joina",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
            ],
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$joina").await;

        let advertised = |body: &Value| {
            body["capabilities"]["m.room_versions"]["available"]
                .get("org.matrix.msc4242")
                .is_some()
        };
        let capabilities = || {
            crate::discovery::get_capabilities(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/capabilities",
                    Some("alice-token"),
                    None,
                ),
            )
        };

        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4242', FALSE)",
            )
            .await
            .unwrap();
        assert!(!advertised(
            &body_json(capabilities().await.expect("capabilities")).await
        ));
        let error = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({"new_version": "org.matrix.msc4242"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode_of(&error), "M_UNSUPPORTED_ROOM_VERSION");

        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4242'",
            )
            .await
            .unwrap();
        assert!(advertised(
            &body_json(capabilities().await.expect("capabilities")).await
        ));
        let response = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({"new_version": "org.matrix.msc4242"})),
            ),
        )
        .await
        .expect("upgrade to msc4242");
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    /// The replacement room's `m.room.create` content, by room id.
    async fn replacement_create_content(ctx: &Ctx, room_id: &str) -> Value {
        let row = ctx
            .database
            .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                ctx.database.get_database_backend(),
                format!(
                    "SELECT json FROM event_json WHERE event_id IN (
                         SELECT event_id FROM events
                         WHERE room_id = '{room_id}' AND type = 'm.room.create')"
                ),
            ))
            .await
            .unwrap();
        let raw: String = row.expect("create event row").try_get("", "json").unwrap();
        let body: Value = serde_json::from_str(&raw).unwrap();
        body["content"].clone()
    }

    /// `createRoom.invite_3pid` runs the identity server `store-invite` and
    /// leaves one `m.room.third_party_invite` state event per 3PID.
    #[tokio::test]
    async fn create_room_stores_third_party_invites() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let (id_server, seen) = spawn_stub(|method, uri, _body| {
            if method == "POST" && uri.contains("/_matrix/identity/v2/store-invite") {
                (
                    200,
                    json!({
                        "token": "tok123",
                        "display_name": "Bob",
                        "public_keys": [
                            {"public_key": "pkey", "key_validity_url": "https://id/key"}
                        ],
                    })
                    .to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({
                    "invite_3pid": [{
                        "id_server": format!("http://{id_server}"),
                        "id_access_token": "secret",
                        "medium": "email",
                        "address": "bob@example.org",
                    }],
                })),
            ),
        )
        .await
        .expect("createRoom");
        let body = body_json(response).await;
        let room_id = body["room_id"].as_str().expect("room_id").to_owned();

        let calls = seen.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "{calls:?}");
        let posted: Value = serde_json::from_str(&calls[0].2).unwrap();
        assert_eq!(posted["address"], json!("bob@example.org"));
        assert_eq!(posted["room_id"], json!(room_id));

        let event_id = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            &room_id,
            "m.room.third_party_invite",
            "tok123",
        )
        .await
        .unwrap()
        .expect("third party invite state event");
        let raw = shitpost_data::repo::events::get_event_json(&ctx.database, event_id.as_str())
            .await
            .unwrap()
            .expect("stored event");
        let stored: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(stored["content"]["display_name"], json!("Bob"));
        assert_eq!(stored["content"]["public_key"], json!("pkey"));
        assert_eq!(
            stored["content"]["public_keys"].as_array().unwrap().len(),
            1
        );
    }

    /// A remote invitee in a `createRoom` body is invited over the signed
    /// federation `/invite/v2` handshake, and the event the resident returns
    /// (signature included) is what is persisted.
    #[tokio::test]
    async fn create_room_remote_invite_posts_signed_federation_invite() {
        let db = test_db().await;
        let ctx = federated_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;

        let (remote, seen) = spawn_stub(|method, uri, body| {
            if method == "POST" && uri.contains("/_matrix/federation/v2/invite/") {
                let value: Value = serde_json::from_str(body).unwrap();
                let mut event = value["event"].clone();
                event["signatures"] = json!({"remote": {"ed25519:test": "c2ln"}});
                (200, json!({"event": event}).to_string())
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;
        let invitee = format!("@bob:{remote}");

        let response = create_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some("alice-token"),
                Some(json!({"invite": [invitee]})),
            ),
        )
        .await
        .expect("createRoom");
        let body = body_json(response).await;
        let room_id = body["room_id"].as_str().expect("room_id").to_owned();

        let calls = seen.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(
            calls[0].1.contains("/_matrix/federation/v2/invite/"),
            "{calls:?}"
        );
        let posted: Value = serde_json::from_str(&calls[0].2).unwrap();
        assert_eq!(posted["event"]["content"]["membership"], json!("invite"));
        assert_eq!(posted["event"]["state_key"], json!(invitee));
        let stripped = posted["invite_room_state"].as_array().expect("state strip");
        assert!(
            stripped
                .iter()
                .any(|event| event["type"] == json!("m.room.create")),
            "{stripped:?}"
        );

        let event_id = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            &room_id,
            "m.room.member",
            &invitee,
        )
        .await
        .unwrap()
        .expect("invite state event");
        let raw = shitpost_data::repo::events::get_event_json(&ctx.database, event_id.as_str())
            .await
            .unwrap()
            .expect("stored invite");
        let stored: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(stored["content"]["membership"], json!("invite"));
        assert_eq!(
            stored["signatures"]["remote"]["ed25519:test"],
            json!("c2ln")
        );
    }

    /// An upgrade moves a remote joined member into the replacement with a
    /// federation invite instead of dropping them.
    #[tokio::test]
    async fn upgrade_room_invites_remote_members_over_federation() {
        let db = test_db().await;
        let ctx = federated_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "11",
        )
        .await;

        let (remote, seen) = spawn_stub(|method, uri, body| {
            if method == "POST" && uri.contains("/_matrix/federation/v2/invite/") {
                let value: Value = serde_json::from_str(body).unwrap();
                let mut event = value["event"].clone();
                event["signatures"] = json!({"remote": {"ed25519:test": "c2ln"}});
                (200, json!({"event": event}).to_string())
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;
        let bob = format!("@bob:{remote}");

        seed_event(
            &ctx.database,
            "$create",
            "!old:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            101,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joina",
            "!old:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            102,
        )
        .await;
        seed_event(
            &ctx.database,
            "$pl",
            "!old:example.org",
            "@alice:example.org",
            "m.room.power_levels",
            Some(""),
            json!({"users": {"@alice:example.org": 100}, "tombstone": 100}),
            103,
        )
        .await;
        seed_event(
            &ctx.database,
            "$joinb",
            "!old:example.org",
            &bob,
            "m.room.member",
            Some(&bob),
            json!({"membership": "join"}),
            104,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            "@alice:example.org",
            "$joina",
            "join",
            102,
        )
        .await;
        seed_membership(
            &ctx.database,
            "!old:example.org",
            &bob,
            "$joinb",
            "join",
            104,
        )
        .await;
        seed_extremity(&ctx.database, "!old:example.org", "$joinb").await;
        seed_state_snapshot(
            &ctx.database,
            102,
            "!old:example.org",
            "$joinb",
            &[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$joina"),
                ("m.room.power_levels", "", "$pl"),
                ("m.room.member", &bob, "$joinb"),
            ],
        )
        .await;

        let response = upgrade_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!old:example.org/upgrade",
                Some("alice-token"),
                Some(json!({"new_version": "11"})),
            ),
        )
        .await
        .expect("upgradeRoom");
        let body = body_json(response).await;
        let new_room = body["replacement_room"].as_str().expect("replacement_room");

        let calls = seen.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "{calls:?}");
        let posted: Value = serde_json::from_str(&calls[0].2).unwrap();
        assert_eq!(posted["event"]["state_key"], json!(bob));

        let invite_id = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            new_room,
            "m.room.member",
            &bob,
        )
        .await
        .unwrap()
        .expect("replacement invite");
        let raw = shitpost_data::repo::events::get_event_json(&ctx.database, invite_id.as_str())
            .await
            .unwrap()
            .expect("stored invite");
        let stored: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(stored["content"]["membership"], json!("invite"));
        assert_eq!(
            stored["signatures"]["remote"]["ed25519:test"],
            json!("c2ln")
        );
    }

    /// An unauthenticated caller gets a world-readable local summary, without
    /// the authenticated-only `membership` field.
    #[tokio::test]
    async fn get_room_summary_allows_anonymous_world_readable() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "11",
        )
        .await;
        seed_stats(&ctx.database, "!room:example.org", Some("Open")).await;
        seed_event(
            &ctx.database,
            "$create",
            "!room:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            1,
        )
        .await;
        seed_event(
            &ctx.database,
            "$history",
            "!room:example.org",
            "@alice:example.org",
            "m.room.history_visibility",
            Some(""),
            json!({"history_visibility": "world_readable"}),
            2,
        )
        .await;
        seed_event(
            &ctx.database,
            "$name",
            "!room:example.org",
            "@alice:example.org",
            "m.room.name",
            Some(""),
            json!({"name": "Open"}),
            3,
        )
        .await;

        let response = get_room_summary(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/room_summary/!room:example.org",
                None,
                None,
            ),
        )
        .await
        .expect("anonymous summary");
        let body = body_json(response).await;
        assert_eq!(body["name"], json!("Open"));
        assert_eq!(body["world_readable"], json!(true));
        assert!(body.get("membership").is_none(), "{body}");
    }

    /// An invite-only, non-world-readable local room stays hidden from an
    /// anonymous caller.
    #[tokio::test]
    async fn get_room_summary_refuses_anonymous_private_room() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice-token").await;
        seed_room(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            "11",
        )
        .await;
        seed_event(
            &ctx.database,
            "$create",
            "!room:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            1,
        )
        .await;
        seed_event(
            &ctx.database,
            "$rules",
            "!room:example.org",
            "@alice:example.org",
            "m.room.join_rules",
            Some(""),
            json!({"join_rule": "invite"}),
            2,
        )
        .await;

        let error = get_room_summary(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v1/room_summary/!room:example.org",
                None,
                None,
            ),
        )
        .await
        .expect_err("private summary");
        assert_eq!(errcode_of(&error), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn one_room_event_includes_unredacted_content_only_when_requested() {
        let db = test_db().await;
        let mut ctx = test_ctx(db.clone()).await;
        ctx.config.msc2815_enabled = true;
        seed_user(&db, "@alice:example.org", "alice-token").await;
        shitpost_data::repo::accounts::set_server_admin(&db, "@alice:example.org", true)
            .await
            .unwrap();
        seed_room(&db, "!room:example.org", "@alice:example.org", "10").await;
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
        seed_event(
            &db,
            "$message",
            "!room:example.org",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "before redaction"}),
            2,
        )
        .await;
        seed_state_snapshot(
            &db,
            1,
            "!room:example.org",
            "$message",
            &[("m.room.member", "@alice:example.org", "$join")],
        )
        .await;

        let body = shitpost_data::repo::events::get_event_json(&db, "$message")
            .await
            .unwrap()
            .unwrap();
        let mut value: Value = serde_json::from_str(&body).unwrap();
        value["unsigned"] = json!({
            "redacted_because": {
                "type": "m.room.redaction",
                "content": {"reason": "moderation"},
                "redacts": "$message",
                "event_id": "$redaction",
                "room_id": "!room:example.org",
                "origin_server_ts": 2000,
                "sender": "@alice:example.org",
            }
        });
        db.execute_unprepared(&format!(
            "UPDATE event_json SET json = '{}' WHERE event_id = '$message'",
            value.to_string().replace('\'', "''")
        ))
        .await
        .unwrap();

        for (suffix, expected_body) in [
            ("", None),
            ("&include_unredacted_content=false", None),
            ("&include_unredacted_content=true", Some("before redaction")),
        ] {
            let response = get_one_room_event(
                &ctx,
                request(
                    http::Method::GET,
                    &format!(
                        "/_matrix/client/v3/rooms/!room:example.org/event/$message?x=1{suffix}"
                    ),
                    Some("alice-token"),
                    None,
                ),
            )
            .await
            .unwrap();
            let body = body_json(response).await;
            assert_eq!(body["event_id"], "$message");
            assert_eq!(
                body["content"].get("body").and_then(Value::as_str),
                expected_body,
                "query suffix {suffix}"
            );
        }
    }

    /// An unknown room is summarized from its server over the federation
    /// hierarchy endpoint, honouring `via`.
    #[tokio::test]
    async fn get_room_summary_fetches_unknown_room_via_federation() {
        let db = test_db().await;
        let ctx = federated_ctx(db).await;
        let (remote, seen) = spawn_stub(|method, uri, _body| {
            if method == "GET" && uri.contains("/_matrix/federation/v1/hierarchy/") {
                (
                    200,
                    json!({
                        "room": {
                            "room_id": "!remote:example.net",
                            "name": "Remote",
                            "num_joined_members": 3,
                            "world_readable": true,
                            "join_rule": "public",
                        },
                        "children_state": [],
                    })
                    .to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;
        let room_id = format!("!remote:{remote}");

        let response = get_room_summary(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v1/room_summary/{room_id}?via={remote}"),
                None,
                None,
            ),
        )
        .await
        .expect("remote summary");
        let body = body_json(response).await;
        assert_eq!(body["room_id"], json!(room_id));
        assert_eq!(body["name"], json!("Remote"));
        assert_eq!(body["num_joined_members"], json!(3));
        assert!(body.get("membership").is_none(), "{body}");
        let calls = seen.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].1.contains("/_matrix/federation/v1/hierarchy/"));
    }

    /// A known room whose local state does not grant access still gets the
    /// remote fallback; federation is not only for a missing `rooms` row.
    #[tokio::test]
    async fn get_room_summary_falls_back_when_known_room_is_not_locally_accessible() {
        let db = test_db().await;
        let ctx = federated_ctx(db.clone()).await;
        let (remote, seen) = spawn_stub(|method, uri, _body| {
            if method == "GET" && uri.contains("/_matrix/federation/v1/hierarchy/") {
                (
                    200,
                    json!({
                        "room": {
                            "room_id": "!known:remote.invalid",
                            "name": "Restricted remotely",
                            "num_joined_members": 4,
                            "world_readable": false,
                            "join_rule": "restricted",
                            "allowed_room_ids": ["!members:example.org"]
                        }
                    })
                    .to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;
        let room_id = format!("!known:{remote}");
        seed_room(&db, &room_id, "@alice:example.org", "11").await;
        seed_event(
            &db,
            "$known-create",
            &room_id,
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            1,
        )
        .await;
        seed_event(
            &db,
            "$known-rules",
            &room_id,
            "@alice:example.org",
            "m.room.join_rules",
            Some(""),
            json!({
                "join_rule": "restricted",
                "allow": [{
                    "type": "m.room_membership",
                    "room_id": "!members:example.org"
                }]
            }),
            2,
        )
        .await;

        let response = get_room_summary(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v1/room_summary/{room_id}?via={remote}"),
                None,
                None,
            ),
        )
        .await
        .expect("known remote summary");
        let body = body_json(response).await;
        assert_eq!(body["room_id"], json!(room_id));
        assert_eq!(body["name"], json!("Restricted remotely"));
        assert_eq!(body["allowed_room_ids"], json!(["!members:example.org"]));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// An unknown remote alias is resolved through the federation directory.
    /// The directory answer names other servers, which the summary fetch must
    /// use instead of the alias's own server.
    #[tokio::test]
    async fn get_room_summary_resolves_unknown_alias_through_directory() {
        let db = test_db().await;
        let ctx = federated_ctx(db).await;

        // The room's server: serves only the hierarchy summary. Its name is
        // only known after the listener binds, so the responder reads it from
        // a cell.
        let room_name: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let room_cell = room_name.clone();
        let (room_server, room_seen) = spawn_stub(move |method, uri, _body| {
            let name = room_cell.lock().unwrap().clone();
            if method == "GET" && uri.contains("/_matrix/federation/v1/hierarchy/") {
                (
                    200,
                    json!({
                        "room": {
                            "room_id": format!("!remote:{name}"),
                            "name": "Aliased",
                            "world_readable": true,
                            "join_rule": "public",
                        },
                        "children_state": [],
                    })
                    .to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;
        *room_name.lock().unwrap() = room_server.clone();

        // The alias's server: resolves the alias to the other server.
        let alias_room = room_server.clone();
        let (alias_server, alias_seen) = spawn_stub(move |method, uri, _body| {
            if method == "GET" && uri.contains("/_matrix/federation/v1/query/directory") {
                (
                    200,
                    json!({"room_id": format!("!remote:{alias_room}"), "servers": [alias_room]})
                        .to_string(),
                )
            } else {
                (404, json!({"errcode": "M_NOT_FOUND"}).to_string())
            }
        })
        .await;

        let response = get_room_summary(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v1/room_summary/%23space:{alias_server}"),
                None,
                None,
            ),
        )
        .await
        .expect("alias summary");
        let body = body_json(response).await;
        assert_eq!(body["name"], json!("Aliased"));
        assert_eq!(body["room_id"], json!(format!("!remote:{room_server}")));

        let alias_calls = alias_seen.lock().unwrap().clone();
        assert_eq!(alias_calls.len(), 1, "{alias_calls:?}");
        assert!(
            alias_calls[0].1.contains("/query/directory"),
            "{alias_calls:?}"
        );
        let room_calls = room_seen.lock().unwrap().clone();
        assert_eq!(room_calls.len(), 1, "{room_calls:?}");
        assert!(
            room_calls[0]
                .1
                .contains("/_matrix/federation/v1/hierarchy/"),
            "{room_calls:?}"
        );
    }
}
