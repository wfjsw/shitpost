//! `directory` service group. One function per operationId.
//!
//! Synapse cuts ported here:
//! * `rest/client/directory.py` (`ClientDirectoryServer`,
//!   `ClientDirectoryListServer`) + `handlers/directory.py`
//!   (`DirectoryHandler`) — alias CRUD and room-directory visibility.
//! * `rest/client/room.py` (`PublicRoomListRestServlet`, `RoomAliasListServlet`,
//!   `SearchRestServlet`, `RoomHierarchyRestServlet`) +
//!   `handlers/room_list.py` (`RoomListHandler`) +
//!   `handlers/room_summary.py` (`RoomSummaryHandler.get_room_hierarchy`) +
//!   `handlers/search.py` (`SearchHandler`).
//! * `rest/client/user_directory.py` (`UserDirectorySearchRestServlet`) +
//!   `handlers/user_directory.py` (`UserDirectoryHandler.search_users`).
//!
//! Federation is implemented for the remote arms the CS API needs: remote
//! alias lookup, remote `/publicRooms` lists, and remote space-hierarchy
//! expansion over signed federation. Everything is a pure function of
//! `(Ctx, request)` over the repo layer — no process-local cache, no
//! linearizer, no ambient "current user".

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::client::alias::{create_alias, delete_alias, get_alias};
use ruma::api::client::directory::{
    get_public_rooms, get_public_rooms_filtered, get_room_visibility, set_room_visibility,
};
use ruma::api::client::room::aliases as room_aliases_api;
use ruma::api::client::search::search_events;
use ruma::api::client::space::{SpaceHierarchyRoomsChunk, get_hierarchy};
use ruma::api::client::user_directory::search_users;
use ruma::api::error::{Error as RumaError, ErrorBody, ErrorKind, UnknownTokenErrorData};
use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use ruma::directory::{
    Filter as PublicRoomsRumaFilter, PublicRoomsChunk, PublicRoomsChunkInit, RoomNetwork,
    RoomTypeFilter,
};
use ruma::events::room::member::MembershipState;
use ruma::events::space::child::HierarchySpaceChildEvent;
use ruma::room::{JoinRuleKind, JoinRuleSummary, RestrictedSummary, RoomSummary, RoomType};
use ruma::serde::Raw;
use ruma::{
    OwnedRoomAliasId, OwnedRoomId, OwnedServerName, OwnedUserId, RoomAliasId, RoomId, UserId,
};
use serde_json::{Map, Value as JsonValue, json};
use shitpost_cluster::federation::{FederationVerifier, VerifyError};
use shitpost_cluster::signer::FederationSigner;
use shitpost_core::types::StoredEvent;
use shitpost_core::{ApiError, Result, Session};
use shitpost_data::repo::{
    accounts, appservice, auth as auth_repo, directory as directory_repo, events as events_repo,
    rooms as rooms_repo, state as state_repo,
};
use shitpost_data::sea_orm::DbErr;

use crate::Ctx;

// ---------------------------------------------------------------------------
// Constants (Synapse `api/constants.py`, `handlers/room_list.py`,
// `handlers/room_summary.py`)
// ---------------------------------------------------------------------------

/// Synapse `MAX_ALIAS_LENGTH`.
const MAX_ALIAS_LENGTH: usize = 255;

/// Synapse `RoomListHandler.MAX_PUBLIC_ROOMS_IN_RESPONSE`.
const MAX_PUBLIC_ROOMS_IN_RESPONSE: u32 = 100;

/// Synapse `RoomSummaryHandler.MAX_ROOMS` — hierarchy rooms per response.
const MAX_ROOMS_PER_RESPONSE: usize = 50;

/// Synapse `RoomSummaryHandler._PAGINATION_SESSION_TYPE`.
const HIERARCHY_SESSION_TYPE: &str = "room_hierarchy_pagination";

/// Synapse `_PAGINATION_SESSION_VALIDITY_PERIOD_MS`.
const HIERARCHY_SESSION_VALIDITY_MS: i64 = 5 * 60 * 1000;

/// A `(type, state_key) -> content` view of a room's current state.
type StateContents = BTreeMap<(String, String), JsonValue>;

// ---------------------------------------------------------------------------
// Request plumbing
// ---------------------------------------------------------------------------

/// Database failures are server faults, not client mistakes.
fn db(error: DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// Synapse `util/ratelimit.py`'s leaky bucket, in Redis (stateless contract).
/// `429 M_LIMIT_EXCEEDED` with `retry_after_ms` when the bucket is full.
async fn rate_limit(ctx: &Ctx, key: &str, burst_count: u32, rate_hz: f64) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(
            key,
            shitpost_ephemeral::RateLimit {
                burst_count,
                rate_hz,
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
    Ok(())
}

/// `400` with Synapse's default `SynapseError` errcode (`M_UNKNOWN`).
fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, ErrorKind::Unknown, message)
}

/// `502` for a federation round trip that never produced an answer Synapse
/// could use.
fn bad_gateway(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, ErrorKind::Unknown, message)
}

/// Percent-encode one value for a federation query string (RFC 3986
/// unreserved characters stay literal; everything else is `%XX`).
pub(crate) fn encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// The signed federation transport, built around the cluster's placement
/// directory exactly as the outbox and room migration do. A standalone
/// process has no placement directory; discovery then falls back to the
/// server name itself, so an empty in-memory directory is enough.
fn federation_client(ctx: &Ctx) -> Result<(FederationVerifier, &dyn FederationSigner)> {
    let signer = ctx
        .signer
        .as_deref()
        .ok_or_else(|| ApiError::internal_error("no federation signer"))?;
    let (directory, allowlist, insecure): (Arc<dyn shitpost_cluster::Directory>, _, _) =
        match ctx.cluster.as_ref() {
            Some(cluster) => (
                cluster.directory().clone(),
                cluster.config().federation_allowlist.clone(),
                cluster.config().federation_insecure,
            ),
            None => (
                Arc::new(shitpost_cluster::MemoryDirectory::default()),
                ctx.config.cluster.federation_allowlist.clone(),
                ctx.config.cluster.federation_insecure,
            ),
        };
    let verifier = FederationVerifier::new(
        ctx.http.clone(),
        directory,
        ctx.config.server_name.to_string(),
        allowlist,
        insecure,
    );
    Ok((verifier, signer))
}

/// One signed federation GET. `uri` is the full path plus query.
pub(crate) async fn federation_get(
    ctx: &Ctx,
    destination: &str,
    uri: &str,
) -> Result<(u16, Vec<u8>)> {
    let (verifier, signer) = federation_client(ctx)?;
    verifier
        .signed_get(signer, destination, uri, None)
        .await
        .map_err(verify_error)
}

/// One signed federation POST with a JSON body.
pub(crate) async fn federation_post(
    ctx: &Ctx,
    destination: &str,
    uri: &str,
    body: &JsonValue,
) -> Result<(u16, Vec<u8>)> {
    let (verifier, signer) = federation_client(ctx)?;
    verifier
        .signed_post(signer, destination, uri, body)
        .await
        .map_err(verify_error)
}

/// One signed federation PUT with a JSON body (spec `send_join`/`send_knock`).
pub(crate) async fn federation_put(
    ctx: &Ctx,
    destination: &str,
    uri: &str,
    body: &JsonValue,
) -> Result<(u16, Vec<u8>)> {
    let (verifier, signer) = federation_client(ctx)?;
    verifier
        .signed_put(signer, destination, uri, body)
        .await
        .map_err(verify_error)
}

fn verify_error(error: VerifyError) -> ApiError {
    bad_gateway(format!("federation: {error}"))
}

/// A `200` JSON response for a value forwarded from a remote server.
fn json_wire_response(bytes: Vec<u8>) -> Result<Response> {
    http::Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(bytes))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

fn validate_public_rooms(bytes: &[u8]) -> Result<()> {
    let value: JsonValue = serde_json::from_slice(bytes)
        .map_err(|error| bad_gateway(format!("remote public room JSON: {error}")))?;
    if value.as_object().is_none() {
        return Err(bad_gateway("remote public room reply is not an object"));
    }
    Ok(())
}

/// Synapse `FederationHandler.query_room_alias_exists`: ask the alias's own
/// server over `GET /_matrix/federation/v1/query/directory`. A `404` stays a
/// miss, a `400` a bad alias, and anything else is a gateway failure.
pub(crate) async fn query_remote_alias(
    ctx: &Ctx,
    room_alias: &RoomAliasId,
) -> Result<(OwnedRoomId, Vec<OwnedServerName>)> {
    let destination = room_alias.server_name().as_str();
    let uri = format!(
        "/_matrix/federation/v1/query/directory?room_alias={}",
        encode_component(room_alias.as_str())
    );
    let (status, bytes) = federation_get(ctx, destination, &uri).await?;
    match status {
        200 => {
            let value: JsonValue = serde_json::from_slice(&bytes)
                .map_err(|error| bad_gateway(format!("bad directory reply: {error}")))?;
            let room_id: OwnedRoomId = value
                .get("room_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| bad_gateway("directory reply has no room_id"))?
                .parse()
                .map_err(|_| bad_gateway("directory reply has an invalid room_id"))?;
            let servers = value
                .get("servers")
                .and_then(JsonValue::as_array)
                .map(|servers| {
                    servers
                        .iter()
                        .filter_map(JsonValue::as_str)
                        .filter_map(|server| server.parse().ok())
                        .collect()
                })
                .unwrap_or_default();
            Ok((room_id, servers))
        }
        404 => Err(ApiError::not_found(format!(
            "Room alias {room_alias} not found"
        ))),
        400 => Err(ApiError::invalid_param(format!(
            "Invalid room alias {room_alias}"
        ))),
        other => Err(bad_gateway(format!(
            "directory lookup for {room_alias} returned {other}"
        ))),
    }
}

/// A malformed `{roomAlias}` / `{roomId}` path segment. Synapse's
/// `ClientDirectoryServer.on_GET/on_PUT/on_DELETE` raise
/// `SynapseError(400, "Room alias invalid", Codes.INVALID_PARAM)` from
/// `RoomAlias.from_string`; ruma's path-arg deserialiser would otherwise be
/// turned into `400 M_BAD_JSON` by the shared `From<FromHttpRequestError>`.
fn invalid_path_arg(_error: impl std::fmt::Display) -> ApiError {
    ApiError::invalid_param("Room alias invalid")
}

/// Percent-decode one path segment. Ruma wants `path_args` already decoded
/// (`IncomingRequest::try_from_http_request` docs), and the generated route
/// table dropped its `Path` bag before dispatch, so a handler recovers the
/// segment from the request URI itself.
///
/// Operates on the raw bytes only: a `%` whose two hex digits do not parse is
/// pushed through as-is, and no `&str` slice is taken at a computed offset, so
/// a multi-byte UTF-8 character can never be split (and the handler can never
/// panic on a char boundary).
fn percent_decode(input: &str) -> String {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(i + 1).copied().and_then(hex),
                bytes.get(i + 2).copied().and_then(hex),
            )
        {
            out.push((high << 4) | low);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into())
}

/// Split a request path into its segments (still percent-encoded).
fn path_segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// The decoded final path segment of a request path (`/…/{roomAlias}`,
/// `/…/{roomId}` routes).
fn last_path_arg(path: &str) -> String {
    let segments = path_segments(path);
    percent_decode(segments.last().copied().unwrap_or_default())
}

/// The decoded segment before a known trailing literal (`/rooms/{roomId}/aliases`,
/// `/rooms/{roomId}/hierarchy`).
fn path_arg_before(path: &str, tail: &str) -> Result<String> {
    let segments = path_segments(path);
    if segments.len() >= 2 && segments[segments.len() - 1] == tail {
        Ok(percent_decode(segments[segments.len() - 2]))
    } else {
        Err(ApiError::unrecognized("path does not match the route"))
    }
}

/// Synapse `api/auth/internal.py:get_user_by_req` for this service group:
/// token lookup (user token or application-service `as_token`), reject an
/// expired `valid_until_ms` with a soft logout, mark the token used, reject a
/// locked account, reject an expired account, and reject a guest unless the
/// endpoint allows guests. The resulting [`Session`] carries the real
/// `users.is_guest` flag and the owning appservice id, so the guest guards in
/// this module are live.
///
/// The token row is the whole authority (see `docs/ARCHITECTURE.md`): no
/// signature, no process-local session map. Missing token →
/// `401 M_MISSING_TOKEN`; unknown or expired → `401 M_UNKNOWN_TOKEN`.
async fn require_session(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    allow_guest: bool,
) -> Result<Session> {
    if let Some(session) = crate::internal::session(ctx, request).await? {
        return Ok(session);
    }
    let token = match ruma::api::auth_scheme::extract_bearer_or_query_token(request) {
        Ok(Some(token)) => token,
        Ok(None) => return Err(ApiError::missing_token()),
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorKind::MissingToken,
                "Unrecognised Authorization header",
            ));
        }
    };

    // User / guest tokens first (Synapse `_query_for_auth`'s access_tokens arm).
    if let Some(lookup) = auth_repo::get_user_by_access_token(&ctx.database, &token)
        .await
        .map_err(db)?
    {
        if let Some(valid_until_ms) = lookup.valid_until_ms
            && valid_until_ms < auth_repo::now_ms()
        {
            // There was a token, but its session lifetime has ended: soft logout.
            let mut data = UnknownTokenErrorData::new();
            data.soft_logout = true;
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorKind::UnknownToken(data),
                "Access token has expired",
            ));
        }
        if let Some(token_id) = lookup.token_id {
            auth_repo::mark_access_token_as_used(&ctx.database, token_id)
                .await
                .map_err(db)?;
        }
        if accounts::get_user_locked_status(&ctx.database, &lookup.user_id).await? {
            // Synapse `UserLockedError`: 401 M_USER_LOCKED + soft_logout.
            return Err(ApiError(RumaError::new(
                StatusCode::UNAUTHORIZED,
                ErrorBody::Json(json!({
                    "errcode": "M_USER_LOCKED",
                    "error": "User account has been locked",
                    "soft_logout": true,
                })),
            )));
        }
        if accounts::is_account_expired(&ctx.database, &lookup.user_id, auth_repo::now_ms()).await?
        {
            return Err(ApiError(RumaError::new(
                StatusCode::FORBIDDEN,
                ErrorBody::Json(json!({
                    "errcode": "ORG_MATRIX_EXPIRED_ACCOUNT",
                    "error": "User account has expired",
                })),
            )));
        }
        if lookup.is_guest && !allow_guest {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                ErrorKind::GuestAccessForbidden,
                "Guest access not allowed",
            ));
        }
        let user_id = OwnedUserId::try_from(lookup.user_id.as_str()).map_err(|error| {
            ApiError::internal_error(format!("access_tokens.user_id is not a user id: {error}"))
        })?;
        return Ok(Session {
            user_id,
            device_id: lookup.device_id.map(Into::into),
            appservice_id: lookup.appservice_id,
            is_guest: lookup.is_guest,
        });
    }

    // Application-service `as_token` (Synapse `get_app_service_by_token`):
    // the requester is the AS's sender user.
    if let Some(service) = appservice::get_app_service_by_token(&ctx.database, &token)
        .await
        .map_err(db)?
    {
        let user_id = OwnedUserId::try_from(service.sender.as_str()).map_err(|error| {
            ApiError::internal_error(format!(
                "application_services.sender is not a user: {error}"
            ))
        })?;
        return Ok(Session {
            user_id,
            device_id: None,
            appservice_id: Some(service.id.clone()),
            is_guest: false,
        });
    }

    Err(ApiError::unknown_token(false))
}

// ---------------------------------------------------------------------------
// Shared Synapse handler cuts
// ---------------------------------------------------------------------------

/// Synapse `RoomAlias.is_valid` is enforced by ruma's `RoomAliasId` parse;
/// `_create_association`'s "must be local" rule lives here.
fn ensure_local_alias(ctx: &Ctx, room_alias: &RoomAliasId) -> Result<()> {
    if room_alias.server_name().as_str() != ctx.config.server_name.as_str() {
        return Err(bad_request("Room alias must be local"));
    }
    Ok(())
}

/// Synapse `DirectoryHandler.can_modify_alias` — a user may modify an alias
/// unless an application service holds an exclusive lock on it (the AS's own
/// sender user is exempt).
async fn can_modify_alias(ctx: &Ctx, room_alias: &RoomAliasId, user_id: &UserId) -> Result<bool> {
    let services = appservice::list_app_services(&ctx.database)
        .await
        .map_err(db)?;
    for service in &services {
        if !appservice::is_room_alias_in_namespace(service, room_alias.as_str()) {
            continue;
        }
        if user_id.as_str() == service.sender {
            // This user IS the application service, so it can do what it likes.
            return Ok(true);
        }
        if appservice::is_exclusive_alias(service, room_alias.as_str()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Synapse `ApplicationServiceHandler.query_room_alias_exists`: ask every
/// registered service whose alias namespace contains `room_alias` over
/// `GET /_matrix/app/v1/rooms/{roomAlias}` with its `hs_token`. A `200` stops
/// the fan-out; transport and status failures are logged and skipped. Never
/// surfaces the AS status to the client.
async fn appservice_alias_exists(ctx: &Ctx, room_alias: &str) -> Result<bool> {
    let services = appservice::list_app_services(&ctx.database)
        .await
        .map_err(db)?;
    for service in &services {
        if !appservice::is_room_alias_in_namespace(service, room_alias) {
            continue;
        }
        let Some(url) = service.url.as_deref().filter(|url| !url.trim().is_empty()) else {
            continue;
        };
        let Some(hs_token) = service.hs_token.as_deref() else {
            continue;
        };
        let endpoint = crate::appservice::outbound::as_endpoint(
            url,
            &format!("/rooms/{}", encode_component(room_alias)),
        );
        match crate::appservice::outbound::get_json(&ctx.http, &endpoint, hs_token).await {
            Ok(crate::appservice::outbound::AsReply::Ok) => return Ok(true),
            Ok(crate::appservice::outbound::AsReply::BadStatus { status, body }) => {
                tracing::info!(
                    %room_alias,
                    ?status,
                    ?body,
                    "appservice says the alias is not queryable"
                );
            }
            Err(error) => {
                tracing::warn!(%room_alias, %error, "appservice alias query failed");
            }
        }
    }
    Ok(false)
}

/// Synapse `DirectoryHandler._user_can_delete_alias`: the alias creator, a
/// server admin, or anyone who could send `m.room.canonical_alias` may delete.
/// A missing alias answers `false` (the caller turns that into 404).
async fn user_can_delete_alias(
    ctx: &Ctx,
    room_alias: &RoomAliasId,
    user_id: &UserId,
) -> Result<bool> {
    let creator = rooms_repo::get_room_alias_creator(&ctx.database, room_alias.as_str())
        .await
        .map_err(db)?;
    if creator.as_deref() == Some(user_id.as_str()) {
        return Ok(true);
    }
    if crate::idp::permissions::is_server_admin(ctx, user_id.as_str()).await? {
        return Ok(true);
    }
    let mapping = rooms_repo::get_association_from_room_alias(&ctx.database, room_alias.as_str())
        .await
        .map_err(db)?;
    let Some(mapping) = mapping else {
        return Ok(false);
    };
    user_can_send_canonical_alias(ctx, &mapping.room_id, user_id).await
}

/// Synapse `Auth.check_can_change_room_list` reduced to its power-level test:
/// may `user_id` send `m.room.canonical_alias` in this room? Server admins
/// always may. Non-members get `403` (Synapse `check_user_in_room` raises).
async fn user_can_send_canonical_alias(ctx: &Ctx, room_id: &str, user_id: &UserId) -> Result<bool> {
    if crate::idp::permissions::is_server_admin(ctx, user_id.as_str()).await? {
        return Ok(true);
    }
    check_user_joined(ctx, room_id, user_id).await?;
    let state = current_state_contents(ctx, room_id).await?;
    let user_level = power_level_for_user(&state, user_id.as_str());
    let send_level = send_level_for_state(&state, "m.room.canonical_alias");
    Ok(user_level >= send_level)
}

/// Synapse `Auth.check_user_in_room` for the non-departed case.
async fn check_user_joined(ctx: &Ctx, room_id: &str, user_id: &UserId) -> Result<()> {
    let membership =
        crate::membership_projection::membership(ctx, user_id.as_str(), room_id).await?;
    match membership {
        Some(membership) if membership == MembershipState::Join.as_str() => Ok(()),
        _ => Err(ApiError::forbidden(format!(
            "User {} not in room {}",
            user_id, room_id
        ))),
    }
}

/// Synapse `Auth.check_user_in_room_or_world_readable` — the cut behind
/// `getLocalAliases`: members may read, and so may everyone when the room is
/// world readable (`403` otherwise).
async fn check_user_in_room_or_world_readable(
    ctx: &Ctx,
    room_id: &str,
    user_id: &UserId,
) -> Result<()> {
    if check_user_joined(ctx, room_id, user_id).await.is_ok() {
        return Ok(());
    }
    let state = current_state_contents(ctx, room_id).await?;
    if history_visibility(&state) == Some("world_readable") {
        return Ok(());
    }
    Err(ApiError::forbidden(format!(
        "User {} not in room {}, and room previews are disabled",
        user_id, room_id
    )))
}

/// Current state of `room_id` as `(type, state_key) -> content`, read through
/// the state repo plus the event store (Synapse `get_current_state_ids` +
/// `get_events`). Missing events are skipped.
async fn current_state_contents(ctx: &Ctx, room_id: &str) -> Result<StateContents> {
    let ids = state_repo::get_current_state_ids(&ctx.database, room_id, Default::default())
        .await
        .map_err(db)?;
    let event_ids: Vec<String> = ids.values().map(ToString::to_string).collect();
    let events = events_repo::get_events_as_list(&ctx.database, &event_ids)
        .await
        .map_err(db)?;
    let mut out = StateContents::new();
    for (key, event) in ids.into_iter().zip(events) {
        let ((event_type, state_key), _) = key;
        let Some(stored) = event else {
            continue;
        };
        // The shared client-event fold (`message::wire_json`); a custom event
        // type whose content ruma cannot round-trip is skipped, not faked.
        let Ok(json) = crate::message::wire_stored(&stored, &Default::default()) else {
            continue;
        };
        let content = json.get("content").cloned().unwrap_or(JsonValue::Null);
        out.insert((event_type, state_key), content);
    }
    Ok(out)
}

/// The `history_visibility` value of the room, if the state event is present.
fn history_visibility(state: &StateContents) -> Option<&str> {
    state
        .get(&("m.room.history_visibility".to_owned(), String::new()))
        .and_then(|content| content.get("history_visibility"))
        .and_then(JsonValue::as_str)
}

/// The `join_rule` value of the room, if the state event is present.
fn join_rule(state: &StateContents) -> Option<&str> {
    state
        .get(&("m.room.join_rules".to_owned(), String::new()))
        .and_then(|content| content.get("join_rule"))
        .and_then(JsonValue::as_str)
}

/// Synapse `event_auth.get_user_power_level`: the user's entry in
/// `m.room.power_levels`, defaulting to `users_default` (0). With no power
/// levels event the room creator rules (100) and everyone else gets 0 —
/// matching Synapse, which only consults `m.room.create` when the power-level
/// event is absent.
fn power_level_for_user(state: &StateContents, user_id: &str) -> i64 {
    let create = state.get(&("m.room.create".to_owned(), String::new()));
    let creator = create
        .and_then(|content| content.get("creator"))
        .and_then(JsonValue::as_str);
    // v12 gives the creator and `additional_creators` implicit 100 even though
    // they are deliberately absent from `power_levels.users`.
    if let Some(create) = create
        && create
            .get("room_version")
            .and_then(JsonValue::as_str)
            .and_then(|version| crate::event_auth::room_version_rules(version).ok())
            .is_some_and(|rules| rules.authorization.additional_room_creators)
        && (creator == Some(user_id)
            || create
                .get("additional_creators")
                .and_then(JsonValue::as_array)
                .is_some_and(|list| list.iter().any(|value| value.as_str() == Some(user_id))))
    {
        return 100;
    }
    let Some(power_levels) = state.get(&("m.room.power_levels".to_owned(), String::new())) else {
        return if creator == Some(user_id) { 100 } else { 0 };
    };
    if let Some(level) = power_levels
        .get("users")
        .and_then(|users| users.get(user_id))
        .and_then(JsonValue::as_i64)
    {
        return level;
    }
    power_levels
        .get("users_default")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0)
}

/// Synapse `event_auth.get_send_level` for a state event: the type's override
/// in `events`, else `state_default` (50).
fn send_level_for_state(state: &StateContents, event_type: &str) -> i64 {
    let Some(power_levels) = state.get(&("m.room.power_levels".to_owned(), String::new())) else {
        return 50;
    };
    if let Some(level) = power_levels
        .get("events")
        .and_then(|events| events.get(event_type))
        .and_then(JsonValue::as_i64)
    {
        return level;
    }
    power_levels
        .get("state_default")
        .and_then(JsonValue::as_i64)
        .unwrap_or(50)
}

/// The hosts currently in `room_id`, our own server first when present
/// (Synapse `DirectoryHandler.get_association`'s server-list merge; this port
/// has no `room_alias_servers` table, so the list is derived from membership).
async fn hosts_in_room(ctx: &Ctx, room_id: &str) -> Result<Vec<OwnedServerName>> {
    let members = rooms_repo::get_users_in_room(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let mut hosts: Vec<OwnedServerName> = Vec::new();
    for member in members {
        let Ok(user_id) = member.parse::<OwnedUserId>() else {
            continue;
        };
        let host = user_id.server_name().to_owned();
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    if let Some(position) = hosts
        .iter()
        .position(|host| *host == ctx.config.server_name)
    {
        let own = hosts.remove(position);
        hosts.insert(0, own);
    }
    Ok(hosts)
}

// ---------------------------------------------------------------------------
// `/publicRooms` pagination tokens (Synapse `RoomListNextBatch`)
// ---------------------------------------------------------------------------

/// Synapse `handlers/room_list.py:RoomListNextBatch` — the wire token is
/// unpadded base64 over a msgpack map with the short keys `m`/`r`/`d`. Tokens
/// are opaque to clients; the codec exists so a token is a pure function of
/// the cursor (never a process-local session id).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RoomListNextBatch {
    last_joined_members: i32,
    direction_is_forward: bool,
}

impl RoomListNextBatch {
    /// Encode the cursor over the last room considered.
    fn encode(&self, last_room_id: &str) -> String {
        let mut msgpack = Vec::with_capacity(8 + last_room_id.len());
        msgpack.push(0x83); // fixmap with 3 entries
        push_msgpack_str(&mut msgpack, "m");
        push_msgpack_uint(&mut msgpack, self.last_joined_members.max(0) as u64);
        push_msgpack_str(&mut msgpack, "r");
        push_msgpack_str(&mut msgpack, last_room_id);
        push_msgpack_str(&mut msgpack, "d");
        msgpack.push(if self.direction_is_forward {
            0xc3
        } else {
            0xc2
        });
        base64_unpadded(&msgpack)
    }

    /// Decode a Synapse-shaped token into
    /// `(last_joined_members, last_room_id, direction_is_forward)`.
    fn decode(token: &str) -> Option<(i64, String, bool)> {
        let bytes = base64_unpadded_decode(token)?;
        parse_msgpack_batch(&bytes)
    }
}

fn push_msgpack_str(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    if bytes.len() < 32 {
        out.push(0xa0 | bytes.len() as u8);
    } else if bytes.len() < 256 {
        out.push(0xd9);
        out.push(bytes.len() as u8);
    } else {
        out.push(0xda);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

fn push_msgpack_uint(out: &mut Vec<u8>, value: u64) {
    if value < 128 {
        out.push(value as u8);
    } else if value < 256 {
        out.push(0xcc);
        out.push(value as u8);
    } else if value < 65536 {
        out.push(0xcd);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value < 1 << 32 {
        out.push(0xce);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn parse_msgpack_batch(bytes: &[u8]) -> Option<(i64, String, bool)> {
    let mut cursor = 0;
    let head = *bytes.get(cursor)?;
    cursor += 1;
    if head & 0xf0 != 0x80 {
        return None;
    }
    let pairs = (head & 0x0f) as usize;
    let mut last_joined_members = 0i64;
    let mut room_id = String::new();
    let mut direction_is_forward = false;
    for _ in 0..pairs {
        let key = parse_msgpack_str(bytes, &mut cursor)?;
        match key.as_str() {
            "m" => last_joined_members = parse_msgpack_int(bytes, &mut cursor)?,
            "r" => room_id = parse_msgpack_str(bytes, &mut cursor)?,
            "d" => {
                let value = *bytes.get(cursor)?;
                cursor += 1;
                direction_is_forward = value == 0xc3 || (value != 0xc2 && value != 0);
            }
            _ => {
                // Unknown key: skip a scalar so old tokens stay readable.
                parse_msgpack_str(bytes, &mut cursor)?;
            }
        }
    }
    Some((last_joined_members, room_id, direction_is_forward))
}

fn parse_msgpack_str(bytes: &[u8], cursor: &mut usize) -> Option<String> {
    let head = *bytes.get(*cursor)?;
    *cursor += 1;
    let len = if head & 0xe0 == 0xa0 {
        (head & 0x1f) as usize
    } else if head == 0xd9 {
        let len = *bytes.get(*cursor)? as usize;
        *cursor += 1;
        len
    } else if head == 0xda {
        let len = u16::from_be_bytes([*bytes.get(*cursor)?, *bytes.get(*cursor + 1)?]) as usize;
        *cursor += 2;
        len
    } else {
        return None;
    };
    let end = cursor.checked_add(len)?;
    let text = std::str::from_utf8(bytes.get(*cursor..end)?).ok()?;
    *cursor = end;
    Some(text.to_owned())
}

fn parse_msgpack_int(bytes: &[u8], cursor: &mut usize) -> Option<i64> {
    let head = *bytes.get(*cursor)?;
    *cursor += 1;
    match head {
        0x00..=0x7f => Some(head as i64),
        0xe0..=0xff => Some(head as i8 as i64),
        0xcc => {
            let value = *bytes.get(*cursor)? as i64;
            *cursor += 1;
            Some(value)
        }
        0xcd => {
            let value = u16::from_be_bytes([*bytes.get(*cursor)?, *bytes.get(*cursor + 1)?]) as i64;
            *cursor += 2;
            Some(value)
        }
        0xce => {
            let value = u32::from_be_bytes([
                *bytes.get(*cursor)?,
                *bytes.get(*cursor + 1)?,
                *bytes.get(*cursor + 2)?,
                *bytes.get(*cursor + 3)?,
            ]) as i64;
            *cursor += 4;
            Some(value)
        }
        0xcf => {
            let value = u64::from_be_bytes([
                *bytes.get(*cursor)?,
                *bytes.get(*cursor + 1)?,
                *bytes.get(*cursor + 2)?,
                *bytes.get(*cursor + 3)?,
                *bytes.get(*cursor + 4)?,
                *bytes.get(*cursor + 5)?,
                *bytes.get(*cursor + 6)?,
                *bytes.get(*cursor + 7)?,
            ]);
            i64::try_from(value).ok()
        }
        0xd0 => {
            let value = *bytes.get(*cursor)? as i8 as i64;
            *cursor += 1;
            Some(value)
        }
        0xd1 => {
            let value = i16::from_be_bytes([*bytes.get(*cursor)?, *bytes.get(*cursor + 1)?]) as i64;
            *cursor += 2;
            Some(value)
        }
        0xd2 => {
            let value = i32::from_be_bytes([
                *bytes.get(*cursor)?,
                *bytes.get(*cursor + 1)?,
                *bytes.get(*cursor + 2)?,
                *bytes.get(*cursor + 3)?,
            ]) as i64;
            *cursor += 4;
            Some(value)
        }
        0xd3 => {
            let value = i64::from_be_bytes([
                *bytes.get(*cursor)?,
                *bytes.get(*cursor + 1)?,
                *bytes.get(*cursor + 2)?,
                *bytes.get(*cursor + 3)?,
                *bytes.get(*cursor + 4)?,
                *bytes.get(*cursor + 5)?,
                *bytes.get(*cursor + 6)?,
                *bytes.get(*cursor + 7)?,
            ]);
            *cursor += 8;
            Some(value)
        }
        _ => None,
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_unpadded(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(BASE64_ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[(triple >> 6) as usize & 0x3f] as char);
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[triple as usize & 0x3f] as char);
        }
    }
    out
}

fn base64_unpadded_decode(text: &str) -> Option<Vec<u8>> {
    fn sextet(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes().filter(|byte| *byte != b'=') {
        accumulator = (accumulator << 6) | sextet(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// `/publicRooms` listing (Synapse `RoomListHandler.get_local_public_room_list`)
// ---------------------------------------------------------------------------

/// Synapse `RoomListHandler.build_room_entry`.
fn build_public_room_chunk(room: &directory_repo::LargestRoomStats) -> PublicRoomsChunk {
    let room_id: OwnedRoomId = room
        .room_id
        .parse()
        .unwrap_or_else(|_| "!invalid:invalid".parse().expect("static room id"));
    let mut chunk = PublicRoomsChunk::from(PublicRoomsChunkInit {
        num_joined_members: (room.joined_members.max(0) as u32).into(),
        room_id,
        world_readable: room.history_visibility.as_deref() == Some("world_readable"),
        guest_can_join: room.guest_access.as_deref() == Some("can_join"),
    });
    chunk.name = room.name.clone();
    chunk.topic = room.topic.clone();
    chunk.canonical_alias = room
        .canonical_alias
        .as_deref()
        .and_then(|alias| alias.try_into().ok());
    chunk.avatar_url = room.avatar.as_deref().map(Into::into);
    chunk.room_type = room.room_type.as_deref().map(RoomType::from);
    chunk.join_rule = room
        .join_rules
        .as_deref()
        .map(JoinRuleKind::from)
        .unwrap_or_default();
    chunk
}

/// Map ruma's public-rooms filter onto the repo's `PublicRoomsFilter`.
/// `""` stands for "untyped rooms" (the shared type cannot carry nulls).
fn convert_public_rooms_filter(
    filter: Option<&PublicRoomsRumaFilter>,
) -> Option<shitpost_core::types::PublicRoomsFilter> {
    let filter = filter?;
    if filter.is_empty() {
        return None;
    }
    let mut room_types: Vec<String> = Vec::new();
    for ty in &filter.room_types {
        match ty {
            RoomTypeFilter::Default => room_types.push(String::new()),
            other => room_types.push(other.as_str().unwrap_or_default().to_owned()),
        }
    }
    Some(shitpost_core::types::PublicRoomsFilter {
        generic_search_term: filter.generic_search_term.clone(),
        room_types: (!room_types.is_empty()).then_some(room_types),
        // Ruma's `Filter` has no exclusion list; it stays empty.
        not_room_types: None,
    })
}

/// Synapse `_get_public_room_list`: paginate `get_largest_public_rooms` with
/// `limit + 1` probing so `next_batch`/`prev_batch` appear exactly when
/// Synapse emits them, and always report `total_room_count_estimate`.
async fn local_public_room_list(
    ctx: &Ctx,
    limit: Option<u32>,
    since: Option<&str>,
    filter: Option<&PublicRoomsRumaFilter>,
    include_all_networks: bool,
    third_party: Option<&str>,
) -> Result<get_public_rooms::v3::Response> {
    // Synapse: `include_all_networks` selects the union of every list; the CS
    // default (`RoomNetwork::Matrix`) is the main list only.
    let network: Option<shitpost_core::types::ThirdPartyInstanceID> = if include_all_networks {
        None
    } else {
        Some(match third_party {
            Some(instance) => {
                let mut parts = instance.splitn(2, '|');
                let (Some(appservice_id), Some(network_id)) = (parts.next(), parts.next()) else {
                    return Err(bad_request(format!("Invalid ID {instance:?}")));
                };
                (appservice_id.to_owned(), network_id.to_owned())
            }
            None => (String::new(), String::new()),
        })
    };
    let search_filter = convert_public_rooms_filter(filter);

    // Cap to Synapse's server-side maximum; `limit: 0` means "no limit".
    let capped = match limit {
        Some(0) | None => MAX_PUBLIC_ROOMS_IN_RESPONSE,
        Some(limit) => limit.min(MAX_PUBLIC_ROOMS_IN_RESPONSE),
    };

    // Pagination tokens work by storing the room id sent in the last batch
    // plus the direction; next_batch always goes forwards, prev_batch
    // backwards (Synapse's doc comment).
    let (bounds, forwards, has_batch_token) = match since {
        Some(token) => {
            let (members, room_id, forwards) = RoomListNextBatch::decode(token)
                .ok_or_else(|| ApiError::invalid_param("Invalid since token"))?;
            let members = i32::try_from(members)
                .map_err(|_| ApiError::invalid_param("Invalid since token"))?;
            (Some((members, room_id)), forwards, true)
        }
        None => (None, true, false),
    };

    // One more than requested, to see whether another page exists.
    let probing_limit = capped + 1;
    let results = directory_repo::get_largest_public_rooms(
        &ctx.database,
        network.clone(),
        search_filter.as_ref(),
        Some(probing_limit),
        bounds
            .as_ref()
            .map(|(members, room_id)| (*members, room_id.clone())),
        forwards,
        false,
    )
    .await
    .map_err(db)?;

    let mut room_entries = Vec::new();
    let mut first_considered: Option<&directory_repo::LargestRoomStats> = None;
    let mut last_considered: Option<&directory_repo::LargestRoomStats> = None;
    let mut cut_off_due_to_limit = false;
    let ordered: Vec<&directory_repo::LargestRoomStats> = if forwards {
        results.iter().collect()
    } else {
        results.iter().rev().collect()
    };
    for room in ordered {
        if room_entries.len() >= capped as usize {
            cut_off_due_to_limit = true;
            break;
        }
        if first_considered.is_none() {
            first_considered = Some(room);
        }
        last_considered = Some(room);
        room_entries.push(build_public_room_chunk(room));
    }
    if !forwards {
        // Backwards pages still report biggest-first order.
        room_entries.reverse();
        std::mem::swap(&mut first_considered, &mut last_considered);
    }

    let mut response = get_public_rooms::v3::Response::new(room_entries);
    let num_results = results.len();
    let more_to_come_from_database = num_results as u32 == probing_limit;

    if forwards && has_batch_token {
        // A forward continuation implies earlier results exist; without a
        // first room the walk reached the start (Synapse's `(0, "")` token).
        let (members, room_id) = first_considered
            .map(|room| (room.joined_members, room.room_id.as_str()))
            .unwrap_or((0, ""));
        response.prev_batch = Some(
            RoomListNextBatch {
                last_joined_members: members,
                direction_is_forward: false,
            }
            .encode(room_id),
        );
    }
    if num_results > 0 {
        let first = first_considered.expect("checked above");
        let last = last_considered.expect("checked above");
        if forwards {
            if more_to_come_from_database || cut_off_due_to_limit {
                response.next_batch = Some(
                    RoomListNextBatch {
                        last_joined_members: last.joined_members,
                        direction_is_forward: true,
                    }
                    .encode(&last.room_id),
                );
            }
        } else {
            if has_batch_token {
                response.next_batch = Some(
                    RoomListNextBatch {
                        last_joined_members: last.joined_members,
                        direction_is_forward: true,
                    }
                    .encode(&last.room_id),
                );
            }
            if more_to_come_from_database || cut_off_due_to_limit {
                response.prev_batch = Some(
                    RoomListNextBatch {
                        last_joined_members: first.joined_members,
                        direction_is_forward: false,
                    }
                    .encode(&first.room_id),
                );
            }
        }
    }

    // Synapse: the count is an estimate over the whole visible list even when
    // the listing itself is search-filtered.
    let total =
        directory_repo::count_public_rooms(&ctx.database, network, false, search_filter.as_ref())
            .await
            .map_err(db)?;
    response.total_room_count_estimate = Some(u32::try_from(total).unwrap_or(u32::MAX).into());
    Ok(response)
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/rooms/{roomId}/hierarchy` — getSpaceHierarchy
///
/// Synapse: synapse/rest/client/room.py:RoomHierarchyRestServlet +
/// synapse/handlers/room_summary.py:get_room_hierarchy
///
/// BFS over `m.space.child` state; a child on another server is expanded over
/// signed federation (`remote_hierarchy`). The walk is resumable through the
/// durable `sessions` table, exactly Synapse's
/// `room_hierarchy_pagination` session — never a process-local queue.
pub async fn get_space_hierarchy(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let room_id_arg = path_arg_before(request.uri().path(), "hierarchy")?;
    let session = require_session(ctx, &request, false).await?;
    // Synapse `RatelimitSettings("<room summary>")`: 5/s, burst 10.
    rate_limit(ctx, &format!("hierarchy:{}", session.user_id), 10, 5.0).await?;
    let (parts, body) = request.into_parts();
    let request = get_hierarchy::v1::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&room_id_arg],
    )
    .map_err(invalid_path_arg)?;

    let root_room_id = request.room_id.clone();
    let suggested_only = request.suggested_only;
    let max_depth = request
        .max_depth
        .map(|depth| u64::from(depth).min(u64::from(u32::MAX)) as u32);
    let limit = request
        .limit
        .map(|limit| u64::from(limit) as usize)
        .unwrap_or(MAX_ROOMS_PER_RESPONSE)
        .min(MAX_ROOMS_PER_RESPONSE);

    // Synapse: the root must be accessible to the requester.
    if !local_room_accessible(ctx, &root_room_id, session.user_id.as_str()).await? {
        return Err(ApiError::forbidden(format!(
            "User {} not in room {}, and room previews are disabled",
            session.user_id, root_room_id
        )));
    }

    let (mut room_queue, mut processed_rooms): (Vec<QueueEntry>, HashSet<String>) =
        match request.from.as_deref() {
            Some(token) => {
                let stored = auth_repo::get_session(&ctx.database, HIERARCHY_SESSION_TYPE, token)
                    .await
                    .map_err(db)?
                    .ok_or_else(|| {
                        ApiError::new(
                            StatusCode::BAD_REQUEST,
                            ErrorKind::InvalidParam,
                            "Unknown pagination token",
                        )
                    })?;
                parse_hierarchy_session(
                    &stored,
                    &session.user_id,
                    &root_room_id,
                    suggested_only,
                    max_depth,
                )?
            }
            None => (
                vec![QueueEntry {
                    room_id: root_room_id.to_string(),
                    via: Vec::new(),
                    depth: 0,
                    remote_room: None,
                }],
                HashSet::new(),
            ),
        };

    let mut rooms_result: Vec<SpaceHierarchyRoomsChunk> = Vec::new();
    while let Some(entry) = room_queue.pop() {
        if rooms_result.len() >= limit {
            room_queue.push(entry);
            break;
        }
        if processed_rooms.contains(&entry.room_id) {
            continue;
        }
        processed_rooms.insert(entry.room_id.clone());

        let Ok(room_id) = entry.room_id.parse::<OwnedRoomId>() else {
            continue;
        };
        let current_depth = entry.depth;

        if hosted_locally(ctx, &room_id).await? {
            let Some((room_entry, children_state)) =
                summarize_local_room(ctx, &room_id, session.user_id.as_str(), suggested_only)
                    .await?
            else {
                // Not locally visible: the room and its subtree are omitted.
                continue;
            };
            rooms_result.push(room_entry);
            enqueue_children(
                &mut room_queue,
                &mut processed_rooms,
                &children_state,
                &BTreeMap::new(),
                &[],
                current_depth,
                max_depth,
            )?;
            continue;
        }

        // A child on another server: the remote hierarchy decides access.
        // A summary delivered with the parent's response is enough unless this
        // room is a space whose children are still needed. `via` (plus any
        // `other_servers` a parent named) supplies the servers to ask;
        // `inaccessible_children` is not retried.
        let prefetched = entry.remote_room.clone().filter(|room| {
            remote_room_type(room) != Some("m.space")
                || max_depth.is_some_and(|max| current_depth >= max)
        });
        let remote = match prefetched {
            Some(room) => remote_room_from_summary(room).map(|chunk| RemoteHierarchy {
                room: chunk,
                children_state: Vec::new(),
                children: BTreeMap::new(),
                other_servers: Vec::new(),
                inaccessible: Vec::new(),
            }),
            None => {
                remote_hierarchy(
                    ctx,
                    &room_id,
                    &entry.via,
                    suggested_only,
                    ctx.config.server_name.as_str(),
                )
                .await?
            }
        };
        let Some(remote) = remote else {
            continue;
        };
        rooms_result.push(remote.room);
        processed_rooms.extend(remote.inaccessible);
        enqueue_children(
            &mut room_queue,
            &mut processed_rooms,
            &remote.children_state,
            &remote.children,
            &remote.other_servers,
            current_depth,
            max_depth,
        )?;
    }

    let mut response = get_hierarchy::v1::Response::new();
    response.rooms = rooms_result;
    if !room_queue.is_empty() {
        let value = json!({
            "requester": session.user_id.as_str(),
            "room_id": root_room_id.as_str(),
            "suggested_only": suggested_only,
            "max_depth": max_depth,
            "room_queue": room_queue.iter().map(QueueEntry::to_json).collect::<Vec<_>>(),
            "processed_rooms": processed_rooms.iter().cloned().collect::<Vec<_>>(),
        });
        let token = auth_repo::create_session_generated(
            &ctx.database,
            HIERARCHY_SESSION_TYPE,
            &value,
            HIERARCHY_SESSION_VALIDITY_MS,
        )
        .await
        .map_err(db)?;
        response.next_batch = Some(token);
    }
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// One pending room in the hierarchy walk (Synapse `_RoomQueueEntry`). `via`
/// names the servers to try over federation for a room this server does not
/// host; `remote_room` is a summary a parent's hierarchy response supplied for
/// the child, usable without a second request when the walk needs no children.
#[derive(Clone, Debug)]
struct QueueEntry {
    room_id: String,
    via: Vec<String>,
    depth: u32,
    remote_room: Option<JsonValue>,
}

impl QueueEntry {
    fn to_json(&self) -> JsonValue {
        json!([self.room_id, self.via, self.depth, self.remote_room])
    }

    fn from_json(value: &JsonValue) -> Option<Self> {
        let array = value.as_array()?;
        Some(Self {
            room_id: array.first()?.as_str()?.to_owned(),
            via: array
                .get(1)?
                .as_array()?
                .iter()
                .filter_map(|server| server.as_str().map(str::to_owned))
                .collect(),
            depth: u32::try_from(array.get(2)?.as_u64()?).ok()?,
            remote_room: array.get(3).filter(|room| room.is_object()).cloned(),
        })
    }
}

/// Synapse `_get_room_hierarchy`'s session validation: the pagination session
/// is bound to the requester and the request parameters that shape the walk.
fn parse_hierarchy_session(
    stored: &JsonValue,
    requester: &UserId,
    room_id: &RoomId,
    suggested_only: bool,
    max_depth: Option<u32>,
) -> Result<(Vec<QueueEntry>, HashSet<String>)> {
    let matches_requester =
        stored.get("requester").and_then(JsonValue::as_str) == Some(requester.as_str());
    let matches_room = stored.get("room_id").and_then(JsonValue::as_str) == Some(room_id.as_str());
    let matches_suggested =
        stored.get("suggested_only").and_then(JsonValue::as_bool) == Some(suggested_only);
    let matches_depth = match (
        stored.get("max_depth").and_then(JsonValue::as_u64),
        max_depth,
    ) {
        (None, None) => true,
        (Some(stored), Some(requested)) => stored == u64::from(requested),
        _ => false,
    };
    if !(matches_requester && matches_room && matches_suggested && matches_depth) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::InvalidParam,
            "Unknown pagination token",
        ));
    }
    let room_queue = stored
        .get("room_queue")
        .and_then(JsonValue::as_array)
        .map(|entries| entries.iter().filter_map(QueueEntry::from_json).collect())
        .unwrap_or_default();
    let processed_rooms = stored
        .get("processed_rooms")
        .and_then(JsonValue::as_array)
        .map(|rooms| {
            rooms
                .iter()
                .filter_map(|room| room.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Ok((room_queue, processed_rooms))
}

/// Is the room hosted here (spawned on this server)? Synapse expands rooms
/// it does not host through federation.
async fn hosted_locally(ctx: &Ctx, room_id: &RoomId) -> Result<bool> {
    Ok(rooms_repo::get_room(&ctx.database, room_id.as_str())
        .await
        .map_err(db)?
        .is_some())
}

/// Synapse `MAX_SERVERS_PER_SPACE`: remote servers tried per child.
const MAX_SERVERS_PER_SPACE: usize = 3;

/// Push a room's children onto the work stack in reverse order so the next
/// pop is the first child in the ordering. `children_summaries` are summaries
/// the federation response supplied for these children (keyed by room ID);
/// `extra_servers` are `other_servers` the response named, appended to each
/// child's `via` so later walks can retry through them.
fn enqueue_children(
    room_queue: &mut Vec<QueueEntry>,
    processed_rooms: &mut HashSet<String>,
    children_state: &[Raw<HierarchySpaceChildEvent>],
    children_summaries: &BTreeMap<String, JsonValue>,
    extra_servers: &[String],
    depth: u32,
    max_depth: Option<u32>,
) -> Result<()> {
    if max_depth.is_some_and(|max| depth >= max) {
        return Ok(());
    }
    for child in children_state.iter().rev() {
        let json: JsonValue = serde_json::from_str(child.json().get())
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let child_room_id = json
            .get("state_key")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_owned();
        if child_room_id.is_empty() || processed_rooms.contains(&child_room_id) {
            continue;
        }
        let mut via = json
            .get("content")
            .and_then(|content| content.get("via"))
            .and_then(JsonValue::as_array)
            .map(|via| {
                via.iter()
                    .filter_map(|server| server.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for server in extra_servers {
            if !via.contains(server) {
                via.push(server.clone());
            }
        }
        via.truncate(MAX_SERVERS_PER_SPACE);
        if via.is_empty()
            && let Ok(child) = child_room_id.parse::<OwnedRoomId>()
            && let Some(server) = child.server_name()
        {
            via.push(server.as_str().to_owned());
        }
        room_queue.push(QueueEntry {
            room_id: child_room_id.clone(),
            via,
            depth: depth + 1,
            remote_room: children_summaries.get(&child_room_id).cloned(),
        });
    }
    Ok(())
}

/// One remote space summary fetched over signed `/hierarchy`.
pub(crate) struct RemoteHierarchy {
    pub(crate) room: SpaceHierarchyRoomsChunk,
    children_state: Vec<Raw<HierarchySpaceChildEvent>>,
    /// Summaries for direct children, supplied by the responder.
    children: BTreeMap<String, JsonValue>,
    /// Servers the responder says can detail this room's children.
    other_servers: Vec<String>,
    inaccessible: Vec<String>,
}

/// The room type carried by a remote summary (`room_type` wins; the federation
/// spelling is `type`).
fn remote_room_type(room: &JsonValue) -> Option<&str> {
    room.get("room_type")
        .or_else(|| room.get("type"))
        .and_then(JsonValue::as_str)
}

/// Normalise one remote room summary into a hierarchy chunk.
fn remote_room_from_summary(mut room: JsonValue) -> Option<SpaceHierarchyRoomsChunk> {
    if room.get("join_rule").is_none() {
        room["join_rule"] = json!("invite");
    }
    if room.get("room_type").is_none()
        && let Some(room_type) = room.get("type").cloned()
    {
        room["room_type"] = room_type;
    }
    if room.get("children_state").is_none() {
        room["children_state"] = json!([]);
    }
    serde_json::from_value(room).ok()
}

/// Synapse `_get_room_hierarchy`'s federation arm: fetch a remote child's
/// direct summary. Servers come from the queue entry's `via` (then the room's
/// own server), deduped and capped like Synapse's `MAX_SERVERS_PER_SPACE`;
/// each is tried in turn. `None` means nobody could detail the room (404 or a
/// transport failure), in which case it is omitted like any other room the
/// responder cannot describe.
pub(crate) async fn remote_hierarchy(
    ctx: &Ctx,
    room_id: &RoomId,
    via: &[String],
    suggested_only: bool,
    local_server: &str,
) -> Result<Option<RemoteHierarchy>> {
    let mut servers: Vec<String> = Vec::new();
    for server in via {
        if server != local_server && !servers.contains(server) {
            servers.push(server.clone());
        }
    }
    if let Some(server) = room_id.server_name() {
        let server = server.as_str().to_owned();
        if server != local_server && !servers.contains(&server) {
            servers.push(server);
        }
    }
    servers.truncate(MAX_SERVERS_PER_SPACE);

    let uri = format!(
        "/_matrix/federation/v1/hierarchy/{}?suggested_only={}",
        encode_component(room_id.as_str()),
        suggested_only
    );
    for server in servers {
        let server = server.as_str();
        let (status, bytes) = match federation_get(ctx, server, &uri).await {
            Ok(reply) => reply,
            Err(error) => {
                tracing::warn!(%room_id, %server, %error, "remote hierarchy");
                continue;
            }
        };
        if status != 200 {
            tracing::info!(%room_id, %server, %status, "remote hierarchy");
            continue;
        }
        let Ok(value) = serde_json::from_slice::<JsonValue>(&bytes) else {
            tracing::info!(%room_id, %server, "remote hierarchy returned invalid JSON");
            continue;
        };
        let Some(room) = value.get("room").cloned() else {
            tracing::info!(%room_id, %server, "remote hierarchy has no room");
            continue;
        };
        let Some(chunk) = remote_room_from_summary(room) else {
            tracing::info!(%room_id, %server, "remote hierarchy room summary is malformed");
            continue;
        };
        let children_state = chunk.children_state.clone();
        let children = value
            .get("children")
            .and_then(JsonValue::as_array)
            .map(|children| {
                children
                    .iter()
                    .filter_map(|child| {
                        let room_id = child.get("room_id").and_then(JsonValue::as_str)?;
                        Some((room_id.to_owned(), child.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let other_servers = value
            .get("other_servers")
            .and_then(JsonValue::as_array)
            .map(|values| string_list(values))
            .unwrap_or_default();
        let inaccessible = value
            .get("inaccessible_children")
            .and_then(JsonValue::as_array)
            .map(|values| string_list(values))
            .unwrap_or_default();
        return Ok(Some(RemoteHierarchy {
            room: chunk,
            children_state,
            children,
            other_servers,
            inaccessible,
        }));
    }
    Ok(None)
}

fn string_list(values: &[JsonValue]) -> Vec<String> {
    values
        .iter()
        .filter_map(JsonValue::as_str)
        .map(str::to_owned)
        .collect()
}

/// Synapse `_is_local_room_accessible` (the requester half): publicly
/// joinable, world readable, or the requester is joined/invited. Restricted
/// join rules grant access when the user is in one of the allowed rooms.
pub(crate) async fn local_room_accessible(
    ctx: &Ctx,
    room_id: &RoomId,
    requester: &str,
) -> Result<bool> {
    let state = current_state_contents(ctx, room_id.as_str()).await?;
    if state.is_empty() {
        // Unknown room: a pending invite still counts (Synapse).
        let invite = rooms_repo::get_invite_for_local_user_in_room(
            &ctx.database,
            requester,
            room_id.as_str(),
        )
        .await
        .map_err(db)?;
        return Ok(invite.is_some());
    }

    let rule = join_rule(&state);
    if matches!(
        rule,
        Some("public") | Some("knock") | Some("knock_restricted")
    ) {
        return Ok(true);
    }
    if history_visibility(&state) == Some("world_readable") {
        return Ok(true);
    }

    let member = state
        .get(&("m.room.member".to_owned(), requester.to_owned()))
        .and_then(|content| content.get("membership"))
        .and_then(JsonValue::as_str);
    if matches!(member, Some("join") | Some("invite")) {
        return Ok(true);
    }

    // Restricted join rules: allowed rooms the user actually shares.
    if matches!(rule, Some("restricted") | Some("knock_restricted")) {
        let allowed_rooms = restricted_allowed_rooms(
            state
                .get(&("m.room.join_rules".to_owned(), String::new()))
                .cloned()
                .unwrap_or(JsonValue::Null),
        );
        for allowed in allowed_rooms {
            let membership = rooms_repo::get_local_current_membership_for_user_in_room(
                &ctx.database,
                requester,
                &allowed,
            )
            .await
            .map_err(db)?;
            if matches!(
                membership
                    .as_ref()
                    .map(|(_, membership)| membership.as_str()),
                Some("join") | Some("invite")
            ) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `allow[].room_id` entries of a restricted join-rule event (Synapse
/// `EventAuthHandler.get_rooms_that_allow_join`).
fn restricted_allowed_rooms(content: JsonValue) -> Vec<String> {
    content
        .get("allow")
        .and_then(JsonValue::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter(|rule| {
                    rule.get("type").and_then(JsonValue::as_str) == Some("m.room_membership")
                })
                .filter_map(|rule| {
                    rule.get("room_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Synapse `_summarize_local_room` + `_build_room_entry`: the room summary
/// plus its stripped `m.space.child` events (empty for non-spaces).
async fn summarize_local_room(
    ctx: &Ctx,
    room_id: &RoomId,
    requester: &str,
    suggested_only: bool,
) -> Result<Option<(SpaceHierarchyRoomsChunk, Vec<Raw<HierarchySpaceChildEvent>>)>> {
    if !local_room_accessible(ctx, room_id, requester).await? {
        return Ok(None);
    }
    let summary = build_room_summary(ctx, room_id).await?;
    let is_space = summary.room_type.as_ref().map(|ty| ty.as_str()) == Some("m.space");
    let mut children_state = Vec::new();
    if is_space {
        children_state = child_events(ctx, room_id, suggested_only).await?;
    }
    Ok(Some((
        SpaceHierarchyRoomsChunk::new(summary, children_state.clone()),
        children_state,
    )))
}

/// Synapse `_build_room_entry` — the `RoomSummary` of the hierarchy chunk,
/// with `allowed_room_ids` folded into `join_rule` for restricted rooms.
async fn build_room_summary(ctx: &Ctx, room_id: &RoomId) -> Result<RoomSummary> {
    let state = current_state_contents(ctx, room_id.as_str()).await?;
    let stats = rooms_repo::get_room_with_stats(&ctx.database, room_id.as_str())
        .await
        .map_err(db)?;
    let joined_members = stats
        .as_ref()
        .map(|stats| stats.joined_members)
        .unwrap_or(0);
    let guest_can_join = state
        .get(&("m.room.guest_access".to_owned(), String::new()))
        .and_then(|content| content.get("guest_access"))
        .and_then(JsonValue::as_str)
        == Some("can_join");
    let world_readable = history_visibility(&state) == Some("world_readable");
    let rule = join_rule_summary(
        state
            .get(&("m.room.join_rules".to_owned(), String::new()))
            .cloned()
            .unwrap_or(JsonValue::Null),
    );
    let mut summary = RoomSummary::new(
        room_id.to_owned(),
        rule,
        guest_can_join,
        (joined_members.max(0) as u32).into(),
        world_readable,
    );
    summary.name = stats.as_ref().and_then(|stats| stats.name.clone());
    summary.topic = stats.as_ref().and_then(|stats| stats.topic.clone());
    summary.canonical_alias = stats
        .as_ref()
        .and_then(|stats| stats.canonical_alias.as_deref())
        .and_then(|alias| alias.try_into().ok());
    summary.avatar_url = state
        .get(&("m.room.avatar".to_owned(), String::new()))
        .and_then(|content| content.get("url"))
        .and_then(JsonValue::as_str)
        .map(Into::into);
    summary.room_type = state
        .get(&("m.room.create".to_owned(), String::new()))
        .and_then(|content| content.get("type"))
        .and_then(JsonValue::as_str)
        .map(RoomType::from);
    summary.room_version = stats
        .as_ref()
        .and_then(|stats| stats.room_version.as_deref())
        .and_then(|version| version.try_into().ok())
        .or_else(|| {
            state
                .get(&("m.room.create".to_owned(), String::new()))
                .and_then(|content| content.get("room_version"))
                .and_then(JsonValue::as_str)
                .and_then(|version| version.try_into().ok())
        });
    summary.encryption = state
        .get(&("m.room.encryption".to_owned(), String::new()))
        .and_then(|content| content.get("algorithm"))
        .and_then(JsonValue::as_str)
        .and_then(|algorithm| serde_json::from_value(json!(algorithm)).ok());
    Ok(summary)
}

/// `m.room.join_rules` content → the summary form (with `allowed_room_ids`
/// extracted from `allow[]`, Synapse `RestrictedSummary`).
fn join_rule_summary(content: JsonValue) -> JoinRuleSummary {
    let rule = content
        .get("join_rule")
        .and_then(JsonValue::as_str)
        .unwrap_or("invite")
        .to_owned();
    match rule.as_str() {
        "invite" => JoinRuleSummary::Invite,
        "knock" => JoinRuleSummary::Knock,
        "private" => JoinRuleSummary::Private,
        "public" => JoinRuleSummary::Public,
        "restricted" | "knock_restricted" => {
            let allowed = restricted_allowed_rooms(content);
            let summary = RestrictedSummary::new(
                allowed
                    .into_iter()
                    .filter_map(|room_id| room_id.try_into().ok())
                    .collect(),
            );
            if rule == "restricted" {
                JoinRuleSummary::Restricted(summary)
            } else {
                JoinRuleSummary::KnockRestricted(summary)
            }
        }
        other => JoinRuleSummary::from(JoinRuleKind::from(other)),
    }
}

/// Synapse `_get_child_events` + `_is_suggested_child_event` +
/// `_has_valid_via` + `_child_events_comparison_key`: the sorted, stripped
/// `m.space.child` state events of a space.
async fn child_events(
    ctx: &Ctx,
    room_id: &RoomId,
    suggested_only: bool,
) -> Result<Vec<Raw<HierarchySpaceChildEvent>>> {
    let ids =
        state_repo::get_current_state_ids(&ctx.database, room_id.as_str(), Default::default())
            .await
            .map_err(db)?;
    let child_ids: Vec<String> = ids
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.space.child")
        .map(|(_, event_id)| event_id.to_string())
        .collect();
    let events = events_repo::get_events_as_list(&ctx.database, &child_ids)
        .await
        .map_err(db)?;

    let mut children = Vec::new();
    for stored in events.into_iter().flatten() {
        let json = crate::message::wire_stored(&stored, &Default::default())?;
        if !has_valid_via(&json) {
            continue;
        }
        if suggested_only && !is_suggested_child(&json) {
            continue;
        }
        children.push((child_order_key(&json), json));
    }
    children.sort_by(|(left, left_json), (right, right_json)| {
        left.cmp(right).then_with(|| {
            let left_room = left_json
                .get("state_key")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let right_room = right_json
                .get("state_key")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            left_room.cmp(right_room)
        })
    });

    let mut out = Vec::with_capacity(children.len());
    for (_, json) in children {
        let mut stripped = Map::new();
        for field in ["type", "state_key", "content", "sender", "origin_server_ts"] {
            if let Some(value) = json.get(field) {
                stripped.insert(field.to_owned(), value.clone());
            }
        }
        let raw = serde_json::value::to_raw_value(&JsonValue::Object(stripped))
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        out.push(Raw::from_json(raw));
    }
    Ok(out)
}

/// Synapse `_has_valid_via`: a redacted `m.space.child` loses its `via` list
/// and drops out of the hierarchy.
fn has_valid_via(event: &JsonValue) -> bool {
    let Some(via) = event
        .get("content")
        .and_then(|content| content.get("via"))
        .and_then(JsonValue::as_array)
    else {
        return false;
    };
    via.iter().all(|entry| entry.is_string())
}

/// Synapse `_is_suggested_child_event`.
fn is_suggested_child(event: &JsonValue) -> bool {
    event
        .get("content")
        .and_then(|content| content.get("suggested"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
}

/// Synapse `_child_events_comparison_key` — order key (invalid or absent
/// sorts last), then `origin_server_ts`; the room-id tiebreak is applied by
/// the caller. Returns `(order_is_none, order, origin_server_ts)`.
fn child_order_key(event: &JsonValue) -> (bool, Option<String>, i64) {
    let order = event
        .get("content")
        .and_then(|content| content.get("order"))
        .and_then(JsonValue::as_str)
        .filter(|order| order.len() <= 50 && order.chars().all(|c| ('\x20'..='\x7e').contains(&c)))
        .map(str::to_owned);
    let origin_server_ts = event
        .get("origin_server_ts")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    (order.is_none(), order, origin_server_ts)
}

/// `DELETE /_matrix/client/v3/directory/room/{roomAlias}` — deleteRoomAlias
///
/// Synapse: synapse/rest/client/directory.py:DirectoryRoomServlet +
/// synapse/handlers/directory.py:DirectoryHandler.delete_association
pub async fn delete_room_alias(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let room_alias_arg = last_path_arg(request.uri().path());
    let session = require_session(ctx, &request, false).await?;
    let (parts, body) = request.into_parts();
    let request = delete_alias::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&room_alias_arg],
    )
    .map_err(invalid_path_arg)?;
    let room_alias = &request.room_alias;

    ensure_local_alias(ctx, room_alias)?;

    // Application-service requesters take Synapse's
    // `delete_appservice_association` branch: namespace check, then the delete,
    // with no creator / power-level check and no canonical-alias rewrite.
    if let Some(appservice_id) = session.appservice_id.as_deref() {
        let Some(service) = appservice::get_app_service_by_id(&ctx.database, appservice_id)
            .await
            .map_err(db)?
        else {
            return Err(ApiError::unknown_token(false));
        };
        if !appservice::is_room_alias_in_namespace(&service, room_alias.as_str()) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Exclusive,
                "This application service has not reserved this kind of alias",
            ));
        }
        let mapping =
            rooms_repo::get_association_from_room_alias(&ctx.database, room_alias.as_str())
                .await
                .map_err(db)?
                .ok_or_else(|| ApiError::not_found("Unknown room alias"))?;
        if let Some(cluster) = &ctx.cluster {
            cluster
                .release_alias(room_alias.as_str(), &mapping.room_id)
                .await
                .map_err(|error| ApiError::internal_error(format!("alias directory: {error}")))?;
        }
        rooms_repo::delete_room_alias(&ctx.database, room_alias.as_str())
            .await
            .map_err(db)?
            .ok_or_else(|| ApiError::not_found("Unknown room alias"))?;
        let response = delete_alias::v3::Response::new();
        return Ok(response
            .try_into_http_response::<Vec<u8>>()?
            .map(axum::body::Body::from));
    }

    // A missing alias is 404 (Synapse's StoreError-404 path).
    if rooms_repo::get_association_from_room_alias(&ctx.database, room_alias.as_str())
        .await
        .map_err(db)?
        .is_none()
    {
        return Err(ApiError::not_found("Unknown room alias"));
    }
    if !user_can_delete_alias(ctx, room_alias, &session.user_id).await? {
        return Err(ApiError::forbidden(
            "You don't have permission to delete the alias.",
        ));
    }
    if !can_modify_alias(ctx, room_alias, &session.user_id).await? {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Exclusive,
            "This alias is reserved by an application service.",
        ));
    }

    let mapping = rooms_repo::get_association_from_room_alias(&ctx.database, room_alias.as_str())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unknown room alias"))?;
    if let Some(cluster) = &ctx.cluster {
        cluster
            .release_alias(room_alias.as_str(), &mapping.room_id)
            .await
            .map_err(|error| ApiError::internal_error(format!("alias directory: {error}")))?;
    }
    let room_id = rooms_repo::delete_room_alias(&ctx.database, room_alias.as_str())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unknown room alias"))?;

    // Synapse `_update_canonical_alias`: rewrite `m.room.canonical_alias` when
    // it referenced the removed alias (AuthError / ShadowBan failures are
    // logged, not fatal — the mapping is already gone).
    update_canonical_alias_after_delete(ctx, &session, &room_id, room_alias).await;

    let response = delete_alias::v3::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse `DirectoryHandler._update_canonical_alias` (handlers/directory.py:
/// 331-390): when the room's current `m.room.canonical_alias` names the
/// removed alias in `alias` or `alt_aliases`, send a replacement state event
/// with the entry stripped. Failures of the event-creation path (auth,
/// shadow-ban, or a persist fault) are logged and swallowed — Synapse catches
/// `ShadowBanError` and `AuthError` here so a successful delete is not turned
/// into an error.
async fn update_canonical_alias_after_delete(
    ctx: &Ctx,
    session: &Session,
    room_id: &str,
    room_alias: &RoomAliasId,
) {
    let result = async {
        let state = current_state_contents(ctx, room_id).await?;
        let Some(content) = state
            .get(&("m.room.canonical_alias".to_owned(), String::new()))
            .cloned()
        else {
            return Ok::<(), ApiError>(());
        };
        let alias_str = room_alias.as_str();
        let mut new_content = content.clone();
        let mut send_update = false;
        if content.get("alias").and_then(JsonValue::as_str) == Some(alias_str) {
            send_update = true;
            if let Some(object) = new_content.as_object_mut() {
                object.remove("alias");
            }
        }
        let alt_aliases = content.get("alt_aliases").cloned();
        if let Some(JsonValue::Array(aliases)) = alt_aliases {
            let kept: Vec<JsonValue> = aliases
                .iter()
                .filter(|alias| alias.as_str() != Some(alias_str))
                .cloned()
                .collect();
            if kept.len() != aliases.len() {
                send_update = true;
                if let Some(object) = new_content.as_object_mut() {
                    if kept.is_empty() {
                        object.remove("alt_aliases");
                    } else {
                        object.insert("alt_aliases".to_owned(), JsonValue::Array(kept));
                    }
                }
            }
        }
        if !send_update {
            return Ok(());
        }
        crate::message::create_and_send_nonmember_event(
            ctx,
            &crate::message::ClientEventRequest {
                room_id: room_id.to_owned(),
                sender: session.user_id.to_string(),
                device_id: session.device_id.as_ref().map(|id| id.to_string()),
                event_type: "m.room.canonical_alias".to_owned(),
                state_key: Some(String::new()),
                content: new_content,
                txn_id: None,
                origin_server_ts: None,
                redacts: None,
                sticky_duration_ms: None,
            },
        )
        .await?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        tracing::info!(
            %room_id,
            %room_alias,
            %error,
            "failed to update m.room.canonical_alias after alias deletion"
        );
    }
}

/// `GET /_matrix/client/v3/directory/list/room/{roomId}` — getRoomVisibilityOnDirectory
///
/// Synapse: synapse/rest/client/directory.py:ClientDirectoryListServer.on_GET
pub async fn get_room_visibility_on_directory(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let room_id_arg = last_path_arg(request.uri().path());
    let (parts, body) = request.into_parts();
    let request = get_room_visibility::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&room_id_arg],
    )
    .map_err(invalid_path_arg)?;

    let room = rooms_repo::get_room(&ctx.database, request.room_id.as_str())
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Unknown room"))?;
    let visibility = if room.is_public.unwrap_or(false) {
        ruma::api::client::room::Visibility::Public
    } else {
        ruma::api::client::room::Visibility::Private
    };
    let response = get_room_visibility::v3::Response::new(visibility);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/directory/room/{roomAlias}` — getRoomIdByAlias
///
/// Synapse: synapse/rest/client/directory.py:ClientDirectoryServer.on_GET +
/// synapse/handlers/directory.py:DirectoryHandler.get_association
pub async fn get_room_id_by_alias(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let room_alias_arg = last_path_arg(request.uri().path());
    let (parts, body) = request.into_parts();
    let request = get_alias::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&room_alias_arg],
    )
    .map_err(invalid_path_arg)?;
    let room_alias = &request.room_alias;
    let room_id: OwnedRoomId;
    let servers: Vec<OwnedServerName>;

    if room_alias.server_name().as_str() != ctx.config.server_name.as_str() {
        // Synapse `DirectoryHandler.get_association`: the alias's own server
        // answers over federation.
        (room_id, servers) = query_remote_alias(ctx, room_alias).await?;
    } else {
        let mapping = match lookup_alias(ctx, room_alias.as_str()).await? {
            Some(room_id) => Some(room_id),
            None => rooms_repo::get_association_from_room_alias(&ctx.database, room_alias.as_str())
                .await
                .map_err(db)?
                .map(|mapping| mapping.room_id),
        };
        match mapping {
            Some(found) => {
                room_id = found
                    .parse()
                    .map_err(|_| ApiError::internal_error("room_aliases.room_id does not parse"))?;
                servers = hosts_in_room(ctx, room_id.as_str()).await?;
            }
            None => {
                // Synapse `get_association_from_room_alias` falls back to
                // `ApplicationServiceHandler.query_room_alias_exists` on a store
                // miss. A `true` answer only means the AS believes the alias
                // exists, so the store is re-read before answering.
                if appservice_alias_exists(ctx, room_alias.as_str()).await?
                    && let Some(mapping) = rooms_repo::get_association_from_room_alias(
                        &ctx.database,
                        room_alias.as_str(),
                    )
                    .await
                    .map_err(db)?
                {
                    room_id = mapping.room_id.parse().map_err(|_| {
                        ApiError::internal_error("room_aliases.room_id does not parse")
                    })?;
                    servers = hosts_in_room(ctx, room_id.as_str()).await?;
                } else {
                    return Err(ApiError::not_found(format!(
                        "Room alias {room_alias} not found"
                    )));
                }
            }
        }
    }

    let response = get_alias::v3::Response::new(room_id, servers);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/publicRooms` — getPublicRooms
///
/// Synapse: synapse/rest/client/room.py:PublicRoomListRestServlet.on_GET +
/// synapse/handlers/room_list.py:RoomListHandler.get_local_public_room_list
pub async fn get_public_rooms(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let request = get_public_rooms::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;

    // `server` names a remote directory (federation); a foreign name is
    // fetched from that server. Ruma's `OwnedServerName` already rejects
    // malformed names with 400.
    if let Some(server) = &request.server
        && *server != ctx.config.server_name
    {
        let mut uri = String::from("/_matrix/federation/v1/publicRooms");
        let mut params: Vec<String> = Vec::new();
        if let Some(limit) = request.limit {
            let limit = u64::from(limit).min(u64::from(MAX_PUBLIC_ROOMS_IN_RESPONSE));
            params.push(format!("limit={limit}"));
        }
        if let Some(since) = &request.since {
            params.push(format!("since={}", encode_component(since)));
        }
        if !params.is_empty() {
            uri.push('?');
            uri.push_str(&params.join("&"));
        }
        let (status, bytes) = federation_get(ctx, server.as_str(), &uri).await?;
        return match status {
            200 => {
                validate_public_rooms(&bytes)?;
                json_wire_response(bytes)
            }
            404 => Err(ApiError::not_found("Remote public room list not found")),
            400 => Err(ApiError::invalid_param("Invalid public room request")),
            other => Err(bad_gateway(format!(
                "public room list from {server} returned {other}"
            ))),
        };
    }

    let response = local_public_room_list(
        ctx,
        request.limit.map(|limit| u64::from(limit) as u32),
        request.since.as_deref(),
        None,
        false,
        None,
    )
    .await?;
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v3/rooms/{roomId}/aliases` — getLocalAliases
///
/// Synapse: synapse/rest/client/room.py:RoomAliasListServlet +
/// synapse/handlers/directory.py:DirectoryHandler.get_aliases_for_room
pub async fn get_local_aliases(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let room_id_arg = path_arg_before(request.uri().path(), "aliases")?;
    let session = require_session(ctx, &request, false).await?;
    let (parts, body) = request.into_parts();
    let request = room_aliases_api::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&room_id_arg],
    )
    .map_err(invalid_path_arg)?;

    // Server admins bypass the membership check (Synapse
    // `DirectoryHandler.get_aliases_for_room`: `is_server_admin` short-circuits
    // before `check_user_in_room_or_world_readable`).
    let is_admin = crate::idp::permissions::is_server_admin(ctx, session.user_id.as_str()).await?;
    if !is_admin {
        // Members may read; so may everyone when the room is world readable.
        check_user_in_room_or_world_readable(ctx, request.room_id.as_str(), &session.user_id)
            .await?;
    }

    let aliases = rooms_repo::get_aliases_for_room(&ctx.database, request.room_id.as_str())
        .await
        .map_err(db)?;
    let mut out = Vec::with_capacity(aliases.len());
    for alias in aliases {
        match alias.parse::<OwnedRoomAliasId>() {
            Ok(alias) => out.push(alias),
            Err(error) => {
                // A single unparsable row is data corruption, not a 500 for
                // the whole room.
                tracing::warn!(%alias, %error, "room_aliases.room_alias does not parse");
            }
        }
    }
    let response = room_aliases_api::v3::Response::new(out);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `POST /_matrix/client/v3/publicRooms` — queryPublicRooms
///
/// Synapse: synapse/rest/client/room.py:PublicRoomListRestServlet.on_POST
pub async fn query_public_rooms(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    // Guests are allowed here (Synapse `allow_guest=True`).
    let _session = require_session(ctx, &request, true).await?;
    let (parts, body) = request.into_parts();
    let request = get_public_rooms_filtered::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;

    if let Some(server) = &request.server
        && *server != ctx.config.server_name
    {
        // Forward the request shape to the remote `/publicRooms`. The filter
        // and network fields serialize exactly like the federation request
        // body (the network is flattened), so the remote sees the same query.
        let mut body = Map::new();
        if let Some(limit) = request.limit {
            body.insert(
                "limit".to_owned(),
                json!(u64::from(limit).min(u64::from(MAX_PUBLIC_ROOMS_IN_RESPONSE))),
            );
        }
        if let Some(since) = &request.since {
            body.insert("since".to_owned(), json!(since));
        }
        if !request.filter.is_empty() {
            body.insert(
                "filter".to_owned(),
                serde_json::to_value(&request.filter)
                    .map_err(|error| bad_gateway(format!("public room filter: {error}")))?,
            );
        }
        match &request.room_network {
            RoomNetwork::All => {
                body.insert("include_all_networks".to_owned(), json!(true));
            }
            RoomNetwork::ThirdParty(instance) => {
                body.insert(
                    "third_party_instance_id".to_owned(),
                    json!(instance.as_str()),
                );
            }
            _ => {}
        }
        let (status, bytes) = federation_post(
            ctx,
            server.as_str(),
            "/_matrix/federation/v1/publicRooms",
            &JsonValue::Object(body),
        )
        .await?;
        return match status {
            200 => {
                validate_public_rooms(&bytes)?;
                json_wire_response(bytes)
            }
            404 => Err(ApiError::not_found("Remote public room list not found")),
            400 => Err(ApiError::invalid_param("Invalid public room request")),
            other => Err(bad_gateway(format!(
                "public room list from {server} returned {other}"
            ))),
        };
    }

    // `RoomNetwork` is non_exhaustive: list the known shapes and fall back to
    // the CS default (main list only) for anything added later.
    let (include_all_networks, third_party) = match &request.room_network {
        RoomNetwork::Matrix => (false, None),
        RoomNetwork::All => (true, None),
        RoomNetwork::ThirdParty(instance) => (false, Some(instance.as_str())),
        _ => (false, None),
    };
    let response = local_public_room_list(
        ctx,
        request.limit.map(|limit| u64::from(limit) as u32),
        request.since.as_deref(),
        Some(&request.filter),
        include_all_networks,
        third_party,
    )
    .await?;
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// MSC2326 labels on `search_categories.room_events.filter`, which ruma's
/// `RoomEventFilter` does not model. Keep the raw-body rule independent from
/// the typed filter so internal room fan-in can preserve it too.
type SearchLabelFilter = crate::sync::filter::LabelRule;

fn search_label_filter(body: &JsonValue) -> Result<SearchLabelFilter> {
    let Some(filter) = body
        .get("search_categories")
        .and_then(|categories| categories.get("room_events"))
        .and_then(|room_events| room_events.get("filter"))
    else {
        return Ok(SearchLabelFilter::default());
    };
    crate::sync::filter::validate_labels_value(filter)?;
    let (labels, not_labels) = crate::sync::filter::labels_from_value(filter);
    Ok(SearchLabelFilter { labels, not_labels })
}

/// `POST /_matrix/client/v3/search` — search
///
/// Synapse: synapse/rest/client/room.py:SearchRestServlet +
/// synapse/handlers/search.py:SearchHandler.search / _search /
/// _search_by_rank / _search_by_recent / _calculate_event_contexts, over
/// `SearchStore.search_msgs` / `search_rooms` (`repo::events`).
///
/// Hits are visibility-gated through
/// `visibility::filter_and_transform_events_for_client` before they are
/// serialized, exactly as Synapse does; rank and recent orderings split the
/// same way, and `next_batch` continues a recent-ordering cursor.
pub async fn search(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request, false).await?;
    let raw_body = serde_json::from_slice::<JsonValue>(request.body()).ok();
    let raw_room_events = raw_body.as_ref().and_then(|body| {
        body.get("search_categories")
            .and_then(|categories| categories.get("room_events"))
    });
    // Synapse decides "context requested" from the *presence* of the
    // `event_context` key (`room_cat.get("event_context", None)`); ruma
    // collapses absent and default into one value, so the raw body decides.
    let wants_context = raw_room_events
        .and_then(|room_events| room_events.get("event_context"))
        .is_some();
    let label_filter = raw_body
        .as_ref()
        .map(search_label_filter)
        .transpose()?
        .unwrap_or_default();
    let (parts, body) = request.into_parts();
    let request = search_events::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;

    let Some(criteria) = request.search_categories.room_events else {
        // Synapse raises `400 Invalid search query` without `room_events`.
        return Err(bad_request("Invalid search query"));
    };

    // Synapse `SearchHandler.search` validation. Ruma's enums already reject
    // unknown `order_by` values with 400; `group_by` keys are checked here
    // exactly as Synapse does.
    for grouping in &criteria.groupings.group_by {
        if let Some(key) = &grouping.key {
            let key = key.as_str();
            if key != "room_id" && key != "sender" {
                return Err(bad_request(format!("Invalid group by keys: {{\"{key}\"}}")));
            }
        }
    }

    // Synapse's `next_batch` is `base64("{group}\n{key}\n{token}")`.
    let (batch_group, batch_group_key, batch_token) = match request.next_batch.as_deref() {
        Some(batch) => decode_search_batch(batch)?,
        None => (String::new(), String::new(), String::new()),
    };

    let keys: Vec<String> = match &criteria.keys {
        Some(keys) if !keys.is_empty() => keys.iter().map(|key| key.as_str().to_owned()).collect(),
        _ => vec![
            "content.body".to_owned(),
            "content.name".to_owned(),
            "content.topic".to_owned(),
        ],
    };
    let order_by = match criteria.order_by.as_ref() {
        Some(search_events::v3::OrderBy::Recent) => "recent",
        Some(search_events::v3::OrderBy::Rank) | None => "rank",
        Some(other) => {
            return Err(bad_request(format!(
                "Invalid order by: {:?}",
                other.as_str()
            )));
        }
    };
    let limit = criteria
        .filter
        .limit
        .map(|limit| u64::from(limit) as usize)
        .unwrap_or(10);
    let include_state = criteria.include_state.unwrap_or(false);
    let group_keys: Vec<&str> = criteria
        .groupings
        .group_by
        .iter()
        .filter_map(|grouping| grouping.key.as_ref())
        .map(|key| key.as_str())
        .collect();
    let (before_limit, after_limit, include_profile) = if wants_context {
        (
            u64::from(criteria.event_context.before_limit) as usize,
            u64::from(criteria.event_context.after_limit) as usize,
            criteria.event_context.include_profile,
        )
    } else {
        (0, 0, false)
    };

    // Candidates: every room the user currently joins or has left (bans
    // included), minus forgotten rooms. Membership is not authorization —
    // the per-event gate below still decides what each event shows.
    let candidates = crate::membership_projection::rooms_for_user_where_membership_is(
        ctx,
        session.user_id.as_str(),
        &[
            MembershipState::Join,
            MembershipState::Leave,
            MembershipState::Ban,
        ],
    )
    .await?;

    // `filter.rooms` (and a `room_id` batch key) name this page's rooms; their
    // pre-upgrade chain joins the allowed set so old hits survive both the
    // candidate filter and the post-filter inside the gate.
    let mut wanted: Option<HashSet<String>> = None;
    if let Some(rooms) = &criteria.filter.rooms
        && !rooms.is_empty()
    {
        let mut set: HashSet<String> = rooms.iter().map(|room| room.as_str().to_owned()).collect();
        for room in rooms {
            set.extend(predecessor_chain(ctx, room.as_str()).await?);
        }
        wanted = Some(set);
    }
    if batch_group == "room_id" && !batch_group_key.is_empty() {
        let mut set: HashSet<String> = HashSet::from([batch_group_key.clone()]);
        set.extend(predecessor_chain(ctx, &batch_group_key).await?);
        wanted = Some(match wanted {
            Some(mut existing) => {
                existing.extend(set);
                existing
            }
            None => set,
        });
    }
    let mut room_ids: Vec<String> = match &wanted {
        Some(wanted) => candidates
            .into_iter()
            .filter(|room| wanted.contains(room))
            .collect(),
        None => candidates,
    };
    room_ids.sort();
    // The event filter also names rooms (Synapse `Filter.with_room_ids`), so
    // chain rooms must join it or fetched old hits are dropped afterwards.
    let mut event_filter = criteria.filter.clone();
    if let Some(wanted) = &wanted {
        event_filter.rooms = Some(wanted.iter().filter_map(|room| room.parse().ok()).collect());
    }
    if room_ids.is_empty() {
        let mut room_events = search_events::v3::ResultRoomEvents::new();
        room_events.count = Some(0u32.into());
        let mut categories = search_events::v3::ResultCategories::new();
        categories.room_events = room_events;
        let response = search_events::v3::Response::new(categories);
        return Ok(response
            .try_into_http_response::<Vec<u8>>()?
            .map(axum::body::Body::from));
    }

    let mut local_rooms = Vec::new();
    let mut remote_rooms = Vec::new();
    let mut failed_rooms = Vec::new();
    for room_id in room_ids {
        let placement = match &ctx.cluster {
            Some(cluster) => match cluster.directory().get_room(&room_id).await {
                Ok(placement) => placement,
                Err(error) => {
                    tracing::warn!(%error, %room_id, "search placement lookup");
                    failed_rooms.push(room_id.clone());
                    None
                }
            },
            None => None,
        };
        if placement.is_none() {
            failed_rooms.push(room_id.clone());
        }
        match placement {
            Some(placement)
                if ctx
                    .cluster
                    .as_ref()
                    .is_some_and(|cluster| placement.region != cluster.self_region()) =>
            {
                remote_rooms.push((room_id, placement));
            }
            _ => local_rooms.push(room_id),
        }
    }

    // Hits from every placement share one global cursor: each room returns
    // its own top page from the same token, then the union is sorted and cut
    // to `limit` so page N is page N of the union, not of each shard.
    let mut collected: Vec<SearchHitResult> = Vec::new();
    let mut count: u64 = 0;
    let mut highlights: Vec<String> = Vec::new();
    let mut internal_filter = serde_json::to_value(&criteria.filter)
        .map_err(|error| ApiError::internal_error(format!("search filter: {error}")))?;
    if let Some(labels) = &label_filter.labels {
        internal_filter["org.matrix.labels"] = json!(labels);
    }
    if !label_filter.not_labels.is_empty() {
        internal_filter["org.matrix.not_labels"] = json!(label_filter.not_labels);
    }
    for (room_id, placement) in remote_rooms {
        let body = json!({
            "search_term": criteria.search_term,
            "keys": keys,
            "filter": internal_filter,
            "limit": limit,
            "order_by": order_by,
            "batch_group": batch_group,
            "batch_group_key": batch_group_key,
            "batch_token": batch_token,
        });
        let body = serde_json::to_vec(&body)
            .map_err(|error| ApiError::internal_error(format!("search body: {error}")))?;
        match crate::internal::call_search_room(
            ctx,
            &placement.region,
            &room_id,
            placement.fence,
            &session,
            &body,
        )
        .await
        {
            Ok(value) => {
                let tokens: Vec<Option<String>> = value
                    .get("pagination_tokens")
                    .and_then(JsonValue::as_array)
                    .map(|tokens| {
                        tokens
                            .iter()
                            .map(|token| token.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                match serde_json::from_value::<search_events::v3::ResultRoomEvents>(value) {
                    Ok(remote) => {
                        count = count.saturating_add(u64::from(remote.count.unwrap_or_default()));
                        for highlight in remote.highlights {
                            if !highlights.contains(&highlight) {
                                highlights.push(highlight);
                            }
                        }
                        for (index, result) in remote.results.into_iter().enumerate() {
                            push_search_hit(
                                &mut collected,
                                result,
                                tokens.get(index).cloned().flatten(),
                                order_by == "recent",
                            )?;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, %room_id, "remote search JSON");
                        failed_rooms.push(room_id.clone());
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, %room_id, "remote search");
                failed_rooms.push(room_id.clone());
            }
        }
    }
    if !local_rooms.is_empty() {
        let page = if order_by == "rank" {
            search_by_rank(
                ctx,
                &session,
                &local_rooms,
                &criteria.search_term,
                &keys,
                &event_filter,
                &label_filter,
                limit,
                group_keys.clone(),
            )
            .await?
        } else {
            search_by_recent(
                ctx,
                &session,
                &local_rooms,
                &criteria.search_term,
                &keys,
                &event_filter,
                &label_filter,
                limit,
                &batch_group,
                &batch_group_key,
                &batch_token,
                group_keys.clone(),
            )
            .await?
        };
        count = count.saturating_add(u64::from(page.events.count.unwrap_or_default()));
        for highlight in page.events.highlights {
            if !highlights.contains(&highlight) {
                highlights.push(highlight);
            }
        }
        for (index, result) in page.events.results.into_iter().enumerate() {
            push_search_hit(
                &mut collected,
                result,
                page.tokens.get(index).cloned(),
                order_by == "recent",
            )?;
        }
    }

    if order_by == "recent" {
        collected.sort_by(|left, right| {
            right
                .origin_server_ts
                .cmp(&left.origin_server_ts)
                .then_with(|| left.room_id.cmp(&right.room_id))
                .then_with(|| left.event_id.cmp(&right.event_id))
        });
    } else {
        collected.sort_by(|left, right| {
            right
                .rank
                .partial_cmp(&left.rank)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| left.event_id.cmp(&right.event_id))
        });
    }
    collected.truncate(limit);

    let last_token = collected
        .last()
        .and_then(|hit| hit.pagination_token.clone());
    let mut rank_map = BTreeMap::new();
    for hit in &collected {
        rank_map.insert(hit.event_id.clone(), hit.rank);
    }
    let results: Vec<search_events::v3::SearchResult> =
        collected.into_iter().map(|hit| hit.result).collect();
    let mut room_events = search_events::v3::ResultRoomEvents::new();
    room_events.count = Some((count.min(u64::from(u32::MAX)) as u32).into());
    room_events.highlights = highlights;
    if order_by == "recent"
        && results.len() >= limit
        && let Some(token) = &last_token
    {
        let (group, key) = if batch_group.is_empty() {
            ("all", "")
        } else {
            (batch_group.as_str(), batch_group_key.as_str())
        };
        room_events.next_batch = Some(encode_search_batch(group, key, token));
    }
    room_events.groups = build_search_groups(
        &results,
        &rank_map,
        group_keys.clone(),
        (order_by == "recent")
            .then_some(last_token.as_deref())
            .flatten(),
    )?;
    room_events.results = results;

    // Optional per-result context and room state (Synapse
    // `_calculate_event_contexts` + `include_state`).
    if wants_context || include_state {
        let mut contexts = BTreeMap::new();
        let mut state_results: BTreeMap<
            OwnedRoomId,
            Vec<ruma::serde::Raw<ruma::events::AnyStateEvent>>,
        > = BTreeMap::new();
        if wants_context {
            for result in &room_events.results {
                let Some(raw) = &result.result else {
                    continue;
                };
                let event_id = raw
                    .get_field::<String>("event_id")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let room_id = raw
                    .get_field::<String>("room_id")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let Some(context) = search_event_context(
                    ctx,
                    &session,
                    &room_id,
                    &event_id,
                    before_limit,
                    after_limit,
                    include_profile,
                )
                .await?
                else {
                    continue;
                };
                contexts.insert(event_id, context);
            }
        }
        if include_state {
            let mut rooms: HashSet<String> = HashSet::new();
            for result in &room_events.results {
                if let Some(room_id) = result
                    .result
                    .as_ref()
                    .and_then(|raw| raw.get_field::<String>("room_id").ok().flatten())
                {
                    rooms.insert(room_id);
                }
            }
            for room_id in rooms {
                let contents = current_state_contents(ctx, &room_id).await?;
                let mut state_events = Vec::new();
                for ((event_type, state_key), content) in contents {
                    let raw = ruma::serde::Raw::from_json(
                        serde_json::value::to_raw_value(&json!({
                            "type": event_type,
                            "state_key": state_key,
                            "content": content,
                        }))
                        .map_err(|error| ApiError::internal_error(format!("state raw: {error}")))?,
                    );
                    state_events.push(raw);
                }
                state_results.insert(
                    room_id
                        .parse()
                        .map_err(|_| ApiError::internal_error("room_id does not parse"))?,
                    state_events,
                );
            }
        }
        for result in &mut room_events.results {
            if let Some(event_id) = result
                .result
                .as_ref()
                .and_then(|raw| raw.get_field::<String>("event_id").ok().flatten())
                && let Some(context) = contexts.get(&event_id)
            {
                result.context = context.clone();
            }
        }
        room_events.state = state_results;
    }

    let mut categories = search_events::v3::ResultCategories::new();
    categories.room_events = room_events;
    let response = search_events::v3::Response::new(categories);
    let mut value = json!({
        "search_categories": serde_json::to_value(response.search_categories)
            .map_err(|error| ApiError::internal_error(error.to_string()))?,
    });
    value["search_categories"]["room_events"]["org.shitpost.partial"] =
        json!(!failed_rooms.is_empty());
    value["search_categories"]["room_events"]["org.shitpost.failed_rooms"] = json!(failed_rooms);
    Ok(axum::Json(value).into_response())
}

/// Internal fan-in: run one room search on this placement.
pub async fn internal_search_room(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    room_id: &str,
) -> Result<serde_json::Value> {
    let session = crate::internal::session(ctx, request)
        .await?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_room(room_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("Room not found"))?;
    let fence = request
        .headers()
        .get(crate::internal::FENCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| ApiError::internal_error("missing placement fence"))?;
    if fence < placement.fence {
        return Err(ApiError::internal_error("stale placement fence"));
    }
    let body: JsonValue = serde_json::from_slice(request.body())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let term = body["search_term"].as_str().unwrap_or_default().to_owned();
    let keys: Vec<String> = body["keys"]
        .as_array()
        .map(|keys| {
            keys.iter()
                .filter_map(|key| key.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_else(|| vec!["content.body".to_owned()]);
    let raw_filter = body.get("filter").cloned().unwrap_or(JsonValue::Null);
    let filter: ruma::api::client::filter::RoomEventFilter =
        serde_json::from_value(raw_filter.clone()).unwrap_or_default();
    crate::sync::filter::validate_labels_value(&raw_filter)?;
    let (labels, not_labels) = crate::sync::filter::labels_from_value(&raw_filter);
    let label_filter = SearchLabelFilter { labels, not_labels };
    let limit = body["limit"].as_u64().unwrap_or(10) as usize;
    let order_recent = body["order_by"].as_str() == Some("recent");
    let batch_group = body["batch_group"].as_str().unwrap_or_default();
    let batch_group_key = body["batch_group_key"].as_str().unwrap_or_default();
    let batch_token = body["batch_token"].as_str().unwrap_or_default();
    let room = vec![room_id.to_owned()];
    let page = if order_recent {
        search_by_recent(
            ctx,
            &session,
            &room,
            &term,
            &keys,
            &filter,
            &label_filter,
            limit,
            batch_group,
            batch_group_key,
            batch_token,
            Vec::new(),
        )
        .await?
    } else {
        search_by_rank(
            ctx,
            &session,
            &room,
            &term,
            &keys,
            &filter,
            &label_filter,
            limit,
            Vec::new(),
        )
        .await?
    };
    let mut value = serde_json::to_value(page.events)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    value["pagination_tokens"] = json!(page.tokens);
    Ok(value)
}

/// One room search's results plus the cursor token for each result, in
/// result order.
struct SearchPage {
    events: search_events::v3::ResultRoomEvents,
    tokens: Vec<String>,
}

/// One collected hit for the global merge.
struct SearchHitResult {
    rank: f64,
    origin_server_ts: i64,
    room_id: String,
    event_id: String,
    result: search_events::v3::SearchResult,
    pagination_token: Option<String>,
}

/// Pull the merge keys out of one serialized hit and collect it.
fn push_search_hit(
    collected: &mut Vec<SearchHitResult>,
    result: search_events::v3::SearchResult,
    pagination_token: Option<String>,
    recent: bool,
) -> Result<()> {
    let raw = result
        .result
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("search result has no event"))?;
    let event_id = raw
        .get_field::<String>("event_id")
        .ok()
        .flatten()
        .unwrap_or_default();
    let room_id = raw
        .get_field::<String>("room_id")
        .ok()
        .flatten()
        .unwrap_or_default();
    let origin_server_ts = if recent {
        raw.get_field::<i64>("origin_server_ts")
            .ok()
            .flatten()
            .unwrap_or(0)
    } else {
        0
    };
    collected.push(SearchHitResult {
        rank: result.rank.unwrap_or(0.0),
        origin_server_ts,
        room_id,
        event_id,
        result,
        pagination_token,
    });
    Ok(())
}

/// Walk `m.room.create.content.predecessor.room_id` from `room_id`, stopping
/// at an unknown room, a missing/malformed pointer, or a cycle. v12 omits
/// `predecessor.event_id`, so only `room_id` is required (Synapse
/// `get_room_predecessor`).
async fn predecessor_chain(ctx: &Ctx, room_id: &str) -> Result<Vec<String>> {
    let mut chain = Vec::new();
    let mut seen: HashSet<String> = HashSet::from([room_id.to_owned()]);
    let mut current = room_id.to_owned();
    loop {
        let state = current_state_contents(ctx, &current).await?;
        let Some(next) = state
            .get(&("m.room.create".to_owned(), String::new()))
            .and_then(|content| content.get("predecessor"))
            .and_then(|predecessor| predecessor.get("room_id"))
            .and_then(JsonValue::as_str)
        else {
            break;
        };
        let next = next.to_owned();
        if !seen.insert(next.clone()) {
            break;
        }
        if rooms_repo::get_room(&ctx.database, &next)
            .await
            .map_err(db)?
            .is_none()
        {
            break;
        }
        chain.push(next.clone());
        current = next;
    }
    Ok(chain)
}

/// Synapse `_search_by_rank`: one `search_msgs` call, filter + visibility gate,
/// sort by rank, keep `limit`, and group what remains.
#[allow(clippy::too_many_arguments)] // mirrors the Synapse argument set
async fn search_by_rank(
    ctx: &Ctx,
    session: &Session,
    room_ids: &[String],
    search_term: &str,
    keys: &[String],
    filter: &ruma::api::client::filter::RoomEventFilter,
    labels: &SearchLabelFilter,
    limit: usize,
    group_keys: Vec<&str>,
) -> Result<SearchPage> {
    let index = events_repo::search_msgs(&ctx.database, room_ids, search_term, keys)
        .await
        .map_err(db)?;
    let hits: Vec<(StoredEvent, f64)> = index
        .results
        .into_iter()
        .map(|hit| (hit.event, hit.rank))
        .collect();
    let (allowed, rank_map) = gate_and_rank(ctx, session, hits, filter, labels, limit).await?;
    let mut room_events = search_events::v3::ResultRoomEvents::new();
    room_events.count = Some(index.count.into());
    room_events.highlights = index.highlights;
    let (results, tokens) = build_search_results(allowed)?;
    room_events.groups = build_search_groups(&results, &rank_map, group_keys, None)?;
    room_events.results = results;
    Ok(SearchPage {
        events: room_events,
        tokens,
    })
}

/// Synapse `_search_by_recent`: loop `search_rooms` until `limit` allowed
/// events are collected (or five rounds pass), then mint `next_batch`.
#[allow(clippy::too_many_arguments)]
async fn search_by_recent(
    ctx: &Ctx,
    session: &Session,
    room_ids: &[String],
    search_term: &str,
    keys: &[String],
    filter: &ruma::api::client::filter::RoomEventFilter,
    labels: &SearchLabelFilter,
    limit: usize,
    batch_group: &str,
    batch_group_key: &str,
    batch_token: &str,
    group_keys: Vec<&str>,
) -> Result<SearchPage> {
    let mut rank_map: BTreeMap<String, f64> = BTreeMap::new();
    let mut count = 0u32;
    let mut highlights: Vec<String> = Vec::new();
    let mut allowed: Vec<(StoredEvent, f64)> = Vec::new();
    let mut pagination_token = if batch_token.is_empty() {
        None
    } else {
        Some(batch_token.to_owned())
    };
    let mut last_pagination: Option<String> = None;

    for _ in 0..5 {
        if allowed.len() >= limit {
            break;
        }
        let index = events_repo::search_rooms(
            &ctx.database,
            room_ids,
            search_term,
            keys,
            (limit * 2) as u32,
            pagination_token.as_deref(),
        )
        .await
        .map_err(db)?;
        count = index.count;
        for highlight in &index.highlights {
            if !highlights.contains(highlight) {
                highlights.push(highlight.clone());
            }
        }
        let (mut gated, gated_ranks) = gate_and_rank(
            ctx,
            session,
            index
                .results
                .iter()
                .map(|hit| (hit.event.clone(), hit.rank))
                .collect(),
            filter,
            labels,
            limit,
        )
        .await?;
        rank_map.extend(gated_ranks);
        allowed.append(&mut gated);
        allowed.truncate(limit);
        last_pagination = index.results.last().map(|hit| hit.pagination_token.clone());
        if index.results.len() < limit * 2 {
            break;
        }
        pagination_token = last_pagination.clone();
    }

    let mut room_events = search_events::v3::ResultRoomEvents::new();
    room_events.count = Some(count.into());
    room_events.highlights = highlights;
    let (results, tokens) = build_search_results(allowed)?;
    room_events.groups =
        build_search_groups(&results, &rank_map, group_keys, last_pagination.as_deref())?;
    if results.len() >= limit
        && let Some(token) = last_pagination
    {
        // Synapse keeps `next_batch` inside the requested group so a blind
        // continuation does not silently widen the search.
        let (group, key) = if batch_group.is_empty() {
            ("all", "")
        } else {
            (batch_group, batch_group_key)
        };
        room_events.next_batch = Some(encode_search_batch(group, key, &token));
    }
    room_events.results = results;
    Ok(SearchPage {
        events: room_events,
        tokens,
    })
}

/// Filter + visibility-gate raw index hits (Synapse `search_filter.filter` +
/// `filter_and_transform_events_for_client`), sort by descending rank, and
/// truncate to `limit`. Returns the surviving events and their ranks.
async fn gate_and_rank(
    ctx: &Ctx,
    session: &Session,
    hits: Vec<(StoredEvent, f64)>,
    filter: &ruma::api::client::filter::RoomEventFilter,
    labels: &SearchLabelFilter,
    limit: usize,
) -> Result<(Vec<(StoredEvent, f64)>, BTreeMap<String, f64>)> {
    let mut rank_map = BTreeMap::new();
    for (event, rank) in &hits {
        rank_map.insert(event.event.event_id().to_string(), *rank);
    }
    let events: Vec<StoredEvent> = hits.iter().map(|(event, _)| event.clone()).collect();
    let events = apply_room_event_filter(events, filter);
    let events = apply_search_label_filter(ctx, labels, events).await?;
    let events = crate::visibility::filter_events_for_client(
        ctx,
        session.user_id.as_str(),
        events,
        false,
        &HashSet::new(),
    )
    .await?;
    let mut allowed: Vec<(StoredEvent, f64)> = events
        .into_iter()
        .map(|event| {
            let rank = rank_map
                .get(event.event.event_id().as_str())
                .copied()
                .unwrap_or(0.0);
            (event, rank)
        })
        .collect();
    allowed.sort_by(|left, right| {
        right
            .1
            .partial_cmp(&left.1)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    allowed.truncate(limit);
    Ok((allowed, rank_map))
}

/// Apply the same durable-label rule as `/messages` before the page limit.
/// In particular, `not_labels` must remove a hit before the recent cursor is
/// selected, without changing the opaque cursor of the raw SQL page.
async fn apply_search_label_filter(
    ctx: &Ctx,
    labels: &SearchLabelFilter,
    events: Vec<StoredEvent>,
) -> Result<Vec<StoredEvent>> {
    if labels.labels.is_none() && labels.not_labels.is_empty() {
        return Ok(events);
    }
    if labels
        .labels
        .as_deref()
        .is_some_and(|allowed| allowed.is_empty())
    {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        let event_labels =
            events_repo::get_labels_for_event(&ctx.database, event.event.event_id().as_str())
                .await
                .map_err(db)?;
        if labels.matches(&event_labels) {
            out.push(event);
        }
    }
    Ok(out)
}

/// Synapse `Filter.filter` reduced to the `RoomEventFilter` fields that
/// exclude events (types, senders, rooms, and the URL filter).
fn apply_room_event_filter(
    events: Vec<StoredEvent>,
    filter: &ruma::api::client::filter::RoomEventFilter,
) -> Vec<StoredEvent> {
    events
        .into_iter()
        .filter(|event| {
            let json = match crate::message::wire_stored(event, &Default::default()) {
                Ok(json) => json,
                Err(_) => return false,
            };
            let event_type = json.get("type").and_then(JsonValue::as_str).unwrap_or("");
            let sender = json.get("sender").and_then(JsonValue::as_str).unwrap_or("");
            let room_id = json
                .get("room_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if !filter.not_types.is_empty() && filter.not_types.iter().any(|t| t == event_type) {
                return false;
            }
            if let Some(types) = &filter.types
                && !types.is_empty()
                && !types.iter().any(|t| t == event_type)
            {
                return false;
            }
            if filter.not_senders.iter().any(|s| s.as_str() == sender) {
                return false;
            }
            if let Some(senders) = &filter.senders
                && !senders.is_empty()
                && !senders.iter().any(|s| s.as_str() == sender)
            {
                return false;
            }
            if filter.not_rooms.iter().any(|r| r.as_str() == room_id) {
                return false;
            }
            if let Some(rooms) = &filter.rooms
                && !rooms.is_empty()
                && !rooms.iter().any(|r| r.as_str() == room_id)
            {
                return false;
            }
            if let Some(ruma::api::client::filter::UrlFilter::EventsWithUrl) = filter.url_filter {
                let has_url = json
                    .get("content")
                    .and_then(|content| content.get("url"))
                    .is_some();
                if !has_url {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Serialize allowed events into the response's `results` list.
fn build_search_results(
    allowed: Vec<(StoredEvent, f64)>,
) -> Result<(Vec<search_events::v3::SearchResult>, Vec<String>)> {
    let mut results = Vec::with_capacity(allowed.len());
    let mut tokens = Vec::with_capacity(allowed.len());
    for (event, rank) in allowed {
        let json = crate::message::wire_stored(&event, &Default::default())?;
        let origin_server_ts = json
            .get("origin_server_ts")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0);
        tokens.push(format!("{origin_server_ts},{}", event.stream_ordering));
        let raw = ruma::serde::Raw::from_json(
            serde_json::value::to_raw_value(&json)
                .map_err(|error| ApiError::internal_error(format!("event raw: {error}")))?,
        );
        let mut result = search_events::v3::SearchResult::new();
        result.rank = Some(rank);
        result.result = Some(raw);
        results.push(result);
    }
    Ok((results, tokens))
}

/// Synapse's `groups` block: `room_id` / `sender` buckets of event ids, each
/// carrying the group's `order` (rank orderings only).
fn build_search_groups(
    results: &[search_events::v3::SearchResult],
    rank_map: &BTreeMap<String, f64>,
    group_keys: Vec<&str>,
    pagination_token: Option<&str>,
) -> Result<search_events::v3::ResultGroupMapsByGroupingKey> {
    use search_events::v3::{ResultGroup, ResultGroupMap, ResultGroupMapsByGroupingKey};

    let mut out = ResultGroupMapsByGroupingKey::new();
    if group_keys.is_empty() {
        return Ok(out);
    }
    let mut by_room: BTreeMap<String, ResultGroup> = BTreeMap::new();
    let mut by_sender: BTreeMap<String, ResultGroup> = BTreeMap::new();
    for result in results {
        let Some(raw) = &result.result else {
            continue;
        };
        let event_id = raw
            .get_field::<String>("event_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let room_id = raw
            .get_field::<String>("room_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let sender = raw
            .get_field::<String>("sender")
            .ok()
            .flatten()
            .unwrap_or_default();
        let rank = rank_map
            .get(event_id.as_str())
            .copied()
            .map(|rank| rank as u32)
            .unwrap_or(0);
        if group_keys.contains(&"room_id") {
            let group = by_room.entry(room_id.clone()).or_insert_with(|| {
                let mut group = ResultGroup::new();
                group.order = Some(rank.into());
                group
            });
            group.results.push(
                event_id
                    .parse()
                    .map_err(|_| ApiError::internal_error("event_id does not parse"))?,
            );
            if let Some(token) = pagination_token {
                group.next_batch = Some(encode_search_batch("room_id", &room_id, token));
            }
        }
        if group_keys.contains(&"sender") {
            let group = by_sender.entry(sender.clone()).or_insert_with(|| {
                let mut group = ResultGroup::new();
                group.order = Some(rank.into());
                group
            });
            group.results.push(
                event_id
                    .parse()
                    .map_err(|_| ApiError::internal_error("event_id does not parse"))?,
            );
        }
    }
    if !by_room.is_empty() {
        let mut map = BTreeMap::new();
        for (room_id, group) in by_room {
            map.insert(
                room_id
                    .parse()
                    .map_err(|_| ApiError::internal_error("room_id does not parse"))?,
                group,
            );
        }
        out.insert(ResultGroupMap::RoomId(map));
    }
    if !by_sender.is_empty() {
        let mut map = BTreeMap::new();
        for (sender, group) in by_sender {
            map.insert(
                sender
                    .parse()
                    .map_err(|_| ApiError::internal_error("sender does not parse"))?,
                group,
            );
        }
        out.insert(ResultGroupMap::Sender(map));
    }
    Ok(out)
}

/// Synapse `_calculate_event_contexts`: the events around one hit, gated
/// through the same visibility cut. `start` / `end` are the room stream tokens
/// of the chunk.
async fn search_event_context(
    ctx: &Ctx,
    session: &Session,
    room_id: &str,
    event_id: &str,
    before_limit: usize,
    after_limit: usize,
    include_profile: bool,
) -> Result<Option<search_events::v3::EventContextResult>> {
    let Ok(room_id) = room_id.parse::<OwnedRoomId>() else {
        return Ok(None);
    };
    let Some(here) = events_repo::get_event(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let mut context = search_events::v3::EventContextResult::new();
    if before_limit > 0 {
        let (before, _token, _) = events_repo::paginate_room_events_by_stream_ordering(
            &ctx.database,
            room_id.as_str(),
            &shitpost_core::RoomStreamToken::live(here.stream_ordering),
            None,
            ruma::api::Direction::Backward,
            before_limit as i64,
        )
        .await
        .map_err(db)?;
        let before = crate::visibility::filter_events_for_client(
            ctx,
            session.user_id.as_str(),
            before,
            false,
            &HashSet::new(),
        )
        .await?;
        context.events_before = serialize_timeline_events(before)?;
        context.start = Some(format!("s{}", here.stream_ordering));
    }
    if after_limit > 0 {
        let (after, _token, _) = events_repo::paginate_room_events_by_stream_ordering(
            &ctx.database,
            room_id.as_str(),
            &shitpost_core::RoomStreamToken::live(here.stream_ordering.saturating_add(1)),
            None,
            ruma::api::Direction::Forward,
            after_limit as i64,
        )
        .await
        .map_err(db)?;
        let after = crate::visibility::filter_events_for_client(
            ctx,
            session.user_id.as_str(),
            after,
            false,
            &HashSet::new(),
        )
        .await?;
        context.events_after = serialize_timeline_events(after)?;
        context.end = Some(format!("s{}", here.stream_ordering.saturating_add(1)));
    }
    if include_profile {
        // Historical profile lookups need the per-event state cut; the
        // current profile is the local-only stand-in.
        let sender = here.event.sender().to_owned();
        let profile = accounts::get_profileinfo(&ctx.database, sender.as_str()).await?;
        let mut user = search_events::v3::UserProfile::new();
        user.displayname = profile.display_name;
        user.avatar_url = profile.avatar_url.map(Into::into);
        context.profile_info.insert(sender, user);
    }
    Ok(Some(context))
}

fn serialize_timeline_events(
    events: Vec<StoredEvent>,
) -> Result<Vec<ruma::serde::Raw<ruma::events::AnyTimelineEvent>>> {
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        let json = crate::message::wire_stored(&event, &Default::default())?;
        out.push(ruma::serde::Raw::from_json(
            serde_json::value::to_raw_value(&json)
                .map_err(|error| ApiError::internal_error(format!("event raw: {error}")))?,
        ));
    }
    Ok(out)
}

/// Synapse's `next_batch` codec: `base64("{group}\n{key}\n{token}")`.
fn encode_search_batch(group: &str, key: &str, token: &str) -> String {
    base64_unpadded(format!("{group}\n{key}\n{token}").as_bytes())
}

fn decode_search_batch(batch: &str) -> Result<(String, String, String)> {
    let bytes = base64_unpadded_decode(batch).ok_or_else(|| bad_request("Invalid batch"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad_request("Invalid batch"))?;
    let mut parts = text.splitn(3, '\n');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(group), Some(key), Some(token)) => {
            Ok((group.to_owned(), key.to_owned(), token.to_owned()))
        }
        _ => Err(bad_request("Invalid batch")),
    }
}

/// `POST /_matrix/client/v3/user_directory/search` — searchUserDirectory
///
/// Synapse: synapse/rest/client/user_directory.py:UserDirectorySearchRestServlet +
/// synapse/handlers/user_directory.py:UserDirectoryHandler.search_users
pub async fn search_user_directory(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request, false).await?;
    if session.is_guest {
        // Synapse `allow_guest=False`.
        return Err(ApiError::forbidden("Guest access is disabled"));
    }
    // Synapse `rc_user_directory` (0.016/s, burst 200) — `request_ratelimiter`
    // keyed on the requester.
    rate_limit(ctx, &format!("userdir:{}", session.user_id), 200, 0.016).await?;
    let (parts, body) = request.into_parts();
    let request = search_users::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;

    // Synapse clamps to [0, 50] around the default of 10; the configured
    // `user_directory.limit` is the deployment's own ceiling.
    let limit = u64::from(request.limit)
        .min(50)
        .min(u64::from(ctx.config.user_directory.limit)) as u32;
    let opts = directory_repo::SearchUserDirOpts {
        search_all_users: ctx.config.user_directory.search_all_users,
        prefer_local_users: ctx.config.user_directory.prefer_local_users,
        server_name: ctx.config.server_name.to_string(),
        ..Default::default()
    };
    let result = directory_repo::search_user_dir_with_opts(
        &ctx.database,
        session.user_id.as_str(),
        &request.search_term,
        limit,
        ctx.config.user_directory.show_locked_users,
        &opts,
    )
    .await
    .map_err(db)?;

    let mut users = Vec::with_capacity(result.results.len());
    for profile in result.results {
        let Ok(user_id) = profile.user_id.parse::<OwnedUserId>() else {
            tracing::warn!(user_id = %profile.user_id, "user_directory.user_id does not parse");
            continue;
        };
        let mut user = search_users::v3::User::new(user_id);
        user.display_name = profile.display_name;
        user.avatar_url = profile.avatar_url.map(Into::into);
        users.push(user);
    }
    let response = search_users::v3::Response::new(users, result.limited);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `PUT /_matrix/client/v3/directory/list/room/{roomId}` — setRoomVisibilityOnDirectory
///
/// Synapse: synapse/rest/client/directory.py:ClientDirectoryListServer.on_PUT +
/// synapse/handlers/directory.py:DirectoryHandler.edit_published_room_list
///
/// Ends at `store.set_room_is_public` and nothing else: the published-room-list
/// flag is independent of the user-directory share tables. Synapse's share
/// rows are state-derived (`join_rule == public` OR
/// `history_visibility == world_readable`, `is_room_world_readable_or_publicly_joinable`)
/// and are maintained from `m.room.join_rules` / `m.room.history_visibility` /
/// membership changes — `set_room_is_public` never touches them, so publishing
/// an invite-only room does not make its members searchable by strangers.
pub async fn set_room_visibility_on_directory(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let room_id_arg = last_path_arg(request.uri().path());
    let session = require_session(ctx, &request, false).await?;
    let (parts, body) = request.into_parts();
    let request = set_room_visibility::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&room_id_arg],
    )
    .map_err(invalid_path_arg)?;

    if session.is_guest {
        return Err(ApiError::forbidden(
            "Guests cannot edit the published room list",
        ));
    }
    // Synapse: publishing with `enable_room_list_search: false` is 403. The
    // port's `Config` has no roomdirectory section; Synapse's default is on.
    let making_public = request.visibility == ruma::api::client::room::Visibility::Public;

    let room_id = request.room_id.as_str();
    if rooms_repo::get_room(&ctx.database, room_id)
        .await
        .map_err(db)?
        .is_none()
    {
        return Err(ApiError::not_found("Unknown room"));
    }
    if !user_can_send_canonical_alias(ctx, room_id, &session.user_id).await? {
        return Err(ApiError::forbidden(
            "This server requires you to be a moderator in the room to edit its room list entry",
        ));
    }

    // Synapse's `edit_published_room_list` ends at `store.set_room_is_public`:
    // the published flag alone. The user-directory share tables are maintained
    // from state (`repo::directory::resync_room_share_rows` on
    // `m.room.join_rules` / `m.room.history_visibility`, and
    // `track_user_joined_room` / `handle_remove_user_from_room` on membership).
    directory_repo::set_room_is_public(&ctx.database, room_id, making_public)
        .await
        .map_err(db)?;

    let response = set_room_visibility::v3::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `PUT /_matrix/client/v3/directory/room/{roomAlias}` — setRoomAlias
///
/// Synapse: synapse/rest/client/directory.py:ClientDirectoryServer.on_PUT +
/// synapse/handlers/directory.py:DirectoryHandler.create_association
pub async fn set_room_alias(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let room_alias_arg = last_path_arg(request.uri().path());
    let session = require_session(ctx, &request, false).await?;
    let (parts, body) = request.into_parts();
    let request = create_alias::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[&room_alias_arg],
    )
    .map_err(invalid_path_arg)?;
    let room_alias = &request.room_alias;

    if room_alias.as_str().len() > MAX_ALIAS_LENGTH {
        return Err(ApiError::invalid_param(format!(
            "Can't create aliases longer than {MAX_ALIAS_LENGTH} characters"
        )));
    }
    ensure_local_alias(ctx, room_alias)?;

    let room_id = request.room_id.as_str();
    if rooms_repo::get_room(&ctx.database, room_id)
        .await
        .map_err(db)?
        .is_none()
    {
        return Err(bad_request("Room does not exist"));
    }

    // Synapse `create_association`: an application-service requester may only
    // touch aliases inside its own namespaces (and skips the membership gate).
    if let Some(appservice_id) = session.appservice_id.as_deref() {
        let Some(service) = appservice::get_app_service_by_id(&ctx.database, appservice_id)
            .await
            .map_err(db)?
        else {
            return Err(ApiError::unknown_token(false));
        };
        if !appservice::is_room_alias_in_namespace(&service, room_alias.as_str()) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Exclusive,
                "This application service has not reserved this kind of alias.",
            ));
        }
    } else {
        // Synapse `require_membership_for_aliases` (default true): non-admins
        // must be in the room. Server admins are exempt.
        let is_admin =
            crate::idp::permissions::is_server_admin(ctx, session.user_id.as_str()).await?;
        if !is_admin {
            let rooms = rooms_repo::get_rooms_for_user(&ctx.database, session.user_id.as_str())
                .await
                .map_err(db)?;
            if !rooms.contains(room_id) {
                return Err(ApiError::forbidden(
                    "You must be in the room to create an alias for it",
                ));
            }
        }

        // An exclusive lock on the alias blocks non-AS users
        // (Synapse `can_modify_alias`).
        if !can_modify_alias(ctx, room_alias, &session.user_id).await? {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Exclusive,
                "This alias is reserved by an application service.",
            ));
        }
    }

    reserve_alias(ctx, room_alias.as_str(), room_id).await?;
    match rooms_repo::create_room_alias_association(
        &ctx.database,
        room_alias.as_str(),
        room_id,
        session.user_id.as_str(),
    )
    .await
    {
        Ok(()) => {}
        Err(error) if is_unique_violation(&error) => {
            // Synapse `create_room_alias_association`'s IntegrityError path.
            release_alias(ctx, room_alias.as_str(), room_id).await;
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                ErrorKind::RoomInUse,
                format!("Room alias {room_alias} already exists"),
            ));
        }
        Err(error) => {
            release_alias(ctx, room_alias.as_str(), room_id).await;
            return Err(db(error));
        }
    }

    let response = create_alias::v3::Response::new();
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

pub(crate) async fn reserve_alias(ctx: &Ctx, alias: &str, room_id: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    match cluster.reserve_alias(alias, room_id).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorKind::RoomInUse,
            format!("Room alias {alias} already exists"),
        )),
        Err(error) => Err(ApiError::internal_error(format!(
            "alias directory: {error}"
        ))),
    }
}

pub(crate) async fn release_alias(ctx: &Ctx, alias: &str, room_id: &str) {
    if let Some(cluster) = &ctx.cluster
        && let Err(error) = cluster.release_alias(alias, room_id).await
    {
        tracing::warn!(%error, %alias, %room_id, "release alias");
    }
}

async fn lookup_alias(ctx: &Ctx, alias: &str) -> Result<Option<String>> {
    if let Some(cluster) = &ctx.cluster {
        return cluster
            .resolve_alias(alias)
            .await
            .map_err(|error| ApiError::internal_error(format!("alias directory: {error}")));
    }
    Ok(None)
}

/// Both backends report a duplicate-key insert as a DB error whose message
/// names the constraint; the repo layer surfaces it unchanged.
fn is_unique_violation(error: &DbErr) -> bool {
    let message = match error {
        DbErr::Exec(runtime) | DbErr::Conn(runtime) => runtime.to_string(),
        DbErr::Custom(message) => message.clone(),
        other => other.to_string(),
    }
    .to_ascii_lowercase();
    message.contains("unique") || message.contains("duplicate")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;
    use base64::Engine as _;
    use ruma::user_id;
    use shitpost_cluster::Cluster;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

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

    /// A context that can sign federation requests, with `http://` transport.
    async fn federated_ctx() -> Ctx {
        let mut ctx = test_ctx().await;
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

    type SeenRequests = Arc<Mutex<Vec<(String, String, String)>>>;

    /// Serve canned `(status, body)` replies in-process; capture each request.
    async fn spawn_server(
        responder: impl Fn(&str, &str, &str, &str) -> (u16, String) + Send + Sync + Clone + 'static,
    ) -> (String, SeenRequests) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_name = format!("127.0.0.1:{port}");
        let seen: SeenRequests = Arc::new(Mutex::new(Vec::new()));
        let seen_server = seen.clone();
        let name = server_name.clone();
        let app = axum::Router::new().fallback(move |request: http::Request<axum::body::Body>| {
            let responder = responder.clone();
            let seen = seen_server.clone();
            let name = name.clone();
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
                let (status, response) = responder(&name, &method, &uri, &body);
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

    static STREAM_ORDERING: AtomicU64 = AtomicU64::new(1);
    static TOKEN_ID: AtomicU64 = AtomicU64::new(1);

    /// Strip `--` comments and split on `;`, like the repo-layer tests.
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

    async fn test_ctx() -> Ctx {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let database = Database::connect(options).await.expect("connect");
        for migration in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0230_identity.sql"),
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
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
        ] {
            for statement in split_sql(migration) {
                database
                    .execute_unprepared(&statement)
                    .await
                    .expect("migration");
            }
        }

        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig {
                max_upload_size: 50 * 1024 * 1024,
                dynamic_thumbnails: false,
                url_preview_enabled: false,
                ..Default::default()
            },
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, database).await.unwrap()
    }

    /// Seed a `users` row (the auth join needs it — Synapse `_query_for_auth`
    /// INNER JOINs `users`) plus an `access_tokens` row, and return the opaque
    /// token. The row is the authority (`docs/ARCHITECTURE.md`), so the test
    /// inserts it the way `shitpost_access_token::issue` does — with an
    /// explicit id, because the `id` column has no SQLite auto-increment.
    async fn login(ctx: &Ctx, user_id: &UserId) -> String {
        let id = TOKEN_ID.fetch_add(1, Ordering::SeqCst);
        let token = format!("test-token-{id}");
        ctx.database
            .execute_unprepared(&format!(
                "INSERT OR IGNORE INTO users (name, is_guest, deactivated) \
                 VALUES ('{user_id}', 0, 0)"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO access_tokens (id, user_id, device_id, token)                  VALUES ({id}, '{user_id}', 'DEVICE', '{token}')"
            ))
            .await
            .unwrap();
        token
    }

    fn request(
        method: http::Method,
        uri: &str,
        token: Option<&str>,
        body: Option<JsonValue>,
    ) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = body.map(|body| Bytes::from(serde_json::to_vec(&body).unwrap()));
        builder.body(body.unwrap_or_default()).unwrap()
    }

    async fn response_json(response: Response) -> (http::StatusCode, JsonValue) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(JsonValue::Null),
        )
    }

    /// Minimal fixtures: one room with current state and one member.
    async fn seed_room(ctx: &Ctx, room_id: &str, creator: &UserId, join_rule: &str) {
        let db = &ctx.database;
        db.execute_unprepared(&format!(
            "INSERT INTO rooms (room_id, creator, is_public, room_version) \
             VALUES ('{room_id}', '{creator}', 0, '10')"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO room_stats_state (room_id, name, canonical_alias, join_rules, \
             history_visibility, avatar, guest_access, is_federatable, topic, room_type) \
             VALUES ('{room_id}', 'Room', NULL, '{join_rule}', 'shared', NULL, 'forbidden', 1, NULL, NULL)"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO room_stats_current (room_id, current_state_events, joined_members, \
             invited_members, left_members, banned_members, local_users_in_room, \
             completed_delta_stream_id) \
             VALUES ('{room_id}', 0, 1, 0, 0, 0, 1, 0)"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO local_current_membership (room_id, user_id, event_id, membership) \
             VALUES ('{room_id}', '{creator}', '$join-{room_id}', 'join')"
        ))
        .await
        .unwrap();
        seed_state_event(
            ctx,
            room_id,
            creator,
            "m.room.create",
            "",
            json!({"creator": creator, "room_version": "10"}),
        )
        .await;
        seed_state_event(
            ctx,
            room_id,
            creator,
            "m.room.join_rules",
            "",
            json!({"join_rule": join_rule}),
        )
        .await;
        seed_state_event(
            ctx,
            room_id,
            creator,
            "m.room.history_visibility",
            "",
            json!({"history_visibility": "shared"}),
        )
        .await;
        seed_state_event(
            ctx,
            room_id,
            creator,
            "m.room.member",
            creator.as_str(),
            json!({"membership": "join"}),
        )
        .await;
    }

    async fn seed_state_event(
        ctx: &Ctx,
        room_id: &str,
        sender: &UserId,
        event_type: &str,
        state_key: &str,
        content: JsonValue,
    ) -> String {
        let stream_ordering = STREAM_ORDERING.fetch_add(1, Ordering::SeqCst);
        let event_id = format!("$e{stream_ordering}:example.org");
        let json = json!({
            "event_id": event_id,
            "type": event_type,
            "room_id": room_id,
            "sender": sender,
            "state_key": state_key,
            "content": content,
            "origin_server_ts": 1_600_000_000_000_u64,
        });
        let db = &ctx.database;
        db.execute_unprepared(&format!(
            "INSERT INTO events (event_id, room_id, topological_ordering, stream_ordering,              type, state_key, origin_server_ts, received_ts, outlier, rejection_reason)              VALUES ('{event_id}', '{room_id}', {stream_ordering}, {stream_ordering},                      '{event_type}', '{state_key}', 1600000000000, 1600000000000, 0, NULL)"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version)              VALUES ('{event_id}', '{room_id}', '{{}}', '{}', 4)",
            serde_json::to_string(&json).unwrap().replace('\'', "''")
        ))
        .await
        .unwrap();
        // Replace semantics: one current-state row per (room, type, state_key).
        db.execute_unprepared(&format!(
            "DELETE FROM current_state_events              WHERE room_id = '{room_id}' AND type = '{event_type}' AND state_key = '{state_key}'"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO current_state_events (room_id, type, state_key, event_id)              VALUES ('{room_id}', '{event_type}', '{state_key}', '{event_id}')"
        ))
        .await
        .unwrap();
        event_id
    }

    // -- auth -----------------------------------------------------------------

    #[tokio::test]
    async fn missing_token_and_unknown_token_are_401() {
        let ctx = test_ctx().await;

        let error = get_local_aliases(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!r:example.org/aliases",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");

        let error = get_local_aliases(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!r:example.org/aliases",
                Some("not-a-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
    }

    // -- aliases --------------------------------------------------------------

    #[tokio::test]
    async fn get_room_id_by_alias_round_trips_and_misses() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        seed_room(&ctx, "!r:example.org", alice, "public").await;
        rooms_repo::create_room_alias_association(
            &ctx.database,
            "#room:example.org",
            "!r:example.org",
            alice.as_str(),
        )
        .await
        .unwrap();

        let (status, json) = response_json(
            get_room_id_by_alias(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/directory/room/%23room%3Aexample.org",
                    None,
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["room_id"], json!("!r:example.org"));
        assert_eq!(json["servers"], json!(["example.org"]));

        let error = get_room_id_by_alias(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/directory/room/%23missing%3Aexample.org",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");

        // Remote aliases are the federation seam, not a fake miss.
        let error = get_room_id_by_alias(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/directory/room/%23room%3Aremote.example",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN");
    }

    #[tokio::test]
    async fn set_and_delete_room_alias() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        seed_room(&ctx, "!r:example.org", alice, "public").await;
        let token = login(&ctx, alice).await;

        let (status, _) = response_json(
            set_room_alias(
                &ctx,
                request(
                    http::Method::PUT,
                    "/_matrix/client/v3/directory/room/%23room%3Aexample.org",
                    Some(&token),
                    Some(json!({"room_id": "!r:example.org"})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(
            rooms_repo::get_association_from_room_alias(&ctx.database, "#room:example.org")
                .await
                .unwrap()
                .map(|mapping| mapping.room_id),
            Some("!r:example.org".to_owned())
        );

        // A second PUT for the same alias is 409 M_ROOM_IN_USE.
        let error = set_room_alias(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/directory/room/%23room%3Aexample.org",
                Some(&token),
                Some(json!({"room_id": "!r:example.org"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_ROOM_IN_USE");

        // Unknown room is 400 "Room does not exist".
        let error = set_room_alias(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/directory/room/%23other%3Aexample.org",
                Some(&token),
                Some(json!({"room_id": "!missing:example.org"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN");

        // A non-member cannot create an alias (require_membership_for_aliases).
        let bob = user_id!("@bob:example.org");
        let bob_token = login(&ctx, bob).await;
        let error = set_room_alias(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/directory/room/%23bob%3Aexample.org",
                Some(&bob_token),
                Some(json!({"room_id": "!r:example.org"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");

        // The creator may delete; then the alias is gone.
        let (status, _) = response_json(
            delete_room_alias(
                &ctx,
                request(
                    http::Method::DELETE,
                    "/_matrix/client/v3/directory/room/%23room%3Aexample.org",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert!(
            rooms_repo::get_association_from_room_alias(&ctx.database, "#room:example.org")
                .await
                .unwrap()
                .is_none()
        );

        // Deleting again is 404.
        let error = delete_room_alias(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/directory/room/%23room%3Aexample.org",
                Some(&token),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
    }

    // -- directory list -------------------------------------------------------

    #[tokio::test]
    async fn room_visibility_round_trip() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        seed_room(&ctx, "!r:example.org", alice, "public").await;
        let token = login(&ctx, alice).await;

        let (status, json) = response_json(
            get_room_visibility_on_directory(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/directory/list/room/!r:example.org",
                    None,
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["visibility"], json!("private"));

        let (status, _) = response_json(
            set_room_visibility_on_directory(
                &ctx,
                request(
                    http::Method::PUT,
                    "/_matrix/client/v3/directory/list/room/!r:example.org",
                    Some(&token),
                    Some(json!({"visibility": "public"})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let (_, json) = response_json(
            get_room_visibility_on_directory(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/directory/list/room/!r:example.org",
                    None,
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["visibility"], json!("public"));

        // Unknown rooms are 404 on both (Synapse's `Unknown room`).
        let error = get_room_visibility_on_directory(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/directory/list/room/!missing:example.org",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
        let error = set_room_visibility_on_directory(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/directory/list/room/!missing:example.org",
                Some(&token),
                Some(json!({"visibility": "public"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn get_local_aliases_requires_membership_or_world_readable() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        seed_room(&ctx, "!r:example.org", alice, "public").await;
        rooms_repo::create_room_alias_association(
            &ctx.database,
            "#room:example.org",
            "!r:example.org",
            alice.as_str(),
        )
        .await
        .unwrap();
        let token = login(&ctx, alice).await;

        let (status, json) = response_json(
            get_local_aliases(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/rooms/!r:example.org/aliases",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["aliases"], json!(["#room:example.org"]));

        // A stranger is forbidden while the room is not world readable.
        let bob = user_id!("@bob:example.org");
        let bob_token = login(&ctx, bob).await;
        let error = get_local_aliases(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/rooms/!r:example.org/aliases",
                Some(&bob_token),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");

        // World readable opens the list to everyone.
        seed_state_event(
            &ctx,
            "!r:example.org",
            alice,
            "m.room.history_visibility",
            "",
            json!({"history_visibility": "world_readable"}),
        )
        .await;
        let (status, json) = response_json(
            get_local_aliases(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/rooms/!r:example.org/aliases",
                    Some(&bob_token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["aliases"], json!(["#room:example.org"]));
    }

    // -- public rooms ---------------------------------------------------------

    #[tokio::test]
    async fn public_rooms_list_and_filter() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        seed_room(&ctx, "!r:example.org", alice, "public").await;
        directory_repo::set_room_is_public(&ctx.database, "!r:example.org", true)
            .await
            .unwrap();

        let (status, json) = response_json(
            get_public_rooms(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/publicRooms",
                    None,
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["chunk"][0]["room_id"], json!("!r:example.org"));
        assert_eq!(json["chunk"][0]["num_joined_members"], json!(1));
        assert_eq!(json["total_room_count_estimate"], json!(1));

        // Filtered POST: a term that matches nothing returns an empty chunk.
        let token = login(&ctx, alice).await;
        let (status, json) = response_json(
            query_public_rooms(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/publicRooms",
                    Some(&token),
                    Some(json!({"filter": {"generic_search_term": "no such room"}})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["chunk"], json!([]));

        // Remote directories are the federation seam.
        let error = get_public_rooms(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/publicRooms?server=remote.example",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN");
    }

    // -- user directory -------------------------------------------------------

    #[tokio::test]
    async fn user_directory_search_shape() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        directory_repo::update_profile_in_user_dir(
            &ctx.database,
            alice.as_str(),
            Some("Alice"),
            None,
        )
        .await
        .unwrap();
        directory_repo::add_users_in_public_rooms(
            &ctx.database,
            "!r:example.org",
            [alice.as_str().to_owned()],
        )
        .await
        .unwrap();

        let (status, json) = response_json(
            search_user_directory(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/user_directory/search",
                    Some(&token),
                    Some(json!({"search_term": "alice"})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["limited"], json!(false));
        assert_eq!(json["results"][0]["user_id"], json!("@alice:example.org"));
        assert_eq!(json["results"][0]["display_name"], json!("Alice"));
    }

    /// The configured `user_directory` opts reach the search: `search_all_users`
    /// bypasses the share tables and `show_locked_users` / `limit` shape the
    /// page.
    #[tokio::test]
    async fn user_directory_honours_configured_opts() {
        let mut ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        for (id, name) in [("@bob:example.org", "Bob"), ("@carol:example.org", "Carol")] {
            // `login` also creates the `users` row the locked filter joins on.
            let user: ruma::OwnedUserId = id.parse().unwrap();
            login(&ctx, &user).await;
            directory_repo::update_profile_in_user_dir(&ctx.database, id, Some(name), None)
                .await
                .unwrap();
        }
        // Bob is locked, and nobody shares a room with Alice.
        ctx.database
            .execute_unprepared("UPDATE users SET locked = 1 WHERE name = '@bob:example.org'")
            .await
            .unwrap();
        async fn search(ctx: &Ctx, token: &str) -> (http::StatusCode, JsonValue) {
            response_json(
                search_user_directory(
                    ctx,
                    request(
                        http::Method::POST,
                        "/_matrix/client/v3/user_directory/search",
                        Some(token),
                        Some(json!({"search_term": "example"})),
                    ),
                )
                .await
                .unwrap(),
            )
            .await
        }

        // Default: the share filter hides both strangers.
        let (_, json) = search(&ctx, &token).await;
        assert_eq!(json["results"], json!([]));

        // `search_all_users` finds them and the configured limit caps the page
        // at one; with locked users shown, Bob sorts first and the extra row
        // marks the page limited.
        ctx.config.user_directory.search_all_users = true;
        ctx.config.user_directory.show_locked_users = true;
        ctx.config.user_directory.limit = 1;
        let (status, json) = search(&ctx, &token).await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["results"].as_array().unwrap().len(), 1);
        assert_eq!(json["results"][0]["user_id"], json!("@bob:example.org"));
        assert_eq!(json["limited"], json!(true));

        // Hiding locked users leaves Carol as the only candidate.
        ctx.config.user_directory.show_locked_users = false;
        let (_, json) = search(&ctx, &token).await;
        assert_eq!(json["results"][0]["user_id"], json!("@carol:example.org"));
        assert_eq!(json["limited"], json!(false));
    }

    /// The share tables follow membership and state-derived publicness
    /// (Synapse `_track_user_joined_room` / `_handle_room_publicity_change` /
    /// `is_room_world_readable_or_publicly_joinable`) — not `rooms.is_public`.
    #[tokio::test]
    async fn user_directory_share_rows_follow_membership_and_publicness() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let bob = user_id!("@bob:example.org");
        let token = login(&ctx, alice).await;
        let bob_token = login(&ctx, bob).await;
        // Invite-only room with shared history: the "private" case.
        seed_room(&ctx, "!p:example.org", alice, "invite").await;
        directory_repo::update_profile_in_user_dir(
            &ctx.database,
            alice.as_str(),
            Some("Alice"),
            None,
        )
        .await
        .unwrap();
        directory_repo::update_profile_in_user_dir(&ctx.database, bob.as_str(), Some("Bob"), None)
            .await
            .unwrap();

        // Bob joins the private room: the membership row and the share pair
        // are written together (the write-through `message::
        // persist_directory_side_effects` performs), so Bob can find Alice
        // (the core "find a user I share a room with" case).
        ctx.database
            .execute_unprepared(
                "INSERT INTO local_current_membership (room_id, user_id, event_id, membership) \
                 VALUES ('!p:example.org', '@bob:example.org', '$join-bob', 'join')",
            )
            .await
            .unwrap();
        directory_repo::track_user_joined_room(&ctx.database, "!p:example.org", bob.as_str())
            .await
            .unwrap();
        let (status, json) = response_json(
            search_user_directory(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/user_directory/search",
                    Some(&bob_token),
                    Some(json!({"search_term": "alice"})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["results"][0]["user_id"], json!("@alice:example.org"));

        // Publishing the room list on an invite-only room must NOT make its
        // members searchable by strangers (Synapse's privacy rule).
        set_room_visibility_on_directory(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/directory/list/room/!p:example.org",
                Some(&token),
                Some(json!({"visibility": "public"})),
            ),
        )
        .await
        .unwrap();
        let stranger = user_id!("@stranger:example.org");
        let stranger_token = login(&ctx, stranger).await;
        directory_repo::update_profile_in_user_dir(&ctx.database, bob.as_str(), Some("Bob"), None)
            .await
            .unwrap();
        let (status, json) = response_json(
            search_user_directory(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/user_directory/search",
                    Some(&stranger_token),
                    Some(json!({"search_term": "bob"})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["results"], json!([]));

        // A world-readable room IS publicly discoverable regardless of the
        // published flag: the publicness rule is state-based.
        seed_state_event(
            &ctx,
            "!p:example.org",
            alice,
            "m.room.history_visibility",
            "",
            json!({"history_visibility": "world_readable"}),
        )
        .await;
        directory_repo::resync_room_share_rows(&ctx.database, "!p:example.org")
            .await
            .unwrap();
        let (status, json) = response_json(
            search_user_directory(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/user_directory/search",
                    Some(&stranger_token),
                    Some(json!({"search_term": "bob"})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["results"][0]["user_id"], json!("@bob:example.org"));
    }

    /// Synapse raises `400 M_INVALID_PARAM "Room alias invalid"` for a path
    /// segment that is not a room alias, not `M_BAD_JSON`.
    #[tokio::test]
    async fn malformed_alias_is_invalid_param() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;

        let error = get_room_id_by_alias(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/directory/room/notanalias",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_PARAM");

        let error = set_room_alias(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/directory/room/notanalias",
                Some(&token),
                Some(json!({"room_id": "!r:example.org"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_PARAM");

        let error = delete_room_alias(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/directory/room/notanalias",
                Some(&token),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_PARAM");
    }

    /// Percent-decoding must never split a multi-byte UTF-8 character (the
    /// `%A` + raw `é` path segment used to panic on a char boundary).
    #[test]
    fn percent_decode_survives_partial_utf8() {
        assert_eq!(percent_decode("%Aé"), "%Aé");
        assert_eq!(percent_decode("%23room%3Aexample.org"), "#room:example.org");
        assert_eq!(percent_decode("%zz%41"), "%zzA");
        assert_eq!(percent_decode("%C3%A9"), "é");
    }

    /// Server admins read the alias list of rooms they are not in
    /// (Synapse `get_aliases_for_room`'s `is_server_admin` short-circuit).
    #[tokio::test]
    async fn get_local_aliases_admin_bypasses_membership() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let admin = user_id!("@admin:example.org");
        seed_room(&ctx, "!private:example.org", alice, "invite").await;
        seed_state_event(
            &ctx,
            "!private:example.org",
            alice,
            "m.room.history_visibility",
            "",
            json!({"history_visibility": "shared"}),
        )
        .await;
        rooms_repo::create_room_alias_association(
            &ctx.database,
            "#private:example.org",
            "!private:example.org",
            alice.as_str(),
        )
        .await
        .unwrap();
        let admin_token = login(&ctx, admin).await;
        ctx.database
            .execute_unprepared("UPDATE users SET admin = 1 WHERE name = '@admin:example.org'")
            .await
            .unwrap();

        let (status, json) = response_json(
            get_local_aliases(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/rooms/!private:example.org/aliases",
                    Some(&admin_token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["aliases"], json!(["#private:example.org"]));
    }

    // -- search ---------------------------------------------------------------

    /// One persisted `m.room.message` plus its `event_search` index row, the
    /// way `message::persist_directory_side_effects` writes them.
    async fn seed_message(ctx: &Ctx, room_id: &str, sender: &UserId, body: &str, stream: u64) {
        seed_message_at(ctx, room_id, sender, body, stream, 1_600_000_000_000).await;
    }

    async fn seed_message_at(
        ctx: &Ctx,
        room_id: &str,
        sender: &UserId,
        body: &str,
        stream: u64,
        ts: u64,
    ) {
        let event_id = format!("$msg{stream}:example.org");
        let json = json!({
            "event_id": event_id,
            "type": "m.room.message",
            "room_id": room_id,
            "sender": sender,
            "content": {"msgtype": "m.text", "body": body},
            "origin_server_ts": ts,
        });
        let db = &ctx.database;
        db.execute_unprepared(&format!(
            "INSERT INTO events (event_id, room_id, topological_ordering, stream_ordering, \
             type, state_key, origin_server_ts, received_ts, outlier, rejection_reason) \
             VALUES ('{event_id}', '{room_id}', {stream} + 1000, {stream} + 1000, 'm.room.message', NULL, \
             {ts}, {ts}, 0, NULL)"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
             VALUES ('{event_id}', '{room_id}', '{{}}', '{}', 4)",
            serde_json::to_string(&json).unwrap().replace('\'', "''")
        ))
        .await
        .unwrap();
        let value = events_repo::searchable_value_for_index(body);
        db.execute_unprepared(&format!(
            "INSERT INTO event_search (event_id, room_id, sender, key, value, \
             origin_server_ts, stream_ordering) \
             VALUES ('{event_id}', '{room_id}', '{sender}', 'content.body', '{}', \
             {ts}, {stream} + 1000)",
            value.replace('\'', "''")
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn search_finds_indexed_room_events() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;

        // No joined rooms: an empty category, not an error.
        let (status, json) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(json!({"search_categories": {"room_events": {"search_term": "hello"}}})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["search_categories"]["room_events"]["count"], json!(0));

        // A joined room with one indexed message: the hit comes back, ranked.
        seed_room(&ctx, "!r:example.org", alice, "public").await;
        seed_message(&ctx, "!r:example.org", alice, "hello world", 10).await;
        let (status, json) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(json!({"search_categories": {"room_events": {"search_term": "hello"}}})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let room_events = &json["search_categories"]["room_events"];
        assert_eq!(room_events["count"], json!(1));
        assert_eq!(
            room_events["results"][0]["result"]["event_id"],
            json!("$msg10:example.org")
        );
        assert!(room_events["results"][0]["rank"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(
            room_events["highlights"]
                .as_array()
                .unwrap()
                .contains(&json!("hello"))
        );

        // An unmatched term finds nothing.
        let (status, json) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(json!({"search_categories": {"room_events": {"search_term": "goodbye"}}})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["search_categories"]["room_events"]["count"], json!(0));

        // `order_by: recent` returns the same hit and mints a next_batch when
        // the page is full.
        let (status, json) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(json!({"search_categories": {"room_events": {
                        "search_term": "hello",
                        "order_by": "recent",
                        "filter": {"limit": 1},
                    }}})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let room_events = &json["search_categories"]["room_events"];
        assert_eq!(room_events["count"], json!(1));
        assert_eq!(
            room_events["results"][0]["result"]["event_id"],
            json!("$msg10:example.org")
        );
    }

    #[tokio::test]
    async fn search_not_labels_filters_rank_and_recent_pagination() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        seed_room(&ctx, "!r:example.org", alice, "public").await;
        seed_message(&ctx, "!r:example.org", alice, "hello oldest", 10).await;
        seed_message(&ctx, "!r:example.org", alice, "hello middle", 11).await;
        seed_message(&ctx, "!r:example.org", alice, "hello newest", 12).await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_labels (event_id, label, room_id, topological_ordering) \
                 VALUES ('$msg12:example.org', 'spam', '!r:example.org', 1012)",
            )
            .await
            .unwrap();

        let (status, page) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(json!({"search_categories": {"room_events": {
                        "search_term": "hello",
                        "filter": {"org.matrix.not_labels": ["spam"]},
                    }}})),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let ranked = &page["search_categories"]["room_events"];
        assert_eq!(ranked["count"], json!(3));
        assert_eq!(ranked["results"].as_array().unwrap().len(), 2);
        assert!(
            ranked["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|result| result["result"]["event_id"] != "$msg12:example.org")
        );

        let recent_body = || {
            json!({"search_categories": {"room_events": {
                "search_term": "hello",
                "order_by": "recent",
                "filter": {"limit": 1, "org.matrix.not_labels": ["spam"]},
            }}})
        };
        let (status, page) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(recent_body()),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let first = &page["search_categories"]["room_events"];
        assert_eq!(first["count"], json!(3));
        assert_eq!(first["results"].as_array().unwrap().len(), 1);
        assert_eq!(
            first["results"][0]["result"]["event_id"],
            json!("$msg11:example.org")
        );
        let next = first["next_batch"].as_str().unwrap();

        let (status, page) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    &format!("/_matrix/client/v3/search?next_batch={next}"),
                    Some(&token),
                    Some(recent_body()),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let second = &page["search_categories"]["room_events"];
        assert_eq!(second["results"].as_array().unwrap().len(), 1);
        assert_eq!(
            second["results"][0]["result"]["event_id"],
            json!("$msg10:example.org")
        );
    }

    // -- hierarchy ------------------------------------------------------------

    #[tokio::test]
    async fn space_hierarchy_walks_children_the_requester_can_see() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;

        seed_room(&ctx, "!space:example.org", alice, "public").await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.room.create",
            "",
            json!({"creator": alice, "room_version": "10", "type": "m.space"}),
        )
        .await;
        seed_room(&ctx, "!child:example.org", alice, "public").await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.space.child",
            "!child:example.org",
            json!({"via": ["example.org"], "order": "1"}),
        )
        .await;
        // An invisible child is omitted along with its subtree.
        seed_room(&ctx, "!hidden:example.org", alice, "invite").await;
        ctx.database
            .execute_unprepared(
                "DELETE FROM local_current_membership \
                 WHERE room_id = '!hidden:example.org' AND user_id = '@alice:example.org'",
            )
            .await
            .unwrap();
        seed_state_event(
            &ctx,
            "!hidden:example.org",
            alice,
            "m.room.member",
            alice.as_str(),
            json!({"membership": "leave"}),
        )
        .await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.space.child",
            "!hidden:example.org",
            json!({"via": ["example.org"]}),
        )
        .await;

        let (status, json) = response_json(
            get_space_hierarchy(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v1/rooms/!space:example.org/hierarchy",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let rooms = json["rooms"].as_array().unwrap();
        let ids: Vec<&str> = rooms
            .iter()
            .map(|room| room["room_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["!space:example.org", "!child:example.org"]);
        assert_eq!(
            rooms[0]["children_state"][0]["state_key"],
            json!("!child:example.org")
        );
    }

    // -- token codec ----------------------------------------------------------

    #[tokio::test]
    async fn space_hierarchy_queries_via_servers_with_explicit_suggested_only() {
        let ctx = federated_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;

        seed_room(&ctx, "!space:example.org", alice, "public").await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.room.create",
            "",
            json!({"creator": alice, "room_version": "10", "type": "m.space"}),
        )
        .await;

        let (remote, seen) = spawn_server(|_name, _method, uri, _body| {
            if uri.contains("child") {
                (
                    200,
                    json!({"room": {
                        "room_id": "!child:example.org",
                        "name": "Child",
                        "num_joined_members": 1,
                        "join_rule": "public",
                        "world_readable": false,
                        "guest_can_join": false,
                        "children_state": [],
                    }})
                    .to_string(),
                )
            } else {
                (404, "{}".to_owned())
            }
        })
        .await;
        // The child's own server (example.org) is local and not reachable, so
        // the only path is the `via` server.
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.space.child",
            "!child:example.org",
            json!({"via": [remote]}),
        )
        .await;

        let (status, json) = response_json(
            get_space_hierarchy(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v1/rooms/!space:example.org/hierarchy",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let ids: Vec<&str> = json["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|room| room["room_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["!space:example.org", "!child:example.org"]);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].1.contains("/hierarchy/"));
        assert!(seen[0].1.contains("suggested_only=false"));
    }

    #[tokio::test]
    async fn space_hierarchy_follows_other_servers_and_prefers_child_summaries() {
        let ctx = federated_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;

        seed_room(&ctx, "!space:example.org", alice, "public").await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.room.create",
            "",
            json!({"creator": alice, "room_version": "10", "type": "m.space"}),
        )
        .await;

        let (other, other_seen) = spawn_server(|_name, _method, uri, _body| {
            if uri.contains("grand") {
                (
                    200,
                    json!({"room": {
                        "room_id": "!grand:example.org",
                        "name": "Grand",
                        "num_joined_members": 1,
                        "join_rule": "public",
                        "world_readable": false,
                        "guest_can_join": false,
                        "children_state": [],
                    }})
                    .to_string(),
                )
            } else {
                (404, "{}".to_owned())
            }
        })
        .await;
        let other_name = other.clone();
        let (remote, remote_seen) = spawn_server(move |_name, _method, uri, _body| {
            if uri.contains("child") {
                (
                    200,
                    json!({
                        "room": {
                            "room_id": "!child:example.org",
                            "name": "Child",
                            "num_joined_members": 1,
                            "join_rule": "public",
                            "world_readable": false,
                            "guest_can_join": false,
                            "room_type": "m.space",
                            "children_state": [{
                                "type": "m.space.child",
                                "state_key": "!grand:example.org",
                                "content": {"via": []},
                                "sender": "@alice:example.org",
                                "origin_server_ts": 0,
                            }],
                        },
                        "other_servers": [other_name.clone()],
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_owned())
            }
        })
        .await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.space.child",
            "!child:example.org",
            json!({"via": [remote]}),
        )
        .await;

        let (status, json) = response_json(
            get_space_hierarchy(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v1/rooms/!space:example.org/hierarchy",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let ids: Vec<&str> = json["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|room| room["room_id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec![
                "!space:example.org",
                "!child:example.org",
                "!grand:example.org"
            ]
        );
        // The child itself carries no `via`, so the walk must have used the
        // response's `other_servers` entry.
        assert_eq!(other_seen.lock().unwrap().len(), 1);
        assert_eq!(remote_seen.lock().unwrap().len(), 1, "no duplicate fetch");
    }

    #[tokio::test]
    async fn space_hierarchy_honours_the_page_limit() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        seed_room(&ctx, "!space:example.org", alice, "public").await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.room.create",
            "",
            json!({"creator": alice, "room_version": "10", "type": "m.space"}),
        )
        .await;
        for index in 0..3 {
            let child = format!("!child{index}:example.org");
            seed_room(&ctx, &child, alice, "public").await;
            seed_state_event(
                &ctx,
                "!space:example.org",
                alice,
                "m.space.child",
                &child,
                json!({"via": ["example.org"]}),
            )
            .await;
        }

        let (status, json) = response_json(
            get_space_hierarchy(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v1/rooms/!space:example.org/hierarchy?limit=1",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["rooms"].as_array().unwrap().len(), 1);
        assert!(json["next_batch"].is_string());
    }

    #[tokio::test]
    async fn remote_authoriser_comes_from_a_remote_joined_server() {
        use shitpost_core::types::StateMap;
        let ctx = federated_ctx().await;
        let alice = user_id!("@alice:example.org");
        let room = "!restricted:example.org";
        seed_room(&ctx, room, alice, "restricted").await;

        let (remote, seen) = spawn_server(|name, _method, uri, _body| {
            if uri.contains("/state/") {
                let bob = format!("@bob:{name}");
                (
                    200,
                    json!({"pdus": [
                        {"type": "m.room.create", "state_key": "", "sender": bob,
                         "content": {"creator": bob}},
                        {"type": "m.room.power_levels", "state_key": "",
                         "content": {"invite": 50, "users_default": 0}},
                        {"type": "m.room.member", "state_key": bob,
                         "content": {"membership": "join"}},
                    ]})
                    .to_string(),
                )
            } else {
                (404, "{}".to_owned())
            }
        })
        .await;
        let bob = format!("@bob:{remote}");
        let mut state_ids = StateMap::<String>::new();
        let member_event = seed_state_event(
            &ctx,
            room,
            alice,
            "m.room.member",
            &bob,
            json!({"membership": "join"}),
        )
        .await;
        state_ids.insert(("m.room.member".to_owned(), bob.clone()), member_event);
        // No local joined user: the local authoriser search must miss.
        ctx.database
            .execute_unprepared(&format!(
                "DELETE FROM local_current_membership WHERE room_id = '{room}'"
            ))
            .await
            .unwrap();

        let authoriser = crate::event_auth::get_user_which_could_invite(&ctx, room, &state_ids)
            .await
            .unwrap();
        assert_eq!(authoriser, bob);
        assert!(seen.lock().unwrap()[0].1.contains("/state/"));
    }

    #[test]
    fn room_list_batch_tokens_round_trip() {
        let token = RoomListNextBatch {
            last_joined_members: 12,
            direction_is_forward: true,
        }
        .encode("!room:example.org");
        let (members, room_id, forwards) = RoomListNextBatch::decode(&token).unwrap();
        assert_eq!(members, 12);
        assert_eq!(room_id, "!room:example.org");
        assert!(forwards);

        let token = RoomListNextBatch {
            last_joined_members: 0,
            direction_is_forward: false,
        }
        .encode("");
        let (members, room_id, forwards) = RoomListNextBatch::decode(&token).unwrap();
        assert_eq!(members, 0);
        assert_eq!(room_id, "");
        assert!(!forwards);
        assert!(RoomListNextBatch::decode("not msgpack").is_none());
    }

    #[test]
    fn power_levels_match_synapse_defaults() {
        let mut state = StateContents::new();
        state.insert(
            ("m.room.create".to_owned(), String::new()),
            json!({"creator": "@alice:example.org"}),
        );
        assert_eq!(power_level_for_user(&state, "@alice:example.org"), 100);
        assert_eq!(power_level_for_user(&state, "@bob:example.org"), 0);
        assert_eq!(send_level_for_state(&state, "m.room.canonical_alias"), 50);

        state.insert(
            ("m.room.power_levels".to_owned(), String::new()),
            json!({"users_default": 10, "state_default": 40, "users": {"@bob:example.org": 55}, "events": {"m.room.canonical_alias": 30}}),
        );
        assert_eq!(power_level_for_user(&state, "@alice:example.org"), 10);
        assert_eq!(power_level_for_user(&state, "@bob:example.org"), 55);
        assert_eq!(send_level_for_state(&state, "m.room.canonical_alias"), 30);
        assert_eq!(send_level_for_state(&state, "m.room.name"), 40);
    }

    #[test]
    fn v12_creator_and_additional_creators_have_implicit_power() {
        let mut state = StateContents::new();
        state.insert(
            ("m.room.create".to_owned(), String::new()),
            json!({
                "creator": "@alice:example.org",
                "room_version": "12",
                "additional_creators": ["@bob:example.org"],
            }),
        );
        state.insert(
            ("m.room.power_levels".to_owned(), String::new()),
            json!({"users": {}, "users_default": 0, "state_default": 50}),
        );
        assert_eq!(power_level_for_user(&state, "@alice:example.org"), 100);
        assert_eq!(power_level_for_user(&state, "@bob:example.org"), 100);
        assert_eq!(power_level_for_user(&state, "@carol:example.org"), 0);
    }
    // -- remote directory -----------------------------------------------------

    #[tokio::test]
    async fn remote_alias_uses_signed_directory_and_maps_errors() {
        let (server, seen) = spawn_server(|_name, _method, uri, _body| {
            if uri.contains("missing") {
                (404, "{}".to_owned())
            } else if uri.contains("bad") {
                (400, "{}".to_owned())
            } else {
                (
                    200,
                    json!({"room_id": "!remote:example.net", "servers": ["example.net"]})
                        .to_string(),
                )
            }
        })
        .await;
        let ctx = federated_ctx().await;

        let alias = format!("#room:{server}");
        let (status, json) = response_json(
            get_room_id_by_alias(
                &ctx,
                request(
                    http::Method::GET,
                    &format!(
                        "/_matrix/client/v3/directory/room/{}",
                        encode_component(&alias)
                    ),
                    None,
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["room_id"], json!("!remote:example.net"));
        assert_eq!(json["servers"], json!(["example.net"]));
        {
            let seen = seen.lock().unwrap();
            assert!(
                seen[0]
                    .1
                    .starts_with("/_matrix/federation/v1/query/directory?room_alias=")
            );
            assert!(seen[0].1.contains("%23room"));
        }

        let missing = format!("#missing:{server}");
        let error = get_room_id_by_alias(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/directory/room/{}",
                    encode_component(&missing)
                ),
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        let bad = format!("#bad:{server}");
        let error = get_room_id_by_alias(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/directory/room/{}",
                    encode_component(&bad)
                ),
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn remote_public_rooms_forward_shape_and_pagination() {
        let (server, seen) = spawn_server(|_name, _method, _uri, _body| {
            (
                200,
                json!({
                    "chunk": [{
                        "room_id": "!r:example.net",
                        "num_joined_members": 2,
                        "world_readable": true,
                        "guest_can_join": false,
                        "join_rule": "public"
                    }],
                    "next_batch": "N",
                    "total_room_count_estimate": 1
                })
                .to_string(),
            )
        })
        .await;
        let ctx = federated_ctx().await;

        let (status, json) = response_json(
            get_public_rooms(
                &ctx,
                request(
                    http::Method::GET,
                    &format!("/_matrix/client/v3/publicRooms?server={server}&limit=5&since=tok"),
                    None,
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["chunk"][0]["room_id"], json!("!r:example.net"));
        assert_eq!(json["next_batch"], json!("N"));
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen[0].0, "GET");
            assert!(seen[0].1.starts_with("/_matrix/federation/v1/publicRooms?"));
            assert!(seen[0].1.contains("limit=5"));
            assert!(seen[0].1.contains("since=tok"));
        }

        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        let (status, _) = response_json(
            query_public_rooms(
                &ctx,
                request(
                    http::Method::POST,
                    &format!("/_matrix/client/v3/publicRooms?server={server}"),
                    Some(&token),
                    Some(json!({
                        "server": server,
                        "limit": 5,
                        "filter": {"generic_search_term": "x"},
                        "include_all_networks": true
                    })),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1].0, "POST");
        assert!(seen[1].1.starts_with("/_matrix/federation/v1/publicRooms"));
        assert!(seen[1].2.contains("generic_search_term"));
        assert!(seen[1].2.contains("include_all_networks"));
    }

    // -- remote hierarchy -----------------------------------------------------

    #[tokio::test]
    async fn hierarchy_includes_remote_child_and_omits_inaccessible() {
        let (server, seen) = spawn_server(|name, _method, _uri, _body| {
            (
                200,
                json!({
                    "room": {
                        "room_id": format!("!child:{name}"),
                        "num_joined_members": 3,
                        "world_readable": true,
                        "guest_can_join": false,
                        "join_rule": "public",
                        "children_state": []
                    },
                    "children": [],
                    "inaccessible_children": [format!("!hidden:{name}")]
                })
                .to_string(),
            )
        })
        .await;
        let ctx = federated_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;

        seed_room(&ctx, "!space:example.org", alice, "public").await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.room.create",
            "",
            json!({"creator": alice, "room_version": "10", "type": "m.space"}),
        )
        .await;
        let child = format!("!child:{server}");
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.space.child",
            &child,
            json!({"via": [server]}),
        )
        .await;
        let hidden = format!("!hidden:{server}");
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.space.child",
            &hidden,
            json!({"via": [server]}),
        )
        .await;

        let (status, json) = response_json(
            get_space_hierarchy(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v1/rooms/!space:example.org/hierarchy",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        let ids: Vec<&str> = json["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|room| room["room_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["!space:example.org", child.as_str()]);
        // The inaccessible child is named by the remote and not re-fetched.
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn hierarchy_omits_a_remote_child_the_remote_does_not_detail() {
        let (server, _seen) =
            spawn_server(|_name, _method, _uri, _body| (404, "{}".to_owned())).await;
        let ctx = federated_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        seed_room(&ctx, "!space:example.org", alice, "public").await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.room.create",
            "",
            json!({"creator": alice, "room_version": "10", "type": "m.space"}),
        )
        .await;
        seed_state_event(
            &ctx,
            "!space:example.org",
            alice,
            "m.space.child",
            &format!("!gone:{server}"),
            json!({"via": [server]}),
        )
        .await;

        let (status, json) = response_json(
            get_space_hierarchy(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v1/rooms/!space:example.org/hierarchy",
                    Some(&token),
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["rooms"].as_array().unwrap().len(), 1);
    }

    // -- appservice alias query ----------------------------------------------

    #[tokio::test]
    async fn appservice_alias_query_continues_and_rereads_the_store() {
        let (bad, bad_seen) = spawn_server(|_n, _m, _u, _b| (500, "{}".to_owned())).await;
        let (good, good_seen) = spawn_server(|_n, _m, _u, _b| (200, "{}".to_owned())).await;
        let ctx = test_ctx().await;
        for (id, url) in [("as1", &bad), ("as2", &good)] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO application_services (id, token, sender, url, hs_token, namespaces) \
                     VALUES ('{id}', 'tok-{id}', '@{id}:example.org', 'http://{url}', 'hs-{id}', \
                     '{}')",
                    json!({"aliases": [{"regex": "^#as_.*:example\\.org$", "exclusive": true}]})
                        .to_string()
                        .replace('\'', "''")
                ))
                .await
                .unwrap();
        }
        // No association yet: both services are asked, the 500 is skipped and
        // the 200 still leaves a store miss.
        let error = get_room_id_by_alias(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/directory/room/%23as_room%3Aexample.org",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        rooms_repo::create_room_alias_association(
            &ctx.database,
            "#as_room:example.org",
            "!room:example.org",
            "@as1:example.org",
        )
        .await
        .unwrap();

        let (status, json) = response_json(
            get_room_id_by_alias(
                &ctx,
                request(
                    http::Method::GET,
                    "/_matrix/client/v3/directory/room/%23as_room%3Aexample.org",
                    None,
                    None,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["room_id"], json!("!room:example.org"));
        assert_eq!(bad_seen.lock().unwrap().len(), 1);
        assert_eq!(bad_seen.lock().unwrap()[0].0, "GET");
        {
            let seen = good_seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, "GET");
            assert!(
                seen[0]
                    .1
                    .starts_with("/_matrix/app/v1/rooms/%23as_room%3Aexample.org")
            );
            assert!(seen[0].2.is_empty());
        }

        // The AS believing it exists is not enough: a store miss is a 404.
        ctx.database
            .execute_unprepared(
                "DELETE FROM room_aliases WHERE room_alias = '#as_room:example.org'",
            )
            .await
            .unwrap();
        let error = get_room_id_by_alias(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/directory/room/%23as_room%3Aexample.org",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    // -- search reach ---------------------------------------------------------

    #[tokio::test]
    async fn search_covers_left_rooms_and_drops_forgotten_ones() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        seed_room(&ctx, "!left:example.org", alice, "public").await;
        seed_message(&ctx, "!left:example.org", alice, "hello left", 10).await;
        ctx.database
            .execute_unprepared(
                "UPDATE local_current_membership SET membership = 'leave' \
                 WHERE room_id = '!left:example.org' AND user_id = '@alice:example.org'",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO room_memberships (event_id, user_id, sender, room_id, membership) \
                 VALUES ('$leave-left', '@alice:example.org', '@alice:example.org', \
                 '!left:example.org', 'leave')",
            )
            .await
            .unwrap();

        let body = json!({"search_categories": {"room_events": {"search_term": "hello"}}});
        let (status, json) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(body),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(json["search_categories"]["room_events"]["count"], json!(1));
        assert_eq!(
            json["search_categories"]["room_events"]["results"][0]["result"]["event_id"],
            json!("$msg10:example.org")
        );

        rooms_repo::forget_room_for_user(&ctx.database, alice.as_str(), "!left:example.org")
            .await
            .unwrap();
        let body = json!({"search_categories": {"room_events": {"search_term": "hello"}}});
        let (_, json) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(body),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["search_categories"]["room_events"]["count"], json!(0));
    }

    #[tokio::test]
    async fn search_walks_the_predecessor_chain_without_an_event_id() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;

        seed_room(&ctx, "!old:example.org", alice, "public").await;
        seed_message(&ctx, "!old:example.org", alice, "hello history", 10).await;
        ctx.database
            .execute_unprepared(
                "UPDATE local_current_membership SET membership = 'leave' \
                 WHERE room_id = '!old:example.org' AND user_id = '@alice:example.org'",
            )
            .await
            .unwrap();
        seed_room(&ctx, "!new:example.org", alice, "public").await;
        // v12 predecessor: `room_id` only, no `event_id`.
        seed_state_event(
            &ctx,
            "!new:example.org",
            alice,
            "m.room.create",
            "",
            json!({
                "creator": alice,
                "room_version": "12",
                "predecessor": {"room_id": "!old:example.org"}
            }),
        )
        .await;

        let body = json!({"search_categories": {"room_events": {
            "search_term": "history",
            "filter": {"rooms": ["!new:example.org"]}
        }}});
        let (status, json) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(body),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(
            json["search_categories"]["room_events"]["results"][0]["result"]["event_id"],
            json!("$msg10:example.org")
        );
    }

    #[tokio::test]
    async fn search_cursor_is_global_across_rooms() {
        let ctx = test_ctx().await;
        let alice = user_id!("@alice:example.org");
        let token = login(&ctx, alice).await;
        seed_room(&ctx, "!a:example.org", alice, "public").await;
        seed_room(&ctx, "!b:example.org", alice, "public").await;
        seed_message_at(&ctx, "!a:example.org", alice, "hello one", 1, 1_000).await;
        seed_message_at(&ctx, "!b:example.org", alice, "hello two", 2, 2_000).await;
        seed_message_at(&ctx, "!a:example.org", alice, "hello three", 3, 3_000).await;
        seed_message_at(&ctx, "!b:example.org", alice, "hello four", 4, 4_000).await;

        let body = json!({"search_categories": {"room_events": {
            "search_term": "hello",
            "order_by": "recent",
            "filter": {"limit": 2}
        }}});
        let (_, first) = response_json(
            search(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/search",
                    Some(&token),
                    Some(body),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        let page = &first["search_categories"]["room_events"];
        let ids: Vec<&str> = page["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["result"]["event_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["$msg4:example.org", "$msg3:example.org"]);
        let next = page["next_batch"].as_str().unwrap();

        // `next_batch` is a query parameter, not a body field.
        let body = json!({"search_categories": {"room_events": {
            "search_term": "hello",
            "order_by": "recent",
            "filter": {"limit": 2}
        }}});
        let uri = format!(
            "/_matrix/client/v3/search?next_batch={}",
            encode_component(next)
        );
        let (_, second) = response_json(
            search(
                &ctx,
                request(http::Method::POST, &uri, Some(&token), Some(body)),
            )
            .await
            .unwrap(),
        )
        .await;
        let ids: Vec<&str> = second["search_categories"]["room_events"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["result"]["event_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["$msg2:example.org", "$msg1:example.org"]);
    }
}
