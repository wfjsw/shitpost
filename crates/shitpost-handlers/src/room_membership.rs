//! `room-membership` service group. One function per operationId.
//!
//! Synapse's cut: `rest/client/room.py` (`RoomMembershipRestServlet`,
//! `JoinRoomAliasServlet`, `RoomForgetRestServlet`, `JoinedRoomsRestServlet`),
//! `rest/client/knock.py:KnockRoomAliasServlet`,
//! `rest/client/mutual_rooms.py:UserMutualRoomsServlet`, on top of
//! `handlers/room_member.py:update_membership` / `_local_membership_update` /
//! `forget`. The per-room Linearizer and the AS limiter are replaced by the
//! persist transaction's room row lock (`repo::persist`); the rate limiters are
//! Redis leaky buckets (`ctx.temp.rate_limit`), never process memory.
//!
//! Federation is out of scope: remote join / knock / reject / rescind and the
//! 3pid exchange are seams that return "not supported" errors rather than
//! faking a result. Everything else is a pure function of [`Ctx`] and the
//! request.

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::client::knock::knock_room;
use ruma::api::client::membership::{
    forget_room, get_mutual_rooms, invite_user, join_room_by_id, join_room_by_id_or_alias,
    joined_rooms, kick_user, leave_room,
};
use ruma::api::error::ErrorKind;
use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use ruma::{OwnedRoomId, RoomAliasId, RoomId};
use serde_json::{Value, json};
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Result};
use shitpost_ephemeral::RateLimit;

use crate::Ctx;
use crate::event_auth;
use crate::message::{self, ClientEventRequest};

// ---------------------------------------------------------------------------
// request plumbing: auth, path args, parse/respond
// ---------------------------------------------------------------------------

/// Resolve the request's access token to its meaning (Synapse
/// `Auth.get_user_by_req`). The route table has already required a token; this
/// is the authority that says *whose* — the `access_tokens` join in
/// `repo::auth`, never process memory.
pub(crate) async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    if let Some(session) = crate::internal::session(ctx, request).await? {
        return Ok(session);
    }
    let token = bearer_token(request).ok_or_else(ApiError::missing_token)?;
    let lookup = shitpost_data::repo::auth::get_user_by_access_token(&ctx.database, &token)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if let Some(valid_until) = lookup.valid_until_ms
        && valid_until <= shitpost_data::repo::auth::now_ms()
    {
        return Err(ApiError::unknown_token(true));
    }
    Ok(Session {
        user_id: lookup
            .user_id
            .parse()
            .map_err(|error| ApiError::internal_error(format!("users.name: {error}")))?,
        device_id: lookup.device_id.map(Into::into),
        appservice_id: lookup.appservice_id,
        is_guest: lookup.is_guest,
    })
}

/// `Authorization: Bearer …`, falling back to the `access_token` query
/// parameter (Synapse accepts both).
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

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

/// 400 `M_UNKNOWN`-shaped error (Synapse's default `SynapseError(400, msg)`).
fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, ErrorKind::Unknown, message)
}

/// 400 with a `errcode` ruma has no `ErrorKind` variant for
/// (`M_BAD_STATE`, `M_USER_SUSPENDED`, `M_UNABLE_TO_AUTHORISE_JOIN`, ...).
fn custom_code_error(status: StatusCode, errcode: &str, message: impl Into<String>) -> ApiError {
    event_auth::custom_code_error(status, errcode, message)
}

/// Synapse `generate_fake_event_id` (util/events.py): the id a shadow-banned
/// sender is shown so the request looks like it worked.
fn generate_fake_event_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = [0u8; 43];
    let _ = getrandom::fill(&mut bytes);
    let mut out = String::with_capacity(44);
    out.push('$');
    for byte in bytes {
        out.push(ALPHABET[usize::from(byte) % ALPHABET.len()] as char);
    }
    out
}

/// 429 `M_LIMIT_EXCEEDED` from a Redis leaky bucket (Synapse
/// `util/ratelimit.Ratelimiter`, `LimitExceededError`).
async fn rate_limit(ctx: &Ctx, key: &str, limit: RateLimit) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(key, limit, 1, true)
        .await
        .map_err(|error| ApiError::internal_error(format!("rate limit: {error}")))?;
    if !outcome.allowed {
        return Err(ApiError::limit_exceeded(
            outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// update_membership — the shared membership write
// ---------------------------------------------------------------------------

/// One membership change (Synapse `RoomMemberHandler.update_membership`).
///
/// Returned value is `(event_id, stream_ordering)` of the membership event
/// that now holds — the previous event when the write was a duplicate, a fake
/// id when the sender is shadow-banned (Synapse pretends success).
#[derive(Clone, Debug)]
pub struct MembershipRequest {
    /// The sending user.
    pub requester: String,
    /// The user whose membership changes (`state_key`).
    pub target: String,
    pub room_id: String,
    /// `join|invite|leave|ban|unban|kick|knock` (`kick`/`unban` become `leave`).
    pub action: String,
    pub txn_id: Option<String>,
    /// Extra event content (`reason`, `displayname`, `avatar_url`).
    pub content: Value,
    /// Explicit prev events (room creation); `None` takes the live tips.
    pub prev_event_ids: Option<Vec<String>>,
    /// Whether this is the creator join of a brand-new room.
    pub new_room: bool,
    /// Apply the join / invite rate limiters.
    pub ratelimit: bool,
    /// The request's device, for the MSC3970 transaction-id map.
    pub device_id: Option<String>,
}

impl MembershipRequest {
    fn effective_membership(&self) -> Result<&'static str> {
        Ok(match self.action.as_str() {
            "join" => "join",
            "invite" => "invite",
            "knock" => "knock",
            "leave" | "kick" | "unban" => "leave",
            "ban" => "ban",
            _ => {
                return Err(bad_request("Invalid membership key"));
            }
        })
    }
}

/// Synapse `update_membership` + `update_membership_locked` +
/// `_local_membership_update` (the local-only cut).
pub async fn update_membership(ctx: &Ctx, request: &MembershipRequest) -> Result<(String, i64)> {
    let membership = request.effective_membership()?;
    if !request.new_room {
        ctx.ensure_room(&request.room_id).await?;
    }

    // --- rate limits (Synapse ratelimit_*; Redis buckets, not dicts) --------
    if request.ratelimit {
        if request.action == "join" {
            let current =
                shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                    &ctx.database,
                    &request.requester,
                    &request.room_id,
                )
                .await
                .map_err(db)?;
            // Only rate-limit a user who is not already joined, otherwise
            // profile updates would be blocked (Synapse update_membership).
            if current.as_ref().map(|(membership, _)| membership.as_str()) != Some("join") {
                rate_limit(
                    ctx,
                    &format!("rc_joins:{}", request.requester),
                    RateLimit {
                        burst_count: 10,
                        rate_hz: 0.1,
                    },
                )
                .await?;
                rate_limit(
                    ctx,
                    &format!("rc_joins_per_room:{}", request.room_id),
                    RateLimit {
                        burst_count: 10,
                        rate_hz: 1.0,
                    },
                )
                .await?;
            }
        } else if request.action == "invite" {
            rate_limit(
                ctx,
                &format!("rc_invites_per_room:{}", request.room_id),
                RateLimit {
                    burst_count: 10,
                    rate_hz: 0.3,
                },
            )
            .await?;
            rate_limit(
                ctx,
                &format!("rc_invites_per_user:{}", request.target),
                RateLimit {
                    burst_count: 5,
                    rate_hz: 0.003,
                },
            )
            .await?;
            rate_limit(
                ctx,
                &format!("rc_invites_per_issuer:{}", request.requester),
                RateLimit {
                    burst_count: 10,
                    rate_hz: 0.3,
                },
            )
            .await?;
        }
    }

    let requester_info =
        shitpost_data::repo::accounts::get_user_by_id(&ctx.database, &request.requester).await?;
    let shadow_banned = requester_info
        .as_ref()
        .map(|u| u.shadow_banned)
        .unwrap_or(false);

    // Synapse raises ShadowBanError for an invite from a shadow-banned user and
    // the servlet pretends the invite happened (message.py / room_member.py:641).
    if request.action == "invite" && shadow_banned {
        return Ok((generate_fake_event_id(), 0));
    }

    // --- suspended accounts (Synapse update_membership_locked) -------------
    if request.action == "invite" {
        let requester_suspended = shitpost_data::repo::accounts::get_user_suspended_status(
            &ctx.database,
            &request.requester,
        )
        .await?;
        if requester_suspended {
            return Err(custom_code_error(
                StatusCode::FORBIDDEN,
                "M_USER_SUSPENDED",
                "Sending invites while account is suspended is not allowed.",
            ));
        }
    }
    let suspended_user = if request.target != request.requester {
        &request.target
    } else {
        &request.requester
    };
    let target_suspended =
        shitpost_data::repo::accounts::get_user_suspended_status(&ctx.database, suspended_user)
            .await?;
    if request.action == "join" && target_suspended {
        return Err(custom_code_error(
            StatusCode::FORBIDDEN,
            "M_USER_SUSPENDED",
            "Joining rooms while account is suspended is not allowed.",
        ));
    }
    if request.action == "knock" && target_suspended {
        return Err(custom_code_error(
            StatusCode::FORBIDDEN,
            "M_USER_SUSPENDED",
            "Knocking on rooms while account is suspended is not allowed.",
        ));
    }

    // --- content synthesis (Synapse update_membership_locked) --------------
    let mut content = request.content.clone();
    if !content.is_object() {
        content = json!({});
    }
    let object = content.as_object_mut().expect("just made an object");

    // A client must not be able to name its own restricted-join authoriser;
    // Synapse strips it unconditionally and sets it below.
    object.remove("join_authorised_via_users_server");

    // A shadow-banned sender gets no per-room profile data.
    if shadow_banned {
        object.remove("displayname");
        object.remove("avatar_url");
    }

    if let Some(displayname) = object.get("displayname").and_then(|v| v.as_str())
        && displayname.len() > 256
    {
        return Err(ApiError::bad_json(
            "Displayname is too long (max 256)".to_owned(),
        ));
    }
    if let Some(avatar_url) = object.get("avatar_url").and_then(|v| v.as_str())
        && avatar_url.len() > 1000
    {
        return Err(ApiError::bad_json(
            "Avatar URL is too long (max 1000)".to_owned(),
        ));
    }

    // Profile injection for join / knock / invite (Synapse
    // `_membership_types_to_include_profile_data_in` with
    // `include_profile_data_on_invite` on).
    if matches!(membership, "join" | "knock" | "invite") {
        if !object.contains_key("displayname")
            && let Ok(Some(displayname)) = shitpost_data::repo::accounts::get_profile_displayname(
                &ctx.database,
                &request.target,
            )
            .await
        {
            object.insert("displayname".to_owned(), json!(displayname));
        }
        if !object.contains_key("avatar_url")
            && let Ok(Some(avatar_url)) = shitpost_data::repo::accounts::get_profile_avatar_url(
                &ctx.database,
                &request.target,
            )
            .await
        {
            object.insert("avatar_url".to_owned(), json!(avatar_url));
        }
    }
    object.insert("membership".to_owned(), json!(membership));

    // --- blocked rooms ----------------------------------------------------
    if !matches!(membership, "leave" | "ban") {
        let blocked = shitpost_data::repo::rooms::is_room_blocked(&ctx.database, &request.room_id)
            .await
            .map_err(db)?;
        if blocked {
            return Err(ApiError::forbidden(
                "This room has been blocked on this server",
            ));
        }
    }

    // --- restricted-join authoriser (local-only; no remote authoriser) -----
    let room_version =
        shitpost_data::repo::rooms::get_room_version(&ctx.database, &request.room_id)
            .await
            .map_err(db)?;
    let state_before = current_state_ids(ctx, &request.room_id).await?;
    let prev_membership = current_membership(ctx, &request.room_id, &request.target).await?;

    if membership == "join"
        && !request.new_room
        && let Some(room_version) = &room_version
    {
        let rules = event_auth::room_version_rules(room_version)?;
        event_auth::check_restricted_join_rules(
            ctx,
            &state_before,
            &rules,
            &request.target,
            prev_membership.as_deref(),
        )
        .await?;
        if event_auth::has_restricted_join_rules(ctx, &state_before, &rules).await?
            && !matches!(prev_membership.as_deref(), Some("join") | Some("invite"))
        {
            let authoriser =
                event_auth::get_user_which_could_invite(ctx, &request.room_id, &state_before)
                    .await?;
            object.insert(
                "join_authorised_via_users_server".to_owned(),
                json!(authoriser),
            );
        }
    }

    // --- the pre-auth transition table (Synapse update_membership_locked) --
    // Only consulted for a room this server is in; on a local-only server a
    // room row means exactly that.
    if room_version.is_some() {
        if let Some(old_membership) = &prev_membership {
            if request.action == "unban" && old_membership != "ban" {
                return Err(custom_code_error(
                    StatusCode::FORBIDDEN,
                    "M_BAD_STATE",
                    format!("Cannot unban user who was not banned (membership={old_membership})"),
                ));
            }
            if old_membership == "ban"
                && !matches!(request.action.as_str(), "ban" | "unban" | "leave")
            {
                return Err(custom_code_error(
                    StatusCode::FORBIDDEN,
                    "M_BAD_STATE",
                    format!("Cannot {} user who was banned", request.action),
                ));
            }

            // Identical sender + membership + content is a duplicate: hand
            // back the event that already holds (Synapse's no-op branch).
            if let Some(old_event) = shitpost_data::repo::state::get_current_state_event_id(
                &ctx.database,
                &request.room_id,
                "m.room.member",
                &request.target,
            )
            .await
            .map_err(db)?
                && let Some(stored) =
                    shitpost_data::repo::events::get_event(&ctx.database, old_event.as_str())
                        .await
                        .map_err(db)?
            {
                let same_sender = stored.event.sender().as_str() == request.requester;
                let same_membership = old_membership == membership;
                let same_content = message::wire_json(&stored.event, &Default::default())
                    .map(|json| json.get("content").cloned())
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(&content);
                if same_sender && same_membership && same_content {
                    return Ok((old_event.to_string(), stored.stream_ordering));
                }
            }

            if matches!(old_membership.as_str(), "ban" | "leave") && request.action == "kick" {
                return Err(ApiError::forbidden("The target user is not in the room"));
            }
        } else if request.action == "kick" {
            return Err(ApiError::forbidden("The target user is not in the room"));
        }
    } else if request.action != "join" || request.prev_event_ids.is_none() {
        // No room row: the only legitimate caller is the room-creation path
        // (explicit prev events for the creator join). Anything else on an
        // unknown room is a federation lookup in Synapse — a seam here.
        if request.action == "leave" {
            return Err(ApiError::not_found("Not a known room"));
        }
        return Err(bad_request(format!(
            "Room {} is not known to this server",
            request.room_id
        )));
    }

    // --- build and persist the m.room.member event -------------------------
    // `create_and_send_member_event` derives `prev_events` from the room's
    // forward extremities (for the room-creation path those are the just-
    // persisted `m.room.create`), so the explicit `prev_event_ids` of
    // `MembershipRequest` only gate the "room unknown" seam above.
    let result = message::create_and_send_member_event(
        ctx,
        &ClientEventRequest {
            room_id: request.room_id.clone(),
            sender: request.requester.clone(),
            device_id: request.device_id.clone(),
            event_type: "m.room.member".to_owned(),
            state_key: Some(request.target.clone()),
            content,
            txn_id: request.txn_id.clone(),
            origin_server_ts: None,
            redacts: None,
        },
    )
    .await?;

    let event_id = result
        .event_ids
        .first()
        .cloned()
        .ok_or_else(|| ApiError::internal_error("persist returned no event id"))?;
    let stream_ordering = result.stream_orderings.first().copied().unwrap_or(0);
    Ok((event_id, stream_ordering))
}

/// Synapse `RoomMemberHandler.forget` (room_member.py:318-352), minus the
/// purge scheduling (non-CS).
pub async fn forget(ctx: &Ctx, user_id: &str, room_id: &str) -> Result<()> {
    let membership = current_membership(ctx, room_id, user_id).await?;
    if let Some(membership) = membership
        && !matches!(membership.as_str(), "leave" | "ban")
    {
        return Err(bad_request(format!("User {user_id} in room {room_id}")));
    }
    shitpost_data::repo::rooms::forget_room_for_user(&ctx.database, user_id, room_id)
        .await
        .map_err(db)?;
    Ok(())
}

async fn current_membership(ctx: &Ctx, room_id: &str, user_id: &str) -> Result<Option<String>> {
    let row = shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
        &ctx.database,
        user_id,
        room_id,
    )
    .await
    .map_err(db)?;
    Ok(row.map(|(_, membership)| membership))
}

async fn current_state_ids(
    ctx: &Ctx,
    room_id: &str,
) -> Result<shitpost_core::types::StateMap<String>> {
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

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/mutual_rooms` — getMutualRooms
///
/// Synapse: synapse/rest/client/mutual_rooms.py:UserMutualRoomsServlet.
/// `from` is the urlsafe-unpadded base64 of the last room id of the previous
/// batch, truncated to 255 characters; `count` is the pre-pagination total.
pub async fn get_mutual_rooms(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request =
        parse_request::<get_mutual_rooms::v1::Request>(request, "/_matrix/client/v1/mutual_rooms")?;

    if request.user_id == session.user_id {
        return Err(ApiError::invalid_param(
            "You cannot request a list of shared rooms with yourself",
        ));
    }

    // Sort here rather than in SQL so the pagination token is stable
    // (Synapse sorts in the servlet).
    let mut rooms = shitpost_data::repo::rooms::get_mutual_rooms_between_users(
        &ctx.database,
        session.user_id.as_str(),
        request.user_id.as_str(),
    )
    .await
    .map_err(db)?;
    rooms.sort();
    let total_count = rooms.len();

    // `from` = urlsafe-unpadded base64 of the last room id of the previous
    // batch: drop that room and everything before it (Synapse
    // `rooms[bisect(rooms, from_batch):]`).
    let from_token = request.from.as_deref().map(percent_decode);
    if let Some(from) = from_token
        .as_deref()
        .and_then(base64url_decode)
        .and_then(|bytes| String::from_utf8(bytes).ok())
    {
        let start = rooms
            .iter()
            .take_while(|room| room.as_str() <= from.as_str())
            .count();
        rooms.drain(..start);
    }

    const MUTUAL_ROOMS_BATCH_LIMIT: usize = 100;
    let next_batch = if rooms.len() > MUTUAL_ROOMS_BATCH_LIMIT {
        rooms.truncate(MUTUAL_ROOMS_BATCH_LIMIT);
        // urlsafe unpadded base64 of the last room id, truncated to the
        // 255-character opaque-token limit. Truncation can collide; when the
        // token does not advance over what the client sent, stop paginating
        // (Synapse mutual_rooms.py).
        let full = base64url_encode(rooms[rooms.len() - 1].as_bytes());
        let token = full[..255.min(full.len())].to_owned();
        if Some(&token) == from_token.as_ref() {
            None
        } else {
            Some(token)
        }
    } else {
        None
    };

    let joined = rooms
        .iter()
        .map(|room| {
            room.parse::<OwnedRoomId>()
                .map_err(|error| ApiError::internal_error(format!("room_id {room:?}: {error}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let response = match next_batch {
        Some(token) => get_mutual_rooms::v1::Response::with_batch_token(
            (total_count as u32).into(),
            joined,
            token,
        ),
        None => get_mutual_rooms::v1::Response::new((total_count as u32).into(), joined),
    };
    respond(response)
}

/// `GET /_matrix/client/v3/joined_rooms` — getJoinedRooms
///
/// Synapse: synapse/rest/client/room.py:JoinedRoomsRestServlet.
pub async fn get_joined_rooms(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let _ = parse_request::<joined_rooms::v3::Request>(request, "/_matrix/client/v3/joined_rooms")?;

    let rooms = crate::membership_projection::joined_rooms(ctx, session.user_id.as_str()).await?;
    let joined_rooms = rooms
        .iter()
        .map(|room| {
            room.parse::<OwnedRoomId>()
                .map_err(|error| ApiError::internal_error(format!("room_id {room:?}: {error}")))
        })
        .collect::<Result<Vec<_>>>()?;
    respond(joined_rooms::v3::Response::new(joined_rooms))
}

/// Fold the `third_party_invite` fragment into a join event's content.
fn merge_invite_fragment(content: &mut Value, fragment: Value) {
    let object = content.as_object_mut().expect("join content is an object");
    if let Some(fragment) = fragment.as_object() {
        for (key, value) in fragment {
            object.insert(key.clone(), value.clone());
        }
    }
}

/// `POST /_matrix/client/v3/join/{roomIdOrAlias}` — joinRoom
///
/// Synapse: synapse/rest/client/room.py:JoinRoomAliasServlet +
/// synapse/handlers/room_member.py:update_membership.
pub async fn join_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<join_room_by_id_or_alias::v3::Request>(
        request,
        "/_matrix/client/v3/join/{roomIdOrAlias}",
    )?;

    let room_id = resolve_room_identifier(ctx, request.room_id_or_alias.as_str()).await?;
    if session.is_guest && !guest_can_join(ctx, room_id.as_str()).await? {
        // Guests are a local concept (Synapse `_can_guest_join`).
        return Err(ApiError::forbidden("Guest access not allowed"));
    }

    let mut event_content = request_body_content(&request.reason, None);
    if let Some(signed) = &request.third_party_signed {
        let signed =
            serde_json::to_value(signed).map_err(|error| ApiError::bad_json(error.to_string()))?;
        let fragment = crate::federation_third_party::redeem_signed_invite(
            ctx,
            room_id.as_str(),
            session.user_id.as_str(),
            &signed,
        )
        .await?;
        merge_invite_fragment(&mut event_content, fragment);
    }
    let (_, _) = update_membership(
        ctx,
        &MembershipRequest {
            requester: session.user_id.to_string(),
            target: session.user_id.to_string(),
            room_id: room_id.to_string(),
            action: "join".to_owned(),
            txn_id: None,
            content: event_content,
            prev_event_ids: None,
            new_room: false,
            ratelimit: true,
            device_id: session.device_id.as_ref().map(|id| id.to_string()),
        },
    )
    .await?;
    respond(join_room_by_id_or_alias::v3::Response::new(room_id))
}

/// `POST /_matrix/client/v3/knock/{roomIdOrAlias}` — knockRoom
///
/// Synapse: synapse/rest/client/knock.py:KnockRoomAliasServlet.
pub async fn knock_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<knock_room::v3::Request>(
        request,
        "/_matrix/client/v3/knock/{roomIdOrAlias}",
    )?;

    if session.is_guest {
        return Err(ApiError::forbidden("Guest access not allowed"));
    }
    let room_id = resolve_room_identifier(ctx, request.room_id_or_alias.as_str()).await?;

    let event_content = request_body_content(&request.reason, None);
    let (_, _) = update_membership(
        ctx,
        &MembershipRequest {
            requester: session.user_id.to_string(),
            target: session.user_id.to_string(),
            room_id: room_id.to_string(),
            action: "knock".to_owned(),
            txn_id: None,
            content: event_content,
            prev_event_ids: None,
            new_room: false,
            ratelimit: true,
            device_id: session.device_id.as_ref().map(|id| id.to_string()),
        },
    )
    .await?;
    respond(knock_room::v3::Response::new(room_id))
}

/// `POST /_matrix/client/v3/rooms/{roomId}/join` — joinRoomById
///
/// Synapse: synapse/rest/client/room.py:RoomMembershipRestServlet
/// (`membership_action=join`).
pub async fn join_room_by_id(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<join_room_by_id::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{roomId}/join",
    )?;

    let room_id = request.room_id;
    if session.is_guest && !guest_can_join(ctx, room_id.as_str()).await? {
        return Err(ApiError::forbidden("Guest access not allowed"));
    }
    let mut event_content = request_body_content(&request.reason, None);
    if let Some(signed) = &request.third_party_signed {
        let signed =
            serde_json::to_value(signed).map_err(|error| ApiError::bad_json(error.to_string()))?;
        let fragment = crate::federation_third_party::redeem_signed_invite(
            ctx,
            room_id.as_str(),
            session.user_id.as_str(),
            &signed,
        )
        .await?;
        merge_invite_fragment(&mut event_content, fragment);
    }
    let (_, _) = update_membership(
        ctx,
        &MembershipRequest {
            requester: session.user_id.to_string(),
            target: session.user_id.to_string(),
            room_id: room_id.to_string(),
            action: "join".to_owned(),
            txn_id: None,
            content: event_content,
            prev_event_ids: None,
            new_room: false,
            ratelimit: true,
            device_id: session.device_id.as_ref().map(|id| id.to_string()),
        },
    )
    .await?;
    respond(join_room_by_id::v3::Response::new(room_id))
}

/// `POST /_matrix/client/v3/rooms/{roomId}/leave` — leaveRoom
///
/// Synapse: synapse/rest/client/room.py:RoomMembershipRestServlet.
pub async fn leave_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<leave_room::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{roomId}/leave",
    )?;

    let event_content = request_body_content(&request.reason, None);
    let (_, _) = update_membership(
        ctx,
        &MembershipRequest {
            requester: session.user_id.to_string(),
            target: session.user_id.to_string(),
            room_id: request.room_id.to_string(),
            action: "leave".to_owned(),
            txn_id: None,
            content: event_content,
            prev_event_ids: None,
            new_room: false,
            ratelimit: true,
            device_id: session.device_id.as_ref().map(|id| id.to_string()),
        },
    )
    .await?;
    respond(leave_room::v3::Response::new())
}

/// `POST /_matrix/client/v3/rooms/{roomId}/invite` — inviteUser
///
/// Synapse: synapse/rest/client/room.py:RoomMembershipRestServlet
/// (`membership_action=invite`).
pub async fn invite_user(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    if session.is_guest {
        return Err(ApiError::forbidden("Guest access not allowed"));
    }
    let request = parse_request::<invite_user::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{roomId}/invite",
    )?;

    let (target, reason) = match &request.recipient {
        invite_user::v3::InvitationRecipient::UserId(user) => {
            (user.user_id.to_string(), user.reason.clone())
        }
        invite_user::v3::InvitationRecipient::ThirdPartyId(_) => {
            // The generated route table triages 3PID bodies to inviteBy3PID;
            // anything else here is a mis-parse.
            return Err(ApiError::bad_json("Invalid invitation recipient"));
        }
        _ => return Err(ApiError::bad_json("Invalid invitation recipient")),
    };

    let event_content = request_body_content(&reason, None);
    let (_, _) = update_membership(
        ctx,
        &MembershipRequest {
            requester: session.user_id.to_string(),
            target,
            room_id: request.room_id.to_string(),
            action: "invite".to_owned(),
            txn_id: None,
            content: event_content,
            prev_event_ids: None,
            new_room: false,
            ratelimit: true,
            device_id: session.device_id.as_ref().map(|id| id.to_string()),
        },
    )
    .await?;
    respond(invite_user::v3::Response::new())
}

/// `POST /_matrix/client/v3/rooms/{roomId}/invite` — inviteBy3PID
///
/// Synapse: synapse/rest/client/room.py:RoomMembershipRestServlet's 3PID
/// The current content of one state event, or `None` when the room has none.
async fn current_state_content(
    ctx: &Ctx,
    room_id: &str,
    event_type: &str,
    state_key: &str,
) -> Result<Option<Value>> {
    let Some(event_id) = shitpost_data::repo::state::get_current_state_event_id(
        &ctx.database,
        room_id,
        event_type,
        state_key,
    )
    .await
    .map_err(db)?
    else {
        return Ok(None);
    };
    let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let event: Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("stored event: {error}")))?;
    Ok(event.get("content").cloned())
}

/// One string field of a state event's content, when it is a string.
async fn state_string(
    ctx: &Ctx,
    room_id: &str,
    event_type: &str,
    state_key: &str,
    field: &str,
) -> Result<Option<String>> {
    Ok(current_state_content(ctx, room_id, event_type, state_key)
        .await?
        .and_then(|content| {
            content
                .get(field)
                .and_then(Value::as_str)
                .map(str::to_owned)
        }))
}

/// `POST /_matrix/client/v3/rooms/{roomId}/invite` — inviteBy3PID
///
/// Synapse: synapse/rest/client/room.py:RoomMembershipRestServlet's 3PID
/// branch + handlers/room_member.py:do_3pid_invite + handlers/identity.py.
/// The identity server is asked to `store-invite`; the returned keys become an
/// `m.room.third_party_invite` state event that the eventual join redeems
/// (`federation_third_party.rs`). Identity errors keep their status/errcode.
pub async fn invite_by_3pid(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    if session.is_guest {
        return Err(ApiError::forbidden("Guest access not allowed"));
    }
    let path = request.uri().path().to_owned();
    let args = path_args("/_matrix/client/v3/rooms/{roomId}/invite", &path)?;
    let room_id = args
        .first()
        .cloned()
        .ok_or_else(|| ApiError::internal_error("missing roomId path arg"))?;
    let body = request.into_body();
    let body: Value = serde_json::from_slice(body.as_ref())
        .map_err(|error| ApiError::bad_json(format!("request body: {error}")))?;

    let medium = body.get("medium").and_then(Value::as_str).ok_or_else(|| {
        ApiError::bad_json("Body should contain 'medium' and 'address' for 3pid invite")
    })?;
    let address = body.get("address").and_then(Value::as_str).ok_or_else(|| {
        ApiError::bad_json("Body should contain 'medium' and 'address' for 3pid invite")
    })?;
    let (Some(id_server), Some(id_access_token)) = (
        body.get("id_server").and_then(Value::as_str),
        body.get("id_access_token").and_then(Value::as_str),
    ) else {
        // Synapse RoomMembershipRestServlet: 400 M_MISSING_PARAM.
        return Err(ApiError::missing_param(
            "`id_server` and `id_access_token` are required when doing 3pid invite",
        ));
    };
    crate::threepid::validate_id_server(id_server)?;
    ctx.ensure_room(&room_id).await?;

    // Rate limit before anything else would go out (Synapse do_3pid_invite).
    rate_limit(
        ctx,
        &format!("rc_third_party_invite:{}", session.user_id),
        RateLimit {
            burst_count: 5,
            rate_hz: 0.0025,
        },
    )
    .await?;

    // Shadow-banned: pretend the 3pid invite happened (Synapse raises
    // ShadowBanError and the servlet swallows it).
    if let Some(user) =
        shitpost_data::repo::accounts::get_user_by_id(&ctx.database, session.user_id.as_str())
            .await?
        && user.shadow_banned
    {
        return respond(invite_user::v3::Response::new());
    }

    // The cosmetic fields the IS copies into the invite mail. Only state that
    // exists is sent; `room_alias` is the canonical alias, never a bare path.
    let mut invite = serde_json::Map::new();
    invite.insert("address".to_owned(), json!(address));
    invite.insert("medium".to_owned(), json!(medium));
    invite.insert("room_id".to_owned(), json!(room_id));
    invite.insert("sender".to_owned(), json!(session.user_id.as_str()));
    if let Some(alias) = state_string(ctx, &room_id, "m.room.canonical_alias", "", "alias").await? {
        invite.insert("room_alias".to_owned(), json!(alias));
    }
    if let Some(avatar) = state_string(ctx, &room_id, "m.room.avatar", "", "url").await? {
        invite.insert("room_avatar_url".to_owned(), json!(avatar));
    }
    if let Some(rules) = state_string(ctx, &room_id, "m.room.join_rules", "", "join_rule").await? {
        invite.insert("room_join_rules".to_owned(), json!(rules));
    }
    if let Some(name) = state_string(ctx, &room_id, "m.room.name", "", "name").await? {
        invite.insert("room_name".to_owned(), json!(name));
    }
    if let Some(kind) = state_string(ctx, &room_id, "m.room.create", "", "type").await? {
        invite.insert("room_type".to_owned(), json!(kind));
    }
    if let Some(display_name) = shitpost_data::repo::accounts::get_profile_displayname(
        &ctx.database,
        session.user_id.as_str(),
    )
    .await?
    {
        invite.insert("sender_display_name".to_owned(), json!(display_name));
    }
    if let Some(avatar_url) = shitpost_data::repo::accounts::get_profile_avatar_url(
        &ctx.database,
        session.user_id.as_str(),
    )
    .await?
    {
        invite.insert("sender_avatar_url".to_owned(), json!(avatar_url));
    }

    let stored =
        crate::threepid::store_invite(ctx, id_server, id_access_token, &Value::Object(invite))
            .await?;

    // Synapse stores the first key at the top level for older clients and the
    // whole set in `public_keys`; redemption verifies against the set.
    let mut content = serde_json::Map::new();
    content.insert("display_name".to_owned(), json!(stored.display_name));
    if let Some(key) = stored.public_keys.first() {
        content.insert(
            "public_key".to_owned(),
            key.get("public_key").cloned().unwrap_or(Value::Null),
        );
        content.insert(
            "key_validity_url".to_owned(),
            key.get("key_validity_url").cloned().unwrap_or(Value::Null),
        );
    }
    content.insert("public_keys".to_owned(), Value::Array(stored.public_keys));
    message::create_and_send_nonmember_event(
        ctx,
        &ClientEventRequest {
            room_id,
            sender: session.user_id.to_string(),
            device_id: session.device_id.as_ref().map(ToString::to_string),
            event_type: "m.room.third_party_invite".to_owned(),
            state_key: Some(stored.token),
            content: Value::Object(content),
            txn_id: None,
            origin_server_ts: None,
            redacts: None,
        },
    )
    .await?;
    respond(invite_user::v3::Response::new())
}

/// `POST /_matrix/client/v3/rooms/{roomId}/kick` — kick
pub async fn kick(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    target_action(
        ctx,
        request,
        "kick",
        "/_matrix/client/v3/rooms/{roomId}/kick",
    )
    .await
}

/// `POST /_matrix/client/v3/rooms/{roomId}/ban` — ban
pub async fn ban(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    target_action(ctx, request, "ban", "/_matrix/client/v3/rooms/{roomId}/ban").await
}

/// `POST /_matrix/client/v3/rooms/{roomId}/unban` — unban
pub async fn unban(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    target_action(
        ctx,
        request,
        "unban",
        "/_matrix/client/v3/rooms/{roomId}/unban",
    )
    .await
}

/// The kick / ban / unban triple: body carries the target `user_id` and an
/// optional `reason` (Synapse RoomMembershipRestServlet).
async fn target_action(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
    action: &str,
    route: &str,
) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    if session.is_guest {
        return Err(ApiError::forbidden("Guest access not allowed"));
    }
    // Parse through the generic invite/kick/ban shape: all three carry
    // `{user_id, reason}` on the body and `{roomId}` on the path.
    let request = parse_request::<kick_user::v3::Request>(request, route)?;
    let event_content = request_body_content(&request.reason, None);
    let (_, _) = update_membership(
        ctx,
        &MembershipRequest {
            requester: session.user_id.to_string(),
            target: request.user_id.to_string(),
            room_id: request.room_id.to_string(),
            action: action.to_owned(),
            txn_id: None,
            content: event_content,
            prev_event_ids: None,
            new_room: false,
            ratelimit: true,
            device_id: session.device_id.as_ref().map(|id| id.to_string()),
        },
    )
    .await?;
    respond(kick_user::v3::Response::new())
}

/// `POST /_matrix/client/v3/rooms/{roomId}/forget` — forgetRoom
///
/// Synapse: synapse/rest/client/room.py:RoomForgetRestServlet +
/// synapse/handlers/room_member.py:forget. 400 "User X in room Y" while the
/// user is still joined or invited; otherwise `room_memberships.forgotten`.
pub async fn forget_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let request = parse_request::<forget_room::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{roomId}/forget",
    )?;
    forget(ctx, session.user_id.as_str(), request.room_id.as_str()).await?;
    respond(forget_room::v3::Response::new())
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// `{reason}` (and optionally a displayname) as event content, Synapse
/// `RoomMembershipRestServlet._do`'s `event_content` fold.
fn request_body_content(reason: &Option<String>, displayname: Option<String>) -> Value {
    let mut content = serde_json::Map::new();
    if let Some(reason) = reason {
        content.insert("reason".to_owned(), json!(reason));
    }
    if let Some(displayname) = displayname {
        content.insert("displayname".to_owned(), json!(displayname));
    }
    Value::Object(content)
}

/// Resolve `{roomIdOrAlias}` to a local room id (Synapse
/// `ResolveRoomIdMixin.resolve_room_id`, the local-only cut).
async fn resolve_room_identifier(ctx: &Ctx, identifier: &str) -> Result<OwnedRoomId> {
    if let Ok(room_id) = RoomId::parse(identifier) {
        return Ok(room_id);
    }
    if let Ok(room_alias) = RoomAliasId::parse(identifier) {
        if room_alias.server_name().as_str() != ctx.config.server_name.as_str() {
            // Synapse would ask the alias's server over federation.
            return Err(bad_request(
                "Resolving room aliases on remote servers is not supported",
            ));
        }
        let mapping = shitpost_data::repo::rooms::get_association_from_room_alias(
            &ctx.database,
            room_alias.as_str(),
        )
        .await
        .map_err(db)?;
        return match mapping {
            Some(mapping) => mapping
                .room_id
                .parse()
                .map_err(|error| ApiError::internal_error(format!("room_id: {error}"))),
            None => Err(ApiError::not_found(format!(
                "Room alias {room_alias} not found"
            ))),
        };
    }
    Err(ApiError::invalid_param(format!(
        "{identifier} was not legal room ID or room room alias"
    )))
}

/// URL-safe unpadded base64 (Synapse `unpaddedbase64.encode_base64(urlsafe=True)`).
fn base64url_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(triple >> 6) as usize & 0x3f] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[triple as usize & 0x3f] as char);
        }
    }
    out
}

/// URL-safe unpadded base64 decode; `None` on malformed input.
fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for byte in input.bytes() {
        acc = (acc << 6) | value(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Local part of `_can_guest_join` (room_member.py:1545): a guest may join
/// only when `m.room.guest_access` says `can_join`.
async fn guest_can_join(ctx: &Ctx, room_id: &str) -> Result<bool> {
    let state = current_state_ids(ctx, room_id).await?;
    let Some(event_id) = state.get(&("m.room.guest_access".to_owned(), String::new())) else {
        return Ok(false);
    };
    let Some(event) = shitpost_data::repo::events::get_event(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Ok(false);
    };
    let json = message::wire_json(&event.event, &Default::default())?;
    Ok(json
        .get("content")
        .and_then(|content| content.get("guest_access"))
        .and_then(|value| value.as_str())
        == Some("can_join"))
}

#[cfg(test)]
mod tests {
    //! The pure helpers: batch-token codec and the membership state machine's
    //! action mapping (Synapse `update_membership_locked`'s
    //! `effective_membership_state`).

    use super::*;

    #[test]
    fn base64url_round_trips_room_ids() {
        for room in ["!abc:hs", "!x", "!long-enough:example.org"] {
            let encoded = base64url_encode(room.as_bytes());
            assert!(!encoded.contains('+') && !encoded.contains('/'));
            assert!(!encoded.contains('='));
            assert_eq!(base64url_decode(&encoded), Some(room.as_bytes().to_vec()));
        }
    }

    #[test]
    fn base64url_truncation_still_decodes_a_prefix() {
        let room = "!0123456789abcdef:example.org";
        let full = base64url_encode(room.as_bytes());
        let truncated = &full[..255.min(full.len())];
        let decoded = base64url_decode(truncated).expect("truncated base64 decodes");
        assert!(room.as_bytes().starts_with(&decoded));
        assert!(base64url_decode("!not-base64$$$").is_none());
    }

    #[test]
    fn effective_membership_maps_actions_like_synapse() {
        let base = |action: &str| MembershipRequest {
            requester: "@a:hs".to_owned(),
            target: "@b:hs".to_owned(),
            room_id: "!r:hs".to_owned(),
            action: action.to_owned(),
            txn_id: None,
            content: json!({}),
            prev_event_ids: None,
            new_room: false,
            ratelimit: true,
            device_id: None,
        };
        assert_eq!(base("join").effective_membership().unwrap(), "join");
        assert_eq!(base("invite").effective_membership().unwrap(), "invite");
        assert_eq!(base("knock").effective_membership().unwrap(), "knock");
        assert_eq!(base("ban").effective_membership().unwrap(), "ban");
        assert_eq!(base("leave").effective_membership().unwrap(), "leave");
        // kick and unban both become a leave event.
        assert_eq!(base("kick").effective_membership().unwrap(), "leave");
        assert_eq!(base("unban").effective_membership().unwrap(), "leave");
        assert!(base("explode").effective_membership().is_err());
    }
}
