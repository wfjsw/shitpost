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
use base64::Engine as _;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::client::knock::knock_room;
use ruma::api::client::membership::{
    forget_room, get_mutual_rooms, invite_user, join_room_by_id, join_room_by_id_or_alias,
    joined_rooms, kick_user, leave_room,
};
use ruma::api::error::ErrorKind;
use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use ruma::{OwnedRoomId, OwnedServerName, OwnedUserId, RoomAliasId, RoomId};
use serde_json::{Value, json};
use shitpost_core::config::{InviteRule, InviteRulesConfig};
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::TransactionTrait;
use shitpost_ephemeral::RateLimit;

use crate::Ctx;
use crate::event_auth;
use crate::message::{self, ClientEventPlan, ClientEventRequest};

// ---------------------------------------------------------------------------
// request plumbing: auth, path args, parse/respond
// ---------------------------------------------------------------------------

/// Resolve the request's access token to its meaning (Synapse
/// `Auth.get_user_by_req`). The route table has already required a token; this
/// is the authority that says *whose* — the internal hop's assertion or the
/// `access_tokens` join in `repo::auth`, never process memory.
pub(crate) async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    crate::auth::login::authenticate_route(ctx, request).await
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
    /// Servers to reach a remote room through (a remote alias's directory
    /// answer plus the client's `via`); empty for a local room.
    pub remote_room_hosts: Vec<OwnedServerName>,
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

/// Evaluate one invite against the invitee's MSC4155 account data. The stable
/// type wins when both names are present; the unstable name keeps Synapse
/// compatibility. A disabled experiment is the old allow-all behaviour.
pub(crate) async fn invite_rule_for(ctx: &Ctx, invitee: &str, inviter: &str) -> Result<InviteRule> {
    if !ctx.config.msc4155_enabled {
        return Ok(InviteRule::Allow);
    }
    let account_data = shitpost_data::repo::account_data::get_global_account_data_by_type_for_user(
        &ctx.database,
        invitee,
        shitpost_core::config::INVITE_PERMISSION_CONFIG_TYPE,
    )
    .await
    .map_err(db)?;
    let account_data = match account_data {
        Some(content) => Some(content),
        None => shitpost_data::repo::account_data::get_global_account_data_by_type_for_user(
            &ctx.database,
            invitee,
            shitpost_core::config::MSC4155_INVITE_PERMISSION_CONFIG_TYPE,
        )
        .await
        .map_err(db)?,
    };
    Ok(InviteRulesConfig::from_account_data(account_data.as_ref()).get_invite_rule(inviter))
}

/// Synapse `update_membership` + `update_membership_locked` +
/// `_local_membership_update`, plus the remote `make_*` / `send_*` branch for
/// a room this server is not resident in.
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

    // MSC4155: a blocked invite is rejected before any membership event or
    // federation request is written. Server admins bypass invite filtering;
    // ignored invites persist normally and are suppressed during push evaluation.
    if membership == "invite"
        && invite_rule_for(ctx, &request.target, &request.requester).await? == InviteRule::Block
        && !shitpost_data::repo::accounts::is_server_admin(&ctx.database, &request.requester)
            .await?
    {
        return Err(custom_code_error(
            StatusCode::FORBIDDEN,
            "ORG.MATRIX.MSC4155.M_INVITE_BLOCKED",
            "You are not permitted to invite this user.",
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

    // --- remote leave / reject / rescind -------------------------------
    // A room hosted elsewhere that this server is not resident in takes the
    // leave over federation: the event is signed here and sent to a resident
    // (`make_leave` -> `send_leave`) instead of being written locally
    // (Synapse `update_membership`'s not-`is_host_in_room` branch ->
    // `do_remotely_reject_invite`). "Resident" is a local joined member other
    // than the leaver — the leaver's own join sits in `local_current_membership`
    // and must not make a remote room look local. A local room, or one with
    // another local member, writes the event below; a remote failure is
    // returned, never silently downgraded to a local-only event.
    if membership == "leave" && !request.new_room {
        let local_members =
            shitpost_data::repo::rooms::get_local_users_in_room(&ctx.database, &request.room_id)
                .await
                .map_err(db)?;
        let resident = local_members.iter().any(|member| member != &request.target);
        if !resident {
            let mut hosts = remote_room_servers(ctx, &request.room_id).await?;
            for host in &request.remote_room_hosts {
                if !hosts.contains(host) {
                    hosts.push(host.clone());
                }
            }
            if !hosts.is_empty() {
                let remote = MembershipRequest {
                    remote_room_hosts: hosts,
                    ..request.clone()
                };
                return remote_membership(ctx, &remote, membership).await;
            }
        }
    }

    let room_version =
        shitpost_data::repo::rooms::get_room_version(&ctx.database, &request.room_id)
            .await
            .map_err(db)?;
    let state_before = current_state_ids(ctx, &request.room_id).await?;
    let prev_membership = current_membership(ctx, &request.room_id, &request.target).await?;

    // Synapse: a user may not reject the server notices invite (they may
    // leave once joined).
    if membership == "leave"
        && prev_membership.as_deref() == Some("invite")
        && crate::account::is_server_notice_room(ctx, &request.room_id).await?
    {
        return Err(custom_code_error(
            StatusCode::FORBIDDEN,
            "M_CANNOT_LEAVE_SERVER_NOTICE_ROOM",
            "You cannot reject this invite",
        ));
    }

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
                let same_content = message::wire_stored(&stored, &Default::default())
                    .map(|json| json.get("content").cloned())
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(&content);
                if same_sender && same_membership && same_content {
                    seed_member_home(
                        ctx,
                        &request.room_id,
                        &request.target,
                        old_event.as_str(),
                        stored.stream_ordering,
                        old_membership,
                    )
                    .await?;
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
        // No room row. A join or knock with servers to reach is the remote
        // path (`/make_join` -> `/send_join`, `/make_knock` ->
        // `/send_knock`); the creator join passes explicit prev events; a
        // leave needs a room this server already knows.
        if matches!(membership, "join" | "knock") && !request.remote_room_hosts.is_empty() {
            return remote_membership(ctx, request, membership).await;
        }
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
    //
    // An invite first settles whether the invitee exists. A user ID that an
    // application service claims through its user namespace is that service's
    // to answer for (`GET /_matrix/app/v1/users/{userId}`, Matrix Application
    // Service API): a service that says no is `M_NOT_FOUND`, checked before
    // anything goes over federation. Registered local users are never asked;
    // IDs outside every namespace keep the ordinary local/federation path.
    if membership == "invite"
        && let Ok(target) = request.target.parse::<ruma::OwnedUserId>()
    {
        let remote = target.server_name().as_str() != ctx.config.server_name.as_str();
        let local_unknown = !remote
            && shitpost_data::repo::accounts::get_user_by_id(&ctx.database, target.as_str())
                .await?
                .is_none();
        if (remote || local_unknown)
            && crate::appservice::users::user_exists(ctx, &target).await? == Some(false)
        {
            return Err(ApiError::not_found("The user does not exist"));
        }
        // A remote invitee is invited over federation instead: the signed
        // invite PDU goes to the invitee's server, and only its returned copy
        // is persisted (Synapse `room_member.py:_remote_invite`).
        if remote {
            return remote_invite(ctx, request, &content).await;
        }
    }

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
            sticky_duration_ms: None,
        },
    )
    .await?;

    let event_id = result
        .event_ids
        .first()
        .cloned()
        .ok_or_else(|| ApiError::internal_error("persist returned no event id"))?;
    let stream_ordering = result.stream_orderings.first().copied().unwrap_or(0);
    seed_member_home(
        ctx,
        &request.room_id,
        &request.target,
        &event_id,
        stream_ordering,
        membership,
    )
    .await?;
    Ok((event_id, stream_ordering))
}

/// Keep a remote member's home projection in step with the placement.
async fn seed_member_home(
    ctx: &Ctx,
    room_id: &str,
    user_id: &str,
    event_id: &str,
    stream_ordering: i64,
    membership: &str,
) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let Some(home) = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
    else {
        return Ok(());
    };
    if home.region == cluster.self_region() {
        return Ok(());
    }
    let Some(room) = cluster
        .directory()
        .get_room(room_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
    else {
        return Ok(());
    };
    let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Ok(());
    };
    let mut event: Value =
        serde_json::from_str(&body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    event["event_id"] = json!(event_id);
    event["room_id"] = json!(room_id);
    event["state_key"] = json!(user_id);
    if let Some(content) = event.get_mut("content").and_then(Value::as_object_mut) {
        content.insert("membership".to_owned(), json!(membership));
    } else {
        event["content"] = json!({"membership": membership});
    }
    crate::internal::call_seed_projection(
        ctx,
        &home.region,
        room_id,
        room.fence,
        user_id,
        &event,
        stream_ordering,
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// remote invites
// ---------------------------------------------------------------------------

/// The stripped state an invite carries for the invitee's client (Synapse
/// `room_member.py:_remote_invite`'s `invite_room_state`).
const INVITE_ROOM_STATE_TYPES: &[&str] = &[
    "m.room.create",
    "m.room.name",
    "m.room.avatar",
    "m.room.topic",
    "m.room.join_rules",
    "m.room.canonical_alias",
    "m.room.encryption",
    "m.room.server_acl",
];

/// The current state events of the types an invite strip carries.
async fn invite_room_state(ctx: &Ctx, room_id: &str) -> Result<Vec<Value>> {
    let state = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    let mut out = Vec::new();
    for event_type in INVITE_ROOM_STATE_TYPES {
        for ((kind, _), id) in &state {
            if kind != event_type {
                continue;
            }
            if let Some(body) =
                shitpost_data::repo::events::get_event_json(&ctx.database, id.as_str())
                    .await
                    .map_err(db)?
                && let Ok(value) = serde_json::from_str::<Value>(&body)
            {
                out.push(value);
            }
            break;
        }
    }
    Ok(out)
}

/// A refused invite keeps the resident's status/errcode when it has a Matrix
/// error body (Synapse's `_remote_invite` re-raises the `MatrixError`).
fn remote_invite_error(status: u16, bytes: &[u8]) -> ApiError {
    if let Ok(value) = serde_json::from_slice::<Value>(bytes)
        && let (Some(errcode), Some(message)) = (value["errcode"].as_str(), value["error"].as_str())
        && let Ok(status) = http::StatusCode::from_u16(status)
    {
        return custom_code_error(status, errcode, message);
    }
    ApiError::internal_error(format!("remote invite returned {status}"))
}

/// Synapse `room_member.py:_remote_invite`: build the signed invite PDU, POST
/// it to the invitee's server over `/invite/v2`, then persist the event the
/// resident returns (its signature included) locally.
async fn remote_invite(
    ctx: &Ctx,
    request: &MembershipRequest,
    content: &Value,
) -> Result<(String, i64)> {
    let target: OwnedUserId = request
        .target
        .parse()
        .map_err(|error: ruma::IdParseError| bad_request(error.to_string()))?;
    let plan = message::plan_client_event(
        ctx,
        &ClientEventRequest {
            room_id: request.room_id.clone(),
            sender: request.requester.clone(),
            device_id: request.device_id.clone(),
            event_type: "m.room.member".to_owned(),
            state_key: Some(request.target.clone()),
            content: content.clone(),
            txn_id: request.txn_id.clone(),
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        },
    )
    .await?;
    let event_id = match &plan {
        ClientEventPlan::Done(result) => {
            return Ok((
                result.event_ids.first().cloned().unwrap_or_default(),
                result.stream_orderings.first().copied().unwrap_or(0),
            ));
        }
        ClientEventPlan::Persist(prepared) => prepared.event_id().to_owned(),
    };
    let pdu = match &plan {
        ClientEventPlan::Persist(prepared) => prepared.pdu_json().clone(),
        ClientEventPlan::Done(_) => unreachable!("handled above"),
    };
    let room_version =
        shitpost_data::repo::rooms::get_room_version(&ctx.database, &request.room_id)
            .await
            .map_err(db)?
            .ok_or_else(|| {
                bad_request(format!(
                    "Room {} is not known to this server",
                    request.room_id
                ))
            })?;
    let invite_room_state = invite_room_state(ctx, &request.room_id).await?;
    let uri = format!(
        "/_matrix/federation/v2/invite/{}/{}",
        encode_component(&request.room_id),
        encode_component(&event_id)
    );
    let body = json!({
        "room_version": room_version,
        "event": pdu,
        "invite_room_state": invite_room_state,
    });
    let (status, bytes) =
        crate::directory::federation_post(ctx, target.server_name().as_str(), &uri, &body).await?;
    if status != 200 {
        return Err(remote_invite_error(status, &bytes));
    }
    let answer: Value = serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::internal_error(format!("invite reply: {error}")))?;

    let mut plan = plan;
    if let Some(event) = answer.get("event")
        && let ClientEventPlan::Persist(prepared) = &mut plan
    {
        prepared.set_pdu_json(event.clone());
    }
    let txn = ctx.database.begin().await.map_err(db)?;
    let result = message::persist_planned_client_event(&txn, plan).await?;
    txn.commit().await.map_err(db)?;
    Ok((
        result
            .event_ids
            .first()
            .cloned()
            .ok_or_else(|| ApiError::internal_error("persist returned no event id"))?,
        result.stream_orderings.first().copied().unwrap_or(0),
    ))
}

// ---------------------------------------------------------------------------
// remote join / knock
// ---------------------------------------------------------------------------

/// Hosts tried for one remote membership handshake (Synapse
/// `federation_client.make_join`'s bounded host walk).
const MAX_REMOTE_ATTEMPTS: usize = 3;

/// Room versions advertised to the resident server, newest first.
const SUPPORTED_ROOM_VERSIONS: [&str; 12] = [
    "12", "11", "10", "9", "8", "7", "6", "5", "4", "3", "2", "1",
];

/// Percent-encode one path segment (Synapse `urllib.parse.quote(safe="")`).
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

/// Synapse `update_membership`'s remote branch (`do_invite_join` and
/// `do_remotely_reject_invite`): ask a server that is in the room for a
/// template, sign it, send it, and persist the returned/known state. Tries
/// each host in turn.
async fn remote_membership(
    ctx: &Ctx,
    request: &MembershipRequest,
    membership: &'static str,
) -> Result<(String, i64)> {
    let mut last_error = None;
    for host in request.remote_room_hosts.iter().take(MAX_REMOTE_ATTEMPTS) {
        match remote_membership_on(ctx, request, membership, host).await {
            Ok(result) => return Ok(result),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| bad_request("No remote room hosts to try")))
}

async fn remote_membership_on(
    ctx: &Ctx,
    request: &MembershipRequest,
    membership: &str,
    host: &OwnedServerName,
) -> Result<(String, i64)> {
    let room = encode_component(&request.room_id);
    let user = encode_component(&request.target);
    let query = SUPPORTED_ROOM_VERSIONS
        .iter()
        .map(|version| format!("ver={version}"))
        .collect::<Vec<_>>()
        .join("&");
    // `make_leave` negotiates no version (the room's version is fixed); join
    // and knock advertise what this server can handle.
    let make_uri = if membership == "leave" {
        format!("/_matrix/federation/v1/make_leave/{room}/{user}")
    } else {
        format!("/_matrix/federation/v1/make_{membership}/{room}/{user}?{query}")
    };
    let (status, bytes) = crate::directory::federation_get(ctx, host.as_str(), &make_uri).await?;
    if status != 200 {
        return Err(ApiError::internal_error(format!(
            "make_{membership} on {host} returned {status}"
        )));
    }
    let make: Value = serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::internal_error(format!("make_{membership} reply: {error}")))?;
    let version = make["room_version"].as_str().ok_or_else(|| {
        ApiError::internal_error(format!("make_{membership} reply has no version"))
    })?;
    let rules = event_auth::room_version_rules(version)?;

    let mut pdu = make["event"].clone();
    let mut content = pdu["content"].clone();
    if !content.is_object() {
        content = json!({});
    }
    let object = content.as_object_mut().expect("just made an object");
    for (key, value) in request.content.as_object().into_iter().flatten() {
        object.insert(key.clone(), value.clone());
    }
    object.insert("membership".to_owned(), json!(membership));
    pdu["content"] = content;
    pdu["origin_server_ts"] = json!(shitpost_data::repo::auth::now_ms());

    let event_id = format!("${}", message::reference_hash_for_pdu(&pdu, &rules)?);
    if rules.signatures.check_event_id_server {
        pdu["event_id"] = json!(event_id.clone());
    }

    // The template's content hash covers the pre-filled content; refresh it
    // over what we are about to sign.
    let canonical: ruma::canonical_json::CanonicalJsonObject = serde_json::from_value(pdu.clone())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let hash = ruma::signatures::content_hash(&canonical)
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    pdu["hashes"] = json!({
        "sha256": base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash.as_bytes()),
    });
    crate::federation::sign_pdu(ctx, &mut pdu, &rules).await?;

    let (send_uri, body) = match membership {
        "join" => (
            format!("/_matrix/federation/v2/send_join/{room}/{event_id}"),
            pdu.clone(),
        ),
        "leave" => (
            format!("/_matrix/federation/v2/send_leave/{room}/{event_id}"),
            json!({"event": pdu.clone()}),
        ),
        _ => {
            let mut body = json!({"event": pdu.clone()});
            if let Some(reason) = request.content.get("reason") {
                body["reason"] = reason.clone();
            }
            (
                format!("/_matrix/federation/v1/send_knock/{room}/{event_id}"),
                body,
            )
        }
    };
    let (status, bytes) =
        crate::directory::federation_put(ctx, host.as_str(), &send_uri, &body).await?;
    if status != 200 {
        return Err(ApiError::internal_error(format!(
            "send_{membership} on {host} returned {status}"
        )));
    }
    let answer: Value = serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::internal_error(format!("send_{membership} reply: {error}")))?;
    if let Some(event) = answer.get("event") {
        pdu = event.clone();
    }
    if membership == "join" && answer.get("state_dag").is_some() {
        return crate::federation::persist_send_join_response(
            ctx,
            host.as_str(),
            &request.room_id,
            version,
            pdu,
            &answer,
        )
        .await;
    }
    let (state, chain) = match membership {
        "join" => (
            answer["state"].as_array().cloned().unwrap_or_default(),
            answer["auth_chain"].as_array().cloned().unwrap_or_default(),
        ),
        // `send_leave` answers `{}`; the invite's room state is already local.
        "leave" => (Vec::new(), Vec::new()),
        _ => (
            answer["knock_room_state"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
            Vec::new(),
        ),
    };
    // Every returned PDU must be signed by its sender's server before it can
    // become local room state; a bad one fails this host and the next is
    // tried.
    let verifier = crate::federation::verifier(ctx)?;
    for event in state.iter().chain(&chain) {
        let sender: ruma::OwnedUserId = event["sender"]
            .as_str()
            .ok_or_else(|| ApiError::internal_error("remote PDU has no sender"))?
            .parse()
            .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
        verifier
            .verify_event(event, sender.server_name().as_str(), &rules)
            .await
            .map_err(|error| {
                ApiError::internal_error(format!("remote event signature: {error}"))
            })?;
    }
    let result = persist_remote_membership(
        ctx,
        &request.room_id,
        version,
        &rules,
        &pdu,
        &event_id,
        &state,
        &chain,
    )
    .await?;
    if membership == "join" {
        let partial = answer["members_omitted"].as_bool().unwrap_or(false);
        let was_partial = repo::state::is_partial_state_room(&ctx.database, &request.room_id)
            .await
            .map_err(db)?;
        if partial || was_partial {
            let mut partial_ids: Vec<String> = answer["partial_state_event_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            partial_ids.push(event_id.clone());
            partial_ids.sort();
            partial_ids.dedup();
            let servers: Vec<String> = answer["servers_in_room"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            let txn = ctx.database.begin().await.map_err(db)?;
            if partial {
                let device_lists_stream_id =
                    repo::streams::stream_id_alloc::get_max_allocated(&txn, "device_lists_stream")
                        .await
                        .map_err(db)?;
                repo::state::stage_partial_state_room_txn(
                    &txn,
                    &request.room_id,
                    host.as_str(),
                    &event_id,
                    device_lists_stream_id,
                    &servers,
                )
                .await
                .map_err(db)?;
                repo::state::stage_partial_state_events_txn(&txn, &request.room_id, &partial_ids)
                    .await
                    .map_err(db)?;
            } else {
                let staged = repo::state::get_partial_state_event_ids(&txn, &request.room_id)
                    .await
                    .map_err(db)?;
                repo::state::advance_partial_state_room_txn(&txn, &request.room_id, &staged)
                    .await
                    .map_err(db)?;
            }
            txn.commit().await.map_err(db)?;
        }
    }
    Ok(result)
}

/// Persist the resident's state/auth chain as outliers, then the local
/// membership event itself (Synapse `_persist_auth_tree`).
#[allow(clippy::too_many_arguments)]
async fn persist_remote_membership(
    ctx: &Ctx,
    room_id: &str,
    version: &str,
    rules: &ruma::room_version_rules::RoomVersionRules,
    pdu: &Value,
    event_id: &str,
    state: &[Value],
    chain: &[Value],
) -> Result<(String, i64)> {
    let txn = ctx.database.begin().await.map_err(db)?;
    let sender = pdu["sender"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("membership PDU has no sender"))?;
    if shitpost_data::repo::rooms::get_room(&txn, room_id)
        .await
        .map_err(db)?
        .is_none()
    {
        shitpost_data::repo::rooms::store_room(&txn, room_id, sender, false, version)
            .await
            .map_err(db)?;
    }

    let mut outliers = Vec::new();
    for event in chain.iter().chain(state) {
        let Some(stored) = remote_outlier(event, room_id, rules).await? else {
            continue;
        };
        if shitpost_data::repo::events::get_event_json(&txn, &stored.event.event_id)
            .await
            .map_err(db)?
            .is_none()
        {
            outliers.push(historical_outlier(&stored));
        }
    }
    shitpost_data::repo::room_batch::persist_historical_events(&txn, &outliers)
        .await
        .map_err(db)?;

    let state_before: shitpost_core::types::StateMap<String> = state
        .iter()
        .filter_map(|event| {
            let state_key = event["state_key"].as_str()?;
            let event_type = event["type"].as_str()?;
            let id = remote_event_id(event, rules).ok()?;
            Some(((event_type.to_owned(), state_key.to_owned()), id))
        })
        .collect();

    let current: shitpost_core::types::StateMap<ruma::OwnedEventId> = state_before
        .iter()
        .filter_map(|((event_type, state_key), id)| {
            Some(((event_type.clone(), state_key.clone()), id.parse().ok()?))
        })
        .collect();
    shitpost_data::repo::state::update_current_state(&txn, room_id, current, Default::default())
        .await
        .map_err(db)?;

    let stored = remote_outlier(pdu, room_id, rules)
        .await?
        .ok_or_else(|| ApiError::internal_error("membership PDU is incomplete"))?;
    let mut item = stored;
    item.event.event_id = event_id.to_owned();
    item.context = shitpost_core::types::UnpersistedEventContext {
        state_group: None,
        state_before,
        app_service_requests: Vec::new(),
    };
    let region = ctx.cluster.as_ref().map(|cluster| cluster.self_region());
    let stream = shitpost_data::repo::persist::persist_events_txn_region(&txn, &[item], region)
        .await
        .map_err(db)?;
    txn.commit().await.map_err(db)?;
    Ok((event_id.to_owned(), stream.first().copied().unwrap_or(0)))
}

/// One remote PDU as an outlier to persist, or `None` for a room this is not
/// part of (a stray state event for another room).
async fn remote_outlier(
    pdu: &Value,
    room_id: &str,
    rules: &ruma::room_version_rules::RoomVersionRules,
) -> Result<Option<shitpost_data::repo::persist::EventToPersist>> {
    if pdu["room_id"].as_str() != Some(room_id) {
        return Ok(None);
    }
    let sender = pdu["sender"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("remote PDU has no sender"))?
        .to_owned();
    let event_type = pdu["type"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("remote PDU has no type"))?
        .to_owned();
    let state_key = pdu["state_key"].as_str().map(str::to_owned);
    let event_id = remote_event_id(pdu, rules)?;
    let event = shitpost_core::types::EventBase {
        event_id: event_id.clone(),
        room_id: room_id.to_owned(),
        sender,
        event_type,
        state_key,
        content: pdu["content"].clone(),
        origin_server_ts: pdu["origin_server_ts"].as_i64().unwrap_or(0),
    };
    Ok(Some(shitpost_data::repo::persist::EventToPersist {
        event,
        context: shitpost_core::types::UnpersistedEventContext {
            state_group: None,
            state_before: Default::default(),
            app_service_requests: Vec::new(),
        },
        prev_events: strings(pdu, "prev_events"),
        auth_events: strings(pdu, "auth_events"),
        prev_state_events: pdu
            .get("prev_state_events")
            .map(|_| strings(pdu, "prev_state_events")),
        depth: pdu["depth"].as_i64().unwrap_or(0),
        redacts: pdu["redacts"].as_str().map(str::to_owned),
        sticky_duration_ms: None,
        pdu_json: pdu.clone(),
        soft_failed: false,
    }))
}

/// The history-batch shape of a remote PDU: an outlier with no post-state.
fn historical_outlier(
    item: &shitpost_data::repo::persist::EventToPersist,
) -> shitpost_data::repo::room_batch::HistoricalEvent {
    shitpost_data::repo::room_batch::HistoricalEvent {
        event: item.event.clone(),
        prev_events: item.prev_events.clone(),
        auth_events: item.auth_events.clone(),
        depth: item.depth,
        pdu_json: item.pdu_json.clone(),
        prev_state_events: item.prev_state_events.clone(),
        state_after: Default::default(),
        outlier: true,
        insertion_event_id: None,
        batch_event_id: None,
        batch_id: None,
    }
}

fn strings(pdu: &Value, field: &str) -> Vec<String> {
    pdu[field]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

/// The PDU's event id, recomputed from its reference hash (a stripped state
/// event carries no id).
fn remote_event_id(
    pdu: &Value,
    rules: &ruma::room_version_rules::RoomVersionRules,
) -> Result<String> {
    let computed = format!("${}", message::reference_hash_for_pdu(pdu, rules)?);
    Ok(match pdu["event_id"].as_str() {
        Some(id) if id == computed => computed,
        Some(_) | None => computed,
    })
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

/// Servers with a current-state event in the room, this server excluded — the
/// hosts an out-of-band leave is offered to (Synapse `get_servers_in_room`).
async fn remote_room_servers(ctx: &Ctx, room_id: &str) -> Result<Vec<OwnedServerName>> {
    let state = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    let mut hosts: Vec<OwnedServerName> = Vec::new();
    for ((event_type, _), event_id) in &state {
        if event_type != "m.room.create" && event_type != "m.room.member" {
            continue;
        }
        let Some(stored) = shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
            .await
            .map_err(db)?
        else {
            continue;
        };
        let server = stored.event.sender().server_name();
        if server.as_str() != ctx.config.server_name.as_str()
            && !hosts.iter().any(|host| host.as_str() == server.as_str())
        {
            hosts.push(server.to_owned());
        }
    }
    Ok(hosts)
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

    let (room_id, servers) =
        resolve_room_identifier(ctx, request.room_id_or_alias.as_str()).await?;
    let remote_room_hosts = merge_remote_hosts(request.via.clone(), servers);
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
            remote_room_hosts,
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
    let (room_id, servers) =
        resolve_room_identifier(ctx, request.room_id_or_alias.as_str()).await?;
    let remote_room_hosts = merge_remote_hosts(request.via.clone(), servers);

    let event_content = request_body_content(&request.reason, None);
    let (_, _) = update_membership(
        ctx,
        &MembershipRequest {
            requester: session.user_id.to_string(),
            target: session.user_id.to_string(),
            room_id: room_id.to_string(),
            remote_room_hosts,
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
            remote_room_hosts: Vec::new(),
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
            remote_room_hosts: Vec::new(),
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
            remote_room_hosts: Vec::new(),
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
    invite_3pid_core(
        ctx,
        &session,
        &room_id,
        medium,
        address,
        id_server,
        id_access_token,
        false,
    )
    .await?;
    respond(invite_user::v3::Response::new())
}

/// The shared 3PID invite path: `/invite` with a 3PID body and
/// `/createRoom`'s `invite_3pid` list both land here.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn invite_3pid_core(
    ctx: &Ctx,
    session: &Session,
    room_id: &str,
    medium: &str,
    address: &str,
    id_server: &str,
    id_access_token: &str,
    is_direct: bool,
) -> Result<()> {
    crate::threepid::validate_id_server(id_server)?;
    ctx.ensure_room(room_id).await?;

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
        return Ok(());
    }

    // The cosmetic fields the IS copies into the invite mail. Only state that
    // exists is sent; `room_alias` is the canonical alias, never a bare path.
    let mut invite = serde_json::Map::new();
    invite.insert("address".to_owned(), json!(address));
    invite.insert("medium".to_owned(), json!(medium));
    invite.insert("room_id".to_owned(), json!(room_id));
    invite.insert("sender".to_owned(), json!(session.user_id.as_str()));
    if let Some(alias) = state_string(ctx, room_id, "m.room.canonical_alias", "", "alias").await? {
        invite.insert("room_alias".to_owned(), json!(alias));
    }
    if let Some(avatar) = state_string(ctx, room_id, "m.room.avatar", "", "url").await? {
        invite.insert("room_avatar_url".to_owned(), json!(avatar));
    }
    if let Some(rules) = state_string(ctx, room_id, "m.room.join_rules", "", "join_rule").await? {
        invite.insert("room_join_rules".to_owned(), json!(rules));
    }
    if let Some(name) = state_string(ctx, room_id, "m.room.name", "", "name").await? {
        invite.insert("room_name".to_owned(), json!(name));
    }
    if let Some(kind) = state_string(ctx, room_id, "m.room.create", "", "type").await? {
        invite.insert("room_type".to_owned(), json!(kind));
    }
    // A user without a profile row still invites; both fields are optional.
    if let Ok(Some(display_name)) = shitpost_data::repo::accounts::get_profile_displayname(
        &ctx.database,
        session.user_id.as_str(),
    )
    .await
    {
        invite.insert("sender_display_name".to_owned(), json!(display_name));
    }
    if let Ok(Some(avatar_url)) = shitpost_data::repo::accounts::get_profile_avatar_url(
        &ctx.database,
        session.user_id.as_str(),
    )
    .await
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
    if is_direct {
        content.insert("is_direct".to_owned(), json!(true));
    }
    message::create_and_send_nonmember_event(
        ctx,
        &ClientEventRequest {
            room_id: room_id.to_owned(),
            sender: session.user_id.to_string(),
            device_id: session.device_id.as_ref().map(ToString::to_string),
            event_type: "m.room.third_party_invite".to_owned(),
            state_key: Some(stored.token),
            content: Value::Object(content),
            txn_id: None,
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        },
    )
    .await?;
    Ok(())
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
            remote_room_hosts: Vec::new(),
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

/// Resolve `{roomIdOrAlias}` to a room id and the servers it can be reached
/// through (Synapse `ResolveRoomIdMixin.resolve_room_id`): a room id needs
/// none, a local alias resolves from the store, a remote alias is looked up
/// on its own server over federation.
async fn resolve_room_identifier(
    ctx: &Ctx,
    identifier: &str,
) -> Result<(OwnedRoomId, Vec<OwnedServerName>)> {
    if let Ok(room_id) = RoomId::parse(identifier) {
        return Ok((room_id, Vec::new()));
    }
    if let Ok(room_alias) = RoomAliasId::parse(identifier) {
        if room_alias.server_name().as_str() != ctx.config.server_name.as_str() {
            return crate::directory::query_remote_alias(ctx, &room_alias).await;
        }
        let mapping = shitpost_data::repo::rooms::get_association_from_room_alias(
            &ctx.database,
            room_alias.as_str(),
        )
        .await
        .map_err(db)?;
        return match mapping {
            Some(mapping) => Ok((
                mapping
                    .room_id
                    .parse()
                    .map_err(|error| ApiError::internal_error(format!("room_id: {error}")))?,
                Vec::new(),
            )),
            None => Err(ApiError::not_found(format!(
                "Room alias {room_alias} not found"
            ))),
        };
    }
    Err(ApiError::invalid_param(format!(
        "{identifier} was not legal room ID or room room alias"
    )))
}

/// The client's `via` servers followed by the directory's, without
/// duplicates and in that order.
fn merge_remote_hosts(
    mut via: Vec<OwnedServerName>,
    servers: Vec<OwnedServerName>,
) -> Vec<OwnedServerName> {
    for server in servers {
        if !via.contains(&server) {
            via.push(server);
        }
    }
    via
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
    let json = message::wire_stored(&event, &Default::default())?;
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

    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use ruma::canonical_json::{CanonicalJsonObject, RedactingSerializer};
    use ruma::room_version_rules::RoomVersionRules;
    use shitpost_cluster::Cluster;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::*;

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

    fn config() -> shitpost_core::Config {
        shitpost_core::Config {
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
            media: MediaConfig::default(),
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
        }
    }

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

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_state_dag.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/2100_federation.sql"),
            include_str!("../../shitpost-data/src/migrations/2200_federation_outbox.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    /// A context with `http://` federation transport and a signer.
    async fn test_ctx(db: DatabaseConnection) -> (Ctx, Arc<TestSigner>) {
        let signer = Arc::new(TestSigner::new());
        let mut ctx = Ctx::new(config(), db).await.unwrap();
        ctx.config.cluster.federation_insecure = true;
        ctx.cluster = Some(Cluster::from_directory(
            shitpost_core::config::ClusterConfig {
                federation_insecure: true,
                ..Default::default()
            },
            Arc::new(MemoryDirectory::default()),
        ));
        ctx.signer = Some(signer.clone());
        (ctx, signer)
    }

    async fn seed_user(db: &DatabaseConnection, user_id: &str, token: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO users (name, is_guest, deactivated, locked, suspended) \
             VALUES ('{user_id}', 0, 0, FALSE, FALSE)"
        ))
        .await
        .expect("user");
        db.execute_unprepared(&format!(
            "INSERT INTO access_tokens (id, user_id, device_id, token) \
             VALUES ((SELECT COALESCE(MAX(id), 0) + 1 FROM access_tokens), \
             '{user_id}', 'DEVICE', '{token}')"
        ))
        .await
        .expect("token");
    }

    /// Sign `event` as `server` with `signer` (the PDU half of
    /// [`crate::federation::sign_pdu`]).
    async fn sign_event(
        server: &str,
        signer: &TestSigner,
        event: &mut Value,
        rules: &RoomVersionRules,
    ) {
        use ed25519_dalek::Signer as _;
        let mut unsigned = event.clone();
        let object = unsigned.as_object_mut().unwrap();
        object.remove("signatures");
        object.remove("unsigned");
        let canonical: CanonicalJsonObject = serde_json::from_value(unsigned).unwrap();
        let payload = RedactingSerializer::new()
            .rules(&rules.redaction)
            .serialize(&canonical)
            .unwrap();
        let signature = signer.0.sign(payload.as_bytes());
        event["signatures"] = json!({
            server: {
                "ed25519:test": base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(signature.to_bytes()),
            },
        });
    }

    /// The resident's public room state, signed as `server`.
    async fn stub_state(server: &str, signer: &TestSigner, kind: &str) -> Vec<Value> {
        let rules = crate::event_auth::room_version_rules("10").unwrap();
        let room_id = "!remote:example.net";
        let creator = format!("@creator:{server}");
        let join_rule = if kind == "knock" { "knock" } else { "public" };
        let mut events = Vec::new();
        for (event_type, content) in [
            (
                "m.room.create",
                json!({"room_version": "10", "creator": creator}),
            ),
            ("m.room.join_rules", json!({"join_rule": join_rule})),
            (
                "m.room.power_levels",
                json!({"users_default": 0, "invite": 0}),
            ),
        ] {
            let mut event = json!({
                "room_id": room_id,
                "sender": creator,
                "type": event_type,
                "state_key": "",
                "origin_server_ts": 1_000,
                "depth": 1,
                "prev_events": [],
                "auth_events": [],
                "content": content,
            });
            let id = format!(
                "${}",
                message::reference_hash_for_pdu(&event, &rules).unwrap()
            );
            event["event_id"] = json!(id);
            sign_event(server, signer, &mut event, &rules).await;
            events.push(event);
        }
        events
    }

    /// A resident server: answers the directory query, the `make_*` /
    /// `send_*` handshake for `kind` (`join` or `knock`) and the out-of-band
    /// `make_leave` / `send_leave` pair, recording paths.
    async fn spawn_federation_stub(
        kind: &str,
        signer: &TestSigner,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        spawn_federation_stub_with_leave_status(kind, signer, 200).await
    }

    /// [`spawn_federation_stub`] with a chosen `make_leave` status, so a
    /// refused remote leave can be exercised.
    async fn spawn_federation_stub_with_leave_status(
        kind: &str,
        signer: &TestSigner,
        leave_status: u16,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let name = format!("127.0.0.1:{port}");
        let state = stub_state(&name, signer, kind).await;
        let auth: Vec<String> = state
            .iter()
            .filter_map(|event| event["event_id"].as_str().map(str::to_owned))
            .collect();
        let template = json!({
            "room_id": "!remote:example.net",
            "sender": "@u:example.org",
            "type": "m.room.member",
            "state_key": "@u:example.org",
            "origin_server_ts": 2_000,
            "depth": 2,
            "prev_events": [],
            "auth_events": auth,
            "content": {"membership": kind},
        });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let stub_name = name.clone();
        let app = axum::Router::new().fallback(move |request: http::Request<axum::body::Body>| {
            let recorded = recorded.clone();
            let name = stub_name.clone();
            let state = state.clone();
            let template = template.clone();
            async move {
                let uri = request.uri().to_string();
                recorded
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(uri.clone());
                let body = if uri.starts_with("/_matrix/federation/v1/query/directory") {
                    json!({
                        "room_id": "!remote:example.net",
                        "servers": [name],
                    })
                } else if uri.contains("/make_join/") || uri.contains("/make_knock/") {
                    json!({"room_version": "10", "event": template})
                } else if uri.contains("/send_join/") {
                    json!({"state": state, "auth_chain": []})
                } else if uri.contains("/make_leave/") {
                    if leave_status != 200 {
                        return http::Response::builder()
                            .status(leave_status)
                            .header(http::header::CONTENT_TYPE, "application/json")
                            .body(axum::body::Body::from(
                                json!({"errcode": "M_FORBIDDEN", "error": "no"}).to_string(),
                            ))
                            .unwrap();
                    }
                    let mut leave = template.clone();
                    leave["content"] = json!({"membership": "leave"});
                    json!({"room_version": "10", "event": leave})
                } else if uri.contains("/send_leave/") {
                    json!({})
                } else {
                    json!({"knock_room_state": state})
                };
                http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap()
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::task::yield_now().await;
        (name, seen)
    }

    async fn seed_remote_key(ctx: &Ctx, server: &str, signer: &TestSigner) {
        let doc = json!({
            "server_name": server,
            "valid_until_ts": shitpost_data::repo::auth::now_ms() + 3_600_000,
            "verify_keys": {
                "ed25519:test": {
                    "key": base64::engine::general_purpose::STANDARD_NO_PAD.encode(signer.public()),
                },
            },
        });
        ctx.cluster
            .as_ref()
            .unwrap()
            .directory()
            .put_remote_key(server, doc, Duration::from_secs(3600))
            .await
            .unwrap();
    }

    fn post_request(uri: &str, token: &str) -> HttpRequest<Bytes> {
        HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from_static(b"{}"))
            .unwrap()
    }

    async fn response_json(response: Response) -> (StatusCode, Value) {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn assert_handshake(seen: &Arc<Mutex<Vec<String>>>, kind: &str) {
        let seen = seen.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert!(
            seen[0].starts_with("/_matrix/federation/v1/query/directory?room_alias="),
            "unexpected request {}",
            seen[0]
        );
        assert!(seen[0].contains("%23room"));
        assert!(
            seen[1].starts_with(&format!("/_matrix/federation/v1/make_{kind}/")),
            "unexpected request {}",
            seen[1]
        );
        assert!(
            seen[2].starts_with(&format!("/_matrix/federation/v1/send_{kind}/"))
                || seen[2].starts_with(&format!("/_matrix/federation/v2/send_{kind}/")),
            "unexpected request {}",
            seen[2]
        );
    }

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
            remote_room_hosts: Vec::new(),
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

    #[tokio::test]
    async fn join_by_remote_alias_completes_a_remote_join() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@u:example.org", "syt_u").await;
        let remote = TestSigner::new();
        let (server, seen) = spawn_federation_stub("join", &remote).await;
        seed_remote_key(&ctx, &server, &remote).await;

        let path = format!("/_matrix/client/v3/join/%23room%3A{server}");
        let (status, body) =
            response_json(join_room(&ctx, post_request(&path, "syt_u")).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["room_id"], "!remote:example.net");
        assert_handshake(&seen, "join");

        let room = "!remote:example.net";
        for event_type in ["m.room.create", "m.room.join_rules"] {
            assert!(
                shitpost_data::repo::state::get_current_state_event_id(
                    &ctx.database,
                    room,
                    event_type,
                    "",
                )
                .await
                .unwrap()
                .is_some(),
                "{event_type} is current state"
            );
        }
        let member = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            room,
            "m.room.member",
            "@u:example.org",
        )
        .await
        .unwrap()
        .unwrap();
        let stored = shitpost_data::repo::events::get_event_json(&ctx.database, member.as_str())
            .await
            .unwrap()
            .unwrap();
        let stored: Value = serde_json::from_str(&stored).unwrap();
        // v3+ PDUs carry their id outside the event body.
        assert!(stored.get("event_id").is_none());
        assert_eq!(stored["content"]["membership"], "join");
    }

    #[tokio::test]
    async fn knock_by_remote_alias_completes_a_remote_knock() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@u:example.org", "syt_u").await;
        let remote = TestSigner::new();
        let (server, seen) = spawn_federation_stub("knock", &remote).await;
        seed_remote_key(&ctx, &server, &remote).await;

        let path = format!("/_matrix/client/v3/knock/%23room%3A{server}");
        let (status, body) = response_json(
            knock_room(&ctx, post_request(&path, "syt_u"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["room_id"], "!remote:example.net");
        assert_handshake(&seen, "knock");
        assert_eq!(
            shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                &ctx.database,
                "@u:example.org",
                "!remote:example.net",
            )
            .await
            .unwrap()
            .map(|(_, membership)| membership)
            .as_deref(),
            Some("knock")
        );
    }

    /// Store remote room state locally the way an earlier federation
    /// exchange would have left it: rows, current state, and one shared state
    /// group behind the newest tip so an incoming PDU can resolve its state
    /// before.
    async fn seed_remote_state(ctx: &Ctx, server: &str, state: &[Value]) {
        let room = "!remote:example.net";
        let creator = format!("@creator:{server}");
        shitpost_data::repo::rooms::store_room(&ctx.database, room, &creator, false, "10")
            .await
            .unwrap();
        let mut full: shitpost_core::types::StateMap<ruma::OwnedEventId> = Default::default();
        for (index, event) in state.iter().enumerate() {
            let id = event["event_id"].as_str().unwrap().to_owned();
            let event_type = event["type"].as_str().unwrap().to_owned();
            let state_key = event["state_key"].as_str().unwrap_or("").to_owned();
            let body = event.to_string().replace('\'', "''");
            // Above the ids the stream allocator hands out for this DB.
            let stream = 10_000 + index as i64;
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, \
                     depth, origin_server_ts, received_ts, sender, stream_ordering, state_key) \
                     VALUES ({index}, '{id}', '{event_type}', '{room}', 0, {index}, 1000, 1000, \
                     '{creator}', {stream}, '{state_key}')"
                ))
                .await
                .unwrap();
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO event_json (event_id, room_id, internal_metadata, json, \
                     format_version) VALUES ('{id}', '{room}', '{{}}', '{body}', 2)"
                ))
                .await
                .unwrap();
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO current_state_events (event_id, room_id, type, state_key, \
                     membership, event_stream_ordering) VALUES ('{id}', '{room}', \
                     '{event_type}', '{state_key}', NULL, {stream})"
                ))
                .await
                .unwrap();
            full.insert((event_type, state_key), id.parse().unwrap());
        }
        // The newest event alone is the tip; every state event shares its
        // full map, so resolution is the fast path.
        let tip = state.last().unwrap()["event_id"]
            .as_str()
            .unwrap()
            .to_owned();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_forward_extremities (event_id, room_id) VALUES ('{tip}', '{room}')"
            ))
            .await
            .unwrap();
        let txn = ctx.database.begin().await.unwrap();
        shitpost_data::repo::state::store_state_group(&txn, &tip, room, None, None, Some(full))
            .await
            .unwrap();
        txn.commit().await.unwrap();
    }

    /// Put a signed remote invite for `@u:example.org` in a remote room
    /// through the inbound federation handler, the way another server's
    /// invite arrives.
    async fn seed_remote_invite(ctx: &Ctx, server: &str, signer: &TestSigner) {
        let room = "!remote:example.net";
        let rules = crate::event_auth::room_version_rules("10").unwrap();
        let mut state = stub_state(server, signer, "join").await;
        // The invite's auth check needs the inviter to be joined.
        let creator = format!("@creator:{server}");
        let auth: Vec<String> = state
            .iter()
            .filter_map(|event| event["event_id"].as_str().map(str::to_owned))
            .collect();
        let mut join = json!({
            "room_id": room,
            "sender": creator,
            "type": "m.room.member",
            "state_key": creator,
            "origin_server_ts": 1_500,
            "depth": 3,
            "prev_events": [auth.last().unwrap()],
            "auth_events": auth,
            "content": {"membership": "join"},
        });
        let join_id = format!(
            "${}",
            message::reference_hash_for_pdu(&join, &rules).unwrap()
        );
        join["event_id"] = json!(join_id);
        sign_event(server, signer, &mut join, &rules).await;
        state.push(join);
        seed_remote_state(ctx, server, &state).await;
        let ids: Vec<String> = state
            .iter()
            .filter_map(|event| event["event_id"].as_str().map(str::to_owned))
            .collect();
        let mut pdu = json!({
            "room_id": room,
            "sender": format!("@creator:{server}"),
            "type": "m.room.member",
            "state_key": "@u:example.org",
            "origin_server_ts": 2_000,
            "depth": 20,
            // The newest remote state event alone: its state group already
            // holds the whole room state (the seed shares one group).
            "prev_events": [ids.last().unwrap()],
            "auth_events": ids,
            "content": {"membership": "invite"},
        });
        let event_id = format!(
            "${}",
            message::reference_hash_for_pdu(&pdu, &rules).unwrap()
        );
        pdu["event_id"] = json!(event_id);
        sign_event(server, signer, &mut pdu, &rules).await;
        let body = json!({"room_version": "10", "event": pdu, "invite_room_state": state});
        crate::federation::invite(ctx, room, &event_id, body, server, true)
            .await
            .expect("invite accepted");
    }

    async fn assert_leave_event(ctx: &Ctx, room: &str, user: &str) {
        let member = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            room,
            "m.room.member",
            user,
        )
        .await
        .unwrap()
        .expect("member state exists");
        assert!(
            !member.as_str().starts_with("$sh-leave"),
            "a real event id, not the old placeholder: {member}"
        );
        let stored = shitpost_data::repo::events::get_event_json(&ctx.database, member.as_str())
            .await
            .unwrap()
            .expect("stored event");
        let stored: Value = serde_json::from_str(&stored).unwrap();
        assert!(stored.get("event_id").is_none());
        assert_eq!(stored["content"]["membership"], "leave");
    }

    /// A leave from a room hosted elsewhere federates, even when the leaver is
    /// the only local user (their own join must not look like residency): the
    /// event is a signed `make_leave` / `send_leave` and the resident's copy
    /// becomes the current membership.
    #[tokio::test]
    async fn leave_with_one_local_user_in_a_remote_room_federates() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@u:example.org", "syt_u").await;
        let remote = TestSigner::new();
        let (server, seen) = spawn_federation_stub("join", &remote).await;
        seed_remote_key(&ctx, &server, &remote).await;

        let path = format!("/_matrix/client/v3/join/%23room%3A{server}");
        join_room(&ctx, post_request(&path, "syt_u"))
            .await
            .expect("remote join");
        // The leaver is the room's only local joined member here.
        assert_eq!(
            shitpost_data::repo::rooms::get_local_users_in_room(
                &ctx.database,
                "!remote:example.net",
            )
            .await
            .unwrap(),
            vec!["@u:example.org".to_owned()]
        );

        let leave = "/_matrix/client/v3/rooms/!remote:example.net/leave";
        let response = leave_room(&ctx, post_request(leave, "syt_u"))
            .await
            .expect("remote leave");
        assert_eq!(response.status(), StatusCode::OK);

        let seen = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(seen.len(), 5, "{seen:?}");
        assert!(
            seen[3].starts_with("/_matrix/federation/v1/make_leave/"),
            "unexpected request {}",
            seen[3]
        );
        assert!(
            seen[4].starts_with("/_matrix/federation/v2/send_leave/"),
            "unexpected request {}",
            seen[4]
        );
        assert_leave_event(&ctx, "!remote:example.net", "@u:example.org").await;
        assert_eq!(
            shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                &ctx.database,
                "@u:example.org",
                "!remote:example.net",
            )
            .await
            .unwrap()
            .map(|(_, membership)| membership)
            .as_deref(),
            Some("leave")
        );
    }

    /// A refused remote leave is the request's error — it is never silently
    /// replaced by a local-only event.
    #[tokio::test]
    async fn refused_remote_leave_does_not_write_a_local_event() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@u:example.org", "syt_u").await;
        let remote = TestSigner::new();
        let (server, _seen) = spawn_federation_stub_with_leave_status("join", &remote, 403).await;
        seed_remote_key(&ctx, &server, &remote).await;

        let path = format!("/_matrix/client/v3/join/%23room%3A{server}");
        join_room(&ctx, post_request(&path, "syt_u"))
            .await
            .expect("remote join");
        let before = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            "!remote:example.net",
            "m.room.member",
            "@u:example.org",
        )
        .await
        .unwrap()
        .unwrap();

        let leave = "/_matrix/client/v3/rooms/!remote:example.net/leave";
        let error = leave_room(&ctx, post_request(leave, "syt_u"))
            .await
            .expect_err("the resident refused");
        assert!(
            error.to_string().contains("403"),
            "the refusal surfaces: {error}"
        );
        let after = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            "!remote:example.net",
            "m.room.member",
            "@u:example.org",
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(before, after, "no local leave event was written");
    }

    /// Rejecting a remote invite is the same federated leave from `invite`.
    #[tokio::test]
    async fn rejecting_a_remote_invite_federates_the_leave() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@u:example.org", "syt_u").await;
        let remote = TestSigner::new();
        let (server, seen) = spawn_federation_stub("join", &remote).await;
        seed_remote_key(&ctx, &server, &remote).await;
        seed_remote_invite(&ctx, &server, &remote).await;

        let leave = "/_matrix/client/v3/rooms/!remote:example.net/leave";
        let response = leave_room(&ctx, post_request(leave, "syt_u"))
            .await
            .expect("reject");
        assert_eq!(response.status(), StatusCode::OK);

        let seen = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen[0].starts_with("/_matrix/federation/v1/make_leave/"));
        assert!(seen[1].starts_with("/_matrix/federation/v2/send_leave/"));
        assert_leave_event(&ctx, "!remote:example.net", "@u:example.org").await;
    }

    // -- appservice invitee ownership --------------------------------------

    /// A mock AS owning `@irc_.*` that answers every user query with `status`.
    async fn spawn_user_query_as(status: u16) -> String {
        use axum::routing::get;

        let router = axum::Router::new().route(
            "/_matrix/app/v1/users/{userId}",
            get(move || async move {
                http::Response::builder()
                    .status(status)
                    .body(axum::body::Body::empty())
                    .unwrap()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    /// Register the `irc` AS (sender `@ircas:example.org`, `@irc_.*` users).
    async fn register_irc_appservice(ctx: &Ctx, url: &str) {
        use shitpost_data::entity::application_services;
        use shitpost_data::sea_orm::ActiveValue::Set;

        let model = application_services::ActiveModel {
            id: Set("irc".to_owned()),
            token: Set("as-tok".to_owned()),
            sender: Set("@ircas:example.org".to_owned()),
            url: Set(Some(url.to_owned())),
            hs_token: Set(Some("hs-tok".to_owned())),
            namespaces: Set(Some(
                json!({ "users": [{ "regex": "@irc_.*", "exclusive": true }] }).to_string(),
            )),
            protocols: Set(None),
            rate_limited: Set(false),
            supports_ephemeral: Set(false),
            ip_range_whitelist: Set(None),
        };
        shitpost_data::repo::appservice::upsert_app_service(&ctx.database, &model)
            .await
            .expect("upsert appservice");
    }

    async fn create_local_room(ctx: &Ctx, token: &str) -> String {
        let response =
            crate::rooms::create_room(ctx, post_request("/_matrix/client/v3/createRoom", token))
                .await
                .expect("create room");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        body["room_id"].as_str().expect("room_id").to_owned()
    }

    fn invite_http(room_id: &str, token: &str, target: &str) -> HttpRequest<Bytes> {
        HttpRequest::builder()
            .method("POST")
            .uri(format!(
                "/_matrix/client/v3/rooms/{}/invite",
                encode_component(room_id)
            ))
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(json!({ "user_id": target }).to_string()))
            .unwrap()
    }

    async fn member_content(ctx: &Ctx, room: &str, user: &str) -> Option<Value> {
        let id = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            room,
            "m.room.member",
            user,
        )
        .await
        .unwrap()?;
        let body = shitpost_data::repo::events::get_event_json(&ctx.database, id.as_str())
            .await
            .unwrap()?;
        let event: Value = serde_json::from_str(&body).unwrap();
        event.get("content").cloned()
    }

    #[tokio::test]
    async fn msc4155_blocks_invites_and_allow_rules_take_precedence() {
        let db = test_db().await;
        let (mut ctx, _signer) = test_ctx(db).await;
        ctx.config.msc4155_enabled = true;
        seed_user(&ctx.database, "@alice:example.org", "alice").await;
        seed_user(&ctx.database, "@bob:example.org", "bob").await;
        shitpost_data::repo::account_data::add_account_data_for_user(
            &ctx.database,
            "@bob:example.org",
            shitpost_core::config::MSC4155_INVITE_PERMISSION_CONFIG_TYPE,
            &json!({"blocked_users": ["@alice:example.org"]}),
        )
        .await
        .unwrap();
        let room = create_local_room(&ctx, "alice").await;

        let error = invite_user(&ctx, invite_http(&room, "alice", "@bob:example.org"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        let ruma::api::error::ErrorBody::Json(body) = &error.0.body else {
            panic!("expected a JSON Matrix error: {error:?}");
        };
        assert_eq!(body["errcode"], "ORG.MATRIX.MSC4155.M_INVITE_BLOCKED");
        assert!(
            member_content(&ctx, &room, "@bob:example.org")
                .await
                .is_none()
        );

        // Stable account data takes precedence over the unstable alias. Its
        // user allow rule beats both the user and server block rules.
        shitpost_data::repo::account_data::add_account_data_for_user(
            &ctx.database,
            "@bob:example.org",
            shitpost_core::config::INVITE_PERMISSION_CONFIG_TYPE,
            &json!({
                "allowed_users": ["@alice:example.org"],
                "blocked_users": ["@alice:example.org"],
                "blocked_servers": ["*"]
            }),
        )
        .await
        .unwrap();
        let response = invite_user(&ctx, invite_http(&room, "alice", "@bob:example.org"))
            .await
            .expect("allowed invite");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            member_content(&ctx, &room, "@bob:example.org")
                .await
                .unwrap()["membership"],
            "invite"
        );
    }

    #[tokio::test]
    async fn msc4155_server_switch_and_content_toggle_allow_invites() {
        let db = test_db().await;
        let (mut ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice").await;
        seed_user(&ctx.database, "@bob:example.org", "bob").await;
        seed_user(&ctx.database, "@carol:example.org", "carol").await;
        shitpost_data::repo::account_data::add_account_data_for_user(
            &ctx.database,
            "@bob:example.org",
            shitpost_core::config::MSC4155_INVITE_PERMISSION_CONFIG_TYPE,
            &json!({"blocked_servers": ["*"]}),
        )
        .await
        .unwrap();
        shitpost_data::repo::account_data::add_account_data_for_user(
            &ctx.database,
            "@carol:example.org",
            shitpost_core::config::INVITE_PERMISSION_CONFIG_TYPE,
            &json!({
                "enabled": false,
                "blocked_users": ["@alice:example.org"]
            }),
        )
        .await
        .unwrap();
        let room = create_local_room(&ctx, "alice").await;

        // The process switch defaults off, preserving AllowAll behaviour.
        invite_user(&ctx, invite_http(&room, "alice", "@bob:example.org"))
            .await
            .expect("MSC4155 disabled");
        ctx.config.msc4155_enabled = true;
        invite_user(&ctx, invite_http(&room, "alice", "@carol:example.org"))
            .await
            .expect("account-data toggle disabled");
        assert_eq!(
            member_content(&ctx, &room, "@bob:example.org")
                .await
                .unwrap()["membership"],
            "invite"
        );
        assert_eq!(
            member_content(&ctx, &room, "@carol:example.org")
                .await
                .unwrap()["membership"],
            "invite"
        );
    }

    /// A remote AS user that the service says does not exist fails the invite
    /// with `M_NOT_FOUND` — no federation invite is attempted.
    #[tokio::test]
    async fn unknown_appservice_invitee_is_not_found_before_federation() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice").await;
        register_irc_appservice(&ctx, &spawn_user_query_as(404).await).await;
        let room = create_local_room(&ctx, "alice").await;

        for target in ["@irc_bob:other.example", "@irc_bob:example.org"] {
            let error = invite_user(&ctx, invite_http(&room, "alice", target))
                .await
                .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::NOT_FOUND, "{target}");
            assert_eq!(
                error.errcode(),
                ruma::api::error::ErrorCode::NotFound,
                "{target}"
            );
        }
        assert!(
            member_content(&ctx, &room, "@irc_bob:other.example")
                .await
                .is_none()
        );
    }

    /// A known local user is not asked about, even inside the namespace.
    #[tokio::test]
    async fn known_local_appservice_user_skips_the_query() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice").await;
        seed_user(&ctx.database, "@irc_zed:example.org", "zed").await;
        register_irc_appservice(&ctx, &spawn_user_query_as(404).await).await;
        let room = create_local_room(&ctx, "alice").await;

        let response = invite_user(&ctx, invite_http(&room, "alice", "@irc_zed:example.org"))
            .await
            .expect("invite");
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// A service that vouches for a local user gets the ordinary local invite.
    #[tokio::test]
    async fn appservice_confirmed_local_user_is_invited_locally() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice").await;
        register_irc_appservice(&ctx, &spawn_user_query_as(200).await).await;
        let room = create_local_room(&ctx, "alice").await;

        let response = invite_user(&ctx, invite_http(&room, "alice", "@irc_bob:example.org"))
            .await
            .expect("invite");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            member_content(&ctx, &room, "@irc_bob:example.org")
                .await
                .unwrap()["membership"],
            "invite"
        );
    }

    /// A service-vouched remote user still goes over federation.
    #[tokio::test]
    async fn appservice_confirmed_remote_user_is_invited_over_federation() {
        let db = test_db().await;
        let (ctx, _signer) = test_ctx(db).await;
        seed_user(&ctx.database, "@alice:example.org", "alice").await;
        let remote = TestSigner::new();
        let (server, seen) = spawn_federation_stub("join", &remote).await;
        seed_remote_key(&ctx, &server, &remote).await;
        register_irc_appservice(&ctx, &spawn_user_query_as(200).await).await;
        let room = create_local_room(&ctx, "alice").await;
        let target = format!("@irc_bob:{server}");

        let response = invite_user(&ctx, invite_http(&room, "alice", &target))
            .await
            .expect("invite");
        assert_eq!(response.status(), StatusCode::OK);
        let seen = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            seen.iter()
                .any(|path| path.starts_with("/_matrix/federation/v2/invite/")),
            "{seen:?}"
        );
        assert_eq!(
            member_content(&ctx, &room, &target).await.unwrap()["membership"],
            "invite"
        );
    }
}
