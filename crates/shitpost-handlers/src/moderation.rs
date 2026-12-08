//! `moderation` service group. One function per operationId.
//!
//! Synapse cuts ported here (servlet -> handler -> store, one module):
//!
//! * `rest/client/reporting.py` + `handlers/reports.py` — `reportEvent`,
//!   `reportRoom`, `reportUser`. The report id is allocated from the durable
//!   `stream_sequences` rows inside the insert's transaction (Synapse's
//!   process-local `IdGenerator` is forbidden); `reportUser` is rate limited
//!   by the Redis leaky bucket (`rc_reports`), not a process-local bucket.
//! * `rest/admin/users.py:WhoisRestServlet` + `handlers/admin.py:get_whois` —
//!   `getWhoIs`, reading `user_ips`.
//! * `rest/admin/users.py` + admin.yaml (MSC4323) — the `users.locked` /
//!   `users.suspended` reads and writes (`setAdminLockUser` revokes the
//!   target's access tokens in the same transaction). Synapse keeps these on
//!   its own `/_synapse/admin/...` routes; the catalogued routes are the spec
//!   ones, so the request and response shapes are the spec/ruma shapes end to
//!   end (`{locked}` / `{suspended}`).
//! * `rest/well_known.py` + config (MSC1929) — `.well-known/matrix/support`,
//!   config-served.
//!
//! The stateless contract: every op is a pure function of (`Ctx`, request).
//! Nothing here is remembered between calls.

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use ruma::OwnedUserId;
use ruma::api::client::admin::{
    get_user_info, is_user_locked, is_user_suspended, lock_user, suspend_user,
};
use ruma::api::client::discovery::discover_support;
use ruma::api::client::reporting::report_user;
use ruma::api::client::room::{report_content, report_room};
use ruma::api::error::{Error as RumaError, ErrorBody, ErrorKind};
use ruma::api::{IncomingRequestExt, OutgoingResponse, OutgoingResponseExt};
use serde_json::{Map, Value, json};
use shitpost_core::types::{Session, UserInfo};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{accounts, auth as auth_repo, moderation as moderation_repo, rooms};
use shitpost_data::sea_orm::TransactionTrait;
use shitpost_ephemeral::RateLimit;

use crate::Ctx;
use crate::auth::login;

#[cfg(test)]
mod tests;

/// Synapse `handlers/reports.py` `rc_reports` defaults
/// (`config/ratelimiting.py`): five reports, refilling at one per second.
/// The bucket key is the reporting user (Synapse rate-limits the requester).
const RC_REPORTS: RateLimit = RateLimit {
    burst_count: 5,
    rate_hz: 1.0,
};

/// Synapse `handlers/reports.py:report_user` reason bound.
const MAX_REPORT_REASON_LEN: usize = 1000;

// ---------------------------------------------------------------------------
// Parse / respond plumbing
// ---------------------------------------------------------------------------

fn now_ms() -> i64 {
    login::now_ms()
}

fn db_err(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// Percent-decode one path segment (`+` is a literal plus in a path).
fn percent_decode(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = &segment[i + 1..i + 3];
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

/// The values of the `{placeholders}` in `template`, in order, percent-decoded.
///
/// The request path is the only place a handler can recover them (the
/// generated route table logs its `Path` map and drops it — see
/// `ServiceState::handle`).
fn path_args(path: &str, template: &str) -> Result<Vec<String>> {
    let mut path_parts = path.split('/');
    let mut args = Vec::new();
    for segment in template.split('/') {
        let part = path_parts
            .next()
            .ok_or_else(|| ApiError::unrecognized("request path is shorter than its route"))?;
        if segment.starts_with('{') && segment.ends_with('}') {
            args.push(percent_decode(part));
        }
    }
    Ok(args)
}

/// Rebuild a ruma request from the raw HTTP request. `template` is the
/// generated route's path (`"/_matrix/client/v1/admin/lock/{userId}"`); its
/// `{param}` values become `path_args`, which ruma binds to the typed path
/// fields in declaration order.
fn parse<R: ruma::api::IncomingRequest>(request: HttpRequest<Bytes>, template: &str) -> Result<R> {
    let (parts, body) = request.into_parts();
    let args = path_args(parts.uri.path(), template)?;
    R::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .map_err(Into::into)
}

/// Serialise a ruma response into the HTTP edge's body type.
fn respond<R: OutgoingResponse>(response: R) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// A hand-built JSON body (the Synapse-shaped `whois` document).
fn json_response(status: StatusCode, body: &Value) -> Result<Response> {
    let mut response = Response::new(axum::body::Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// Synapse `parse_json_object_from_request`: the body must be a JSON object.
/// An empty body is `400 M_NOT_JSON "Content not JSON."`, exactly as
/// `parse_json_value_from_request` raises it (the report servlets do not pass
/// `allow_empty_body`).
fn body_object(request: &HttpRequest<Bytes>) -> Result<Map<String, Value>> {
    let body = request.body().as_ref();
    if body.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::NotJson,
            "Content not JSON.",
        ));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(ApiError::bad_json("Content must be a JSON object.")),
        Err(_) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::NotJson,
            "Content not JSON.",
        )),
    }
}

/// The `reason` field of a report body that is allowed to be absent
/// (`reportEvent`): Synapse `isinstance(body.get("reason", ""), str)` —
/// absent is fine, anything that is not a string (including `null`) is
/// `400 M_BAD_JSON "Param 'reason' must be a string"`.
fn optional_reason(body: &Map<String, Value>) -> Result<Option<String>> {
    match body.get("reason") {
        None => Ok(None),
        Some(Value::String(reason)) => Ok(Some(reason.clone())),
        Some(_) => Err(ApiError::bad_json("Param 'reason' must be a string")),
    }
}

/// The `reason` field of a report body that requires it (`reportRoom`,
/// `reportUser`): Synapse's pydantic `reason: StrictStr`, whose missing-field
/// error is `400 M_MISSING_PARAM` and whose type error is
/// `400 M_BAD_JSON "Param 'reason' must be a string"`.
fn required_reason(body: &Map<String, Value>) -> Result<String> {
    match body.get("reason") {
        None => Err(ApiError::missing_param("Param 'reason' must be a string")),
        Some(Value::String(reason)) => Ok(reason.clone()),
        Some(_) => Err(ApiError::bad_json("Param 'reason' must be a string")),
    }
}

/// Is `user_id` on this homeserver? (`hs.is_mine_id`.)
fn is_local(ctx: &Ctx, user_id: &ruma::UserId) -> bool {
    user_id.server_name() == ctx.config.server_name
}

// ---------------------------------------------------------------------------
// the authenticated caller
// ---------------------------------------------------------------------------

/// Resolve the request's access token the way Synapse
/// `api/auth/internal.py:get_user_by_req` does: token lookup (via the auth
/// authority), reject a locked account with `401 M_USER_LOCKED` + soft
/// logout, reject an expired account, reject guests. Session state is the
/// `access_tokens` row — nothing is remembered between calls.
async fn require_session(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    if let Some(session) = crate::internal::session(ctx, request).await? {
        return Ok(session);
    }
    let session = login::authenticate(ctx, request).await?;
    if accounts::get_user_locked_status(&ctx.database, session.user_id.as_str()).await? {
        // Synapse `UserLockedError`: 401 M_USER_LOCKED + soft_logout.
        return Err(ApiError(RumaError::new(
            StatusCode::UNAUTHORIZED,
            ErrorBody::Json(serde_json::json!({
                "errcode": "M_USER_LOCKED",
                "error": "User account has been locked",
                "soft_logout": true,
            })),
        )));
    }
    if accounts::is_account_expired(&ctx.database, session.user_id.as_str(), now_ms()).await? {
        return Err(ApiError(RumaError::new(
            StatusCode::FORBIDDEN,
            ErrorBody::Json(serde_json::json!({
                "errcode": "ORG_MATRIX_EXPIRED_ACCOUNT",
                "error": "User account has expired",
            })),
        )));
    }
    if session.is_guest {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::GuestAccessForbidden,
            "Guest access not allowed",
        ));
    }
    Ok(session)
}

/// admin.yaml's `403 M_FORBIDDEN` gate. Checked BEFORE any target lookup
/// ("servers MUST ensure that authorisation is checked prior to trying to do
/// account lookups"), so a non-admin cannot probe for account existence.
async fn require_admin(ctx: &Ctx, session: &Session) -> Result<()> {
    if !crate::idp::permissions::is_server_admin(ctx, session.user_id.as_str()).await? {
        return Err(ApiError::forbidden(
            "Requesting user is not a server administrator.",
        ));
    }
    Ok(())
}

/// Consume one unit of a Redis leaky bucket (Synapse `Ratelimiter`). Without
/// Redis the limit is not enforced — the bucket is hardening, not
/// correctness, and `Temp`'s docs put that decision on the caller.
async fn rate_limit(ctx: &Ctx, key: &str, limit: RateLimit) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(key, limit, 1, true)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if outcome.allowed {
        Ok(())
    } else {
        Err(ApiError::limit_exceeded(
            outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
        ))
    }
}

// ---------------------------------------------------------------------------
// getWellknownSupport
// ---------------------------------------------------------------------------

/// `GET /.well-known/matrix/support` — getWellknownSupport
///
/// Synapse: synapse/rest/well_known.py + synapse/config/server.py (MSC1929
/// support page). The document is config-served (`contacts` /
/// `support_page`): with nothing configured, support.yaml allows only the
/// `404 "No server support information available"`, which is what this
/// answers. See [`support_document`] on the `Config` seam.
pub async fn get_wellknown_support(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let _request = discover_support::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    match support_document(ctx) {
        Some(response) => respond(response),
        None => Err(ApiError::not_found(
            "No server support information available",
        )),
    }
}

/// The MSC1929 support document, read from the process configuration.
///
/// `contacts` and `support_page` are both optional in the config, but at
/// least one of them must be present for the document to exist; the spec
/// allows only the 404 when both are empty. This is the single place that
/// turns the config into `discover_support::Response` — it is not a cache and
/// holds no state.
fn support_document(ctx: &Ctx) -> Option<discover_support::Response> {
    let config = &ctx.config.support;
    if config.contacts.is_empty() && config.support_page.is_none() {
        return None;
    }
    let contacts = config
        .contacts
        .iter()
        .map(|contact| {
            let role = discover_support::ContactRole::from(contact.role.as_str());
            let mut built = match contact.matrix_id.as_deref().and_then(|id| id.parse().ok()) {
                Some(matrix_id) => discover_support::Contact::with_matrix_id(role, matrix_id),
                None => discover_support::Contact::with_email_address(
                    role,
                    contact.email_address.clone().unwrap_or_default(),
                ),
            };
            if let Some(email) = contact.email_address.clone() {
                built.email_address = Some(email);
            }
            built
        })
        .collect();
    let mut response = discover_support::Response::with_contacts(contacts);
    response.support_page = config.support_page.clone();
    Some(response)
}

// ---------------------------------------------------------------------------
// admin lock / suspend
// ---------------------------------------------------------------------------

/// The lookup every admin user op shares: the target must be local, exist,
/// and not be deactivated — one `404 M_NOT_FOUND "User not found."` for the
/// last two (admin.yaml: "The user ID is not found, or is deactivated."), so
/// the endpoints cannot enumerate deactivated accounts.
async fn admin_target(ctx: &Ctx, target: &OwnedUserId) -> Result<UserInfo> {
    if !is_local(ctx, target) {
        return Err(ApiError::invalid_param(
            "User does not belong to the local server.",
        ));
    }
    accounts::get_user_by_id(&ctx.database, target.as_str())
        .await?
        .filter(|user| !user.deactivated)
        .ok_or_else(|| ApiError::not_found("User not found."))
}

/// admin.yaml's target-side `403`: "the target user is another
/// administrator". A user may read their own status, so `target == caller`
/// is not "another" administrator.
async fn reject_admin_target(ctx: &Ctx, target: &OwnedUserId, caller: &OwnedUserId) -> Result<()> {
    if target != caller && crate::idp::permissions::is_server_admin(ctx, target.as_str()).await? {
        return Err(ApiError::forbidden(
            "Target user is a server administrator.",
        ));
    }
    Ok(())
}

/// `GET /_matrix/client/v1/admin/lock/{userId}` — getAdminLockUser
///
/// Synapse: synapse/rest/admin/users.py + admin.yaml (MSC4323).
pub async fn get_admin_lock_user(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let request =
        parse::<is_user_locked::v1::Request>(request, "/_matrix/client/v1/admin/lock/{userId}")?;
    require_admin(ctx, &session).await?;
    let target = admin_target(ctx, &request.user_id).await?;
    reject_admin_target(ctx, &request.user_id, &session.user_id).await?;
    json_response(
        StatusCode::OK,
        &json!({"user_id": target.user_id, "locked": target.locked}),
    )
}

/// `GET /_matrix/client/v1/admin/suspend/{userId}` — getAdminSuspendUser
///
/// Synapse: synapse/rest/admin/users.py:SuspendAccountRestServlet +
/// admin.yaml (MSC4323).
pub async fn get_admin_suspend_user(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let request = parse::<is_user_suspended::v1::Request>(
        request,
        "/_matrix/client/v1/admin/suspend/{userId}",
    )?;
    require_admin(ctx, &session).await?;
    let target = admin_target(ctx, &request.user_id).await?;
    reject_admin_target(ctx, &request.user_id, &session.user_id).await?;
    json_response(
        StatusCode::OK,
        &json!({"user_id": target.user_id, "suspended": target.suspended}),
    )
}

/// `PUT /_matrix/client/v1/admin/lock/{userId}` — setAdminLockUser
///
/// Synapse: synapse/rest/admin/users.py + admin.yaml (MSC4323). Locking also
/// revokes the target's access and refresh tokens in the same transaction
/// (the impl-plan auth contract): a locked account that somehow still holds
/// a token must not keep a live session.
pub async fn set_admin_lock_user(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let request =
        parse::<lock_user::v1::Request>(request, "/_matrix/client/v1/admin/lock/{userId}")?;
    require_admin(ctx, &session).await?;
    if request.user_id == session.user_id {
        // admin.yaml PUT 403: "is trying to lock their own account".
        return Err(ApiError::forbidden("Cannot lock your own account."));
    }
    admin_target(ctx, &request.user_id).await?;
    reject_admin_target(ctx, &request.user_id, &session.user_id).await?;

    let txn = ctx.database.begin().await.map_err(db_err)?;
    moderation_repo::set_user_locked_status(&txn, request.user_id.as_str(), request.locked).await?;
    if request.locked {
        auth_repo::user_delete_access_tokens(&txn, request.user_id.as_str())
            .await
            .map_err(db_err)?;
    }
    txn.commit().await.map_err(db_err)?;
    respond(lock_user::v1::Response::new(request.locked))
}

/// `PUT /_matrix/client/v1/admin/suspend/{userId}` — setAdminSuspendUser
///
/// Synapse: synapse/rest/admin/users.py:SuspendAccountRestServlet +
/// admin.yaml (MSC4323). Synapse's own `/_synapse/admin/v1/suspend` route
/// answers `{user_<id>_suspended: <bool>}`; this catalogued route is the spec
/// route, so both the request and the response speak `{suspended: <bool>}` —
/// consistent with the other three admin ops.
pub async fn set_admin_suspend_user(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let request =
        parse::<suspend_user::v1::Request>(request, "/_matrix/client/v1/admin/suspend/{userId}")?;
    require_admin(ctx, &session).await?;
    if request.user_id == session.user_id {
        // admin.yaml PUT 403: "is trying to suspend their own account".
        return Err(ApiError::forbidden("Cannot suspend your own account."));
    }
    admin_target(ctx, &request.user_id).await?;
    reject_admin_target(ctx, &request.user_id, &session.user_id).await?;

    moderation_repo::set_user_suspended_status(
        &ctx.database,
        request.user_id.as_str(),
        request.suspended,
    )
    .await?;
    respond(suspend_user::v1::Response::new(request.suspended))
}

// ---------------------------------------------------------------------------
// getWhoIs
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/admin/whois/{userId}` — getWhoIs
///
/// Synapse: `rest/admin/users.py:WhoisRestServlet` +
/// `handlers/admin.py:get_whois`. A user may whois themselves; anyone else
/// needs to be a server admin. Only local users (Synapse: `400 "Can only
/// whois a local user"`). No existence check — Synapse answers for any local
/// id, with empty connections when `user_ips` has no rows.
pub async fn get_who_is(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let request =
        parse::<get_user_info::v3::Request>(request, "/_matrix/client/v3/admin/whois/{userId}")?;
    if request.user_id != session.user_id
        && !crate::idp::permissions::is_server_admin(ctx, session.user_id.as_str()).await?
    {
        // Synapse `assert_user_is_admin`: `403 M_FORBIDDEN`.
        return Err(ApiError::forbidden("You are not a server admin"));
    }
    if !is_local(ctx, &request.user_id) {
        // Synapse raises a plain `SynapseError(400, ...)`, i.e. `M_UNKNOWN`.
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Can only whois a local user",
        ));
    }

    let rows = accounts::get_user_ip_and_agents(&ctx.database, request.user_id.as_str()).await?;
    // Synapse `handlers/admin.py:get_whois`: connections group under their
    // actual device id (`""` when the row has none) and then under their user
    // agent, one session per agent. Hand-built (not the ruma response type) so
    // the empty case is `"devices": {}` rather than being skipped.
    let mut devices: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, Vec<Value>>,
    > = std::collections::BTreeMap::new();
    for row in &rows {
        devices
            .entry(row.device_id.clone().unwrap_or_default())
            .or_default()
            .entry(row.user_agent.clone())
            .or_default()
            .push(serde_json::json!({
                "ip": row.ip,
                "last_seen": row.last_seen,
                "user_agent": row.user_agent,
            }));
    }
    let devices: Map<String, Value> = devices
        .into_iter()
        .map(|(device_id, agents)| {
            let sessions: Vec<Value> = agents
                .into_values()
                .map(|connections| serde_json::json!({ "connections": connections }))
                .collect();
            (device_id, serde_json::json!({ "sessions": sessions }))
        })
        .collect();
    json_response(
        StatusCode::OK,
        &serde_json::json!({
            "user_id": request.user_id.as_str(),
            "devices": devices,
        }),
    )
}

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/rooms/{roomId}/report` — reportRoom
///
/// Synapse: `rest/client/reporting.py:ReportRoomRestServlet` +
/// `storage/databases/main/room.py:add_room_report`. `reason` is required and
/// must be a string; an unknown room is `404 M_NOT_FOUND "Room does not
/// exist"`, or a silent 200 under MSC4277 anti-enumeration
/// (`experimental.msc4277_enabled`). No rate limit here — Synapse only rate
/// limits user reports (`rc_reports`).
pub async fn report_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let body = body_object(&request)?;
    let reason = required_reason(&body)?;
    let request =
        parse::<report_room::v3::Request>(request, "/_matrix/client/v3/rooms/{roomId}/report")?;

    let room = rooms::get_room(&ctx.database, request.room_id.as_str())
        .await
        .map_err(db_err)?;
    if room.is_none() {
        if ctx.config.msc4277_enabled {
            return respond(report_room::v3::Response::new());
        }
        return Err(ApiError::not_found("Room does not exist"));
    }

    let txn = ctx.database.begin().await.map_err(db_err)?;
    moderation_repo::add_room_report(
        &txn,
        request.room_id.as_str(),
        session.user_id.as_str(),
        &reason,
        now_ms(),
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    respond(report_room::v3::Response::new())
}

/// `POST /_matrix/client/v3/rooms/{roomId}/report/{eventId}` — reportEvent
///
/// Synapse: `rest/client/reporting.py:ReportEventRestServlet` +
/// `handlers/events.py:get_event` + `storage/databases/main/room.py:add_event_report`.
/// The raw request body is snapshotted into `event_reports.content` (Synapse
/// stores the dict it parsed — `score` and unknown fields included — and the
/// ruma request type only carries `reason`).
///
/// 404 `"Unable to report event: it does not exist or you aren't able to
/// see it."` when the event is unknown, rejected, an outlier, in another
/// room, or the reporter is not joined to the room (spec v1.8 requires room
/// membership; Synapse's visibility filter yields the same 404 for a
/// non-member of a private room — `tests/rest/client/test_reporting.py`).
/// Redacted events are reportable: Synapse's `show_redacted=False` is
/// `EventRedactBehaviour.redact`, which returns the redacted form rather than
/// `None`.
///
/// MSC4277 (`experimental.msc4277_enabled`): a missing/invisible event is a
/// silent 200 and the legacy `score` type check is skipped.
pub async fn report_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let body = body_object(&request)?;
    let reason = optional_reason(&body)?;
    // Synapse `type(body.get("score", 0)) is not int` — `null`, strings,
    // floats, and booleans all fail.
    if !ctx.config.msc4277_enabled
        && let Some(score) = body.get("score")
        && !(score.is_i64() || score.is_u64())
    {
        return Err(ApiError::bad_json("Param 'score' must be an integer"));
    }
    let request = parse::<report_content::v3::Request>(
        request,
        "/_matrix/client/v3/rooms/{roomId}/report/{eventId}",
    )?;

    let reportable = moderation_repo::event_is_reportable(
        &ctx.database,
        request.room_id.as_str(),
        request.event_id.as_str(),
    )
    .await
    .map_err(db_err)?;
    let joined = rooms::check_local_user_in_room(
        &ctx.database,
        session.user_id.as_str(),
        request.room_id.as_str(),
    )
    .await
    .map_err(db_err)?;
    if !reportable || !joined {
        if ctx.config.msc4277_enabled {
            return respond(report_content::v3::Response::new());
        }
        return Err(ApiError::not_found(
            "Unable to report event: it does not exist or you aren't able to see it.",
        ));
    }

    let txn = ctx.database.begin().await.map_err(db_err)?;
    moderation_repo::add_event_report(
        &txn,
        request.room_id.as_str(),
        request.event_id.as_str(),
        session.user_id.as_str(),
        reason.as_deref(),
        Value::Object(body),
        now_ms(),
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    respond(report_content::v3::Response::new())
}

/// `POST /_matrix/client/v3/users/{userId}/report` — reportUser
///
/// Synapse: `rest/client/reporting.py:ReportUserRestServlet` +
/// `handlers/reports.py:report_user`. Order matters and is Synapse's:
/// body validation, then the `rc_reports` rate limit (`429 M_LIMIT_EXCEEDED`),
/// then the 1000-character bound (`400 M_BAD_JSON`), then the silent-200
/// cases. A non-local or nonexistent target is reported as success and
/// dropped ("we hide that they're not ours / that they don't exist").
pub async fn report_user(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_session(ctx, &request).await?;
    let body = body_object(&request)?;
    let reason = required_reason(&body)?;
    let request =
        parse::<report_user::v3::Request>(request, "/_matrix/client/v3/users/{userId}/report")?;

    rate_limit(ctx, &format!("rc_reports:{}", session.user_id), RC_REPORTS).await?;

    if reason.chars().count() > MAX_REPORT_REASON_LEN {
        return Err(ApiError::bad_json(
            "Reason must be less than 1000 characters",
        ));
    }

    if !is_local(ctx, &request.user_id) {
        return respond(report_user::v3::Response::new());
    }
    if accounts::get_user_by_id(&ctx.database, request.user_id.as_str())
        .await?
        .is_none()
    {
        // Synapse always hides a local missing user, independent of MSC4277.
        return respond(report_user::v3::Response::new());
    }

    let txn = ctx.database.begin().await.map_err(db_err)?;
    moderation_repo::add_user_report(
        &txn,
        request.user_id.as_str(),
        session.user_id.as_str(),
        &reason,
        now_ms(),
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    respond(report_user::v3::Response::new())
}
