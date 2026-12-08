//! `account` service group. One function per operationId.
//!
//! Synapse cuts ported here (servlet -> handler -> store, all in one module
//! because the CS surface is small and the work is storage composition):
//!
//! * `rest/client/account.py` — whoami, 3pids, password, deactivate,
//!   requestToken seams.
//! * `rest/client/devices.py` + `handlers/device.py` — the device list and the
//!   device-delete cascade.
//! * `rest/client/account_data.py` + `handlers/account_data.py` — global and
//!   per-room account data.
//! * `api/auth/internal.py:get_user_by_req` — the token lookup every op here
//!   runs before it does anything on behalf of a user.
//!
//! The stateless contract: every op is a pure function of (`Ctx`, request).
//! Session state is the `access_tokens` row, not process memory; device
//! deletion and deactivation are one SQL transaction composing several
//! domains' repos (`docs/design/placement.json` "Device delete cascade").
//!
//! UIAA for the five user-interactive operations goes through
//! [`crate::auth::uia::check_ui_auth`]; the work of each of those ops is a
//! plain helper below so it can be exercised without a UIAA session.

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use ruma::api::client::{account as r_account, config as r_config, device as r_device};
use ruma::api::error::{Error as RumaError, ErrorBody, ErrorKind, UnknownTokenErrorData};
use ruma::api::{IncomingRequestExt, OutgoingResponse, OutgoingResponseExt};
use ruma::serde::Raw;
use ruma::thirdparty::{Medium, ThirdPartyIdentifier, ThirdPartyIdentifierInit};
use ruma::{OwnedDeviceId, OwnedUserId, UserId};
use serde_json::{Value, json};
use shitpost_core::{ApiError, Result, types::DeviceRow};
use shitpost_data::repo::{
    account_data, accounts, appservice, auth as auth_repo, devices, directory, keys, push, rooms,
    to_device,
};
use shitpost_data::sea_orm::{DbErr, TransactionTrait};
use shitpost_ephemeral::RateLimit;

use crate::Ctx;
use crate::auth::uia::UiAuthOutcome;
use crate::message;
use crate::push::{base_rules, clientformat};

/// Synapse `handlers/auth.py:_failed_uia_attempts_ratelimiter` — the
/// `rc_login.failed_attempts` shape (`config/ratelimiting.py`): three failed
/// UIAA stages, refilling at 0.17/s. The bucket is a Redis leaky bucket
/// (`shitpost_ephemeral::Temp::rate_limit`), never an in-memory map.
const RC_UIA_FAILED: RateLimit = RateLimit {
    burst_count: 3,
    rate_hz: 0.17,
};

/// The account binary's long-lived loops (Synapse `DeactivateAccountHandler`'s
/// `user_parter_loop`, plus the account-validity mailer seam). Started from
/// `operations/client-server/account/src/main.rs`.
pub mod background;

// ---------------------------------------------------------------------------
// shared constants and small helpers
// ---------------------------------------------------------------------------

/// Synapse `handlers/device.py:MAX_DEVICE_DISPLAY_NAME_LEN`.
const MAX_DEVICE_DISPLAY_NAME_LEN: usize = 100;

/// Synapse `util/stringutils.py:CLIENT_SECRET_REGEX` as its two checks: the
/// charset and the length bound.
fn valid_client_secret(secret: &str) -> bool {
    !secret.is_empty()
        && secret.len() <= 255
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'=' | b'_' | b'-'))
}

/// Synapse `util/threepids.py:canonicalise_email`: case-fold the local part,
/// lowercase the domain, reject anything that is not exactly one `@`.
fn canonicalise_email(address: &str) -> Result<String> {
    let address = address.trim();
    let mut parts = address.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ApiError::bad_json("Unable to parse email address"));
    };
    Ok(format!(
        "{}@{}",
        local.to_lowercase(),
        domain.to_lowercase()
    ))
}

/// Unix milliseconds — the timestamp unit every table here uses.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Millisecond timestamps in wire responses (ruma's `MilliSecondsSinceUnixEpoch`).
fn ts_millis(ms: i64) -> ruma::MilliSecondsSinceUnixEpoch {
    ruma::MilliSecondsSinceUnixEpoch(ruma::UInt::new_saturating(ms.max(0) as u64))
}

fn db_err(error: DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// Percent-decode one path segment. The URI carries percent-encoded segments;
/// ruma wants the decoded values.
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
/// `path_args` for `IncomingRequestExt::try_from_http_request`; the request
/// path is the only place a handler can recover them (the generated route
/// table logs its `Path` map and drops it — see `ServiceState::handle`).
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

/// The raw request body as a JSON value; an empty body is `{}`.
///
/// `check_ui_auth` wants the same body the servlet parsed, including for the
/// DELETE-with-no-body endpoints where Synapse treats an empty body as `{}`.
fn body_json(request: &HttpRequest<Bytes>) -> Result<Value> {
    let body = request.body();
    if body.is_empty() {
        return Ok(json!({}));
    }
    Ok(serde_json::from_slice(body)?)
}

/// 200 with an arbitrary JSON body (the endpoints ruma has no response type
/// for, and the Synapse-shaped `{}` responses).
fn json_response(status: StatusCode, body: &Value) -> Result<Response> {
    let mut response = Response::new(axum::body::Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// Convert a ruma response to the axum one.
fn ruma_response<T: OutgoingResponse>(response: T) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// First value of a `application/x-www-form-urlencoded` query parameter,
/// percent-decoded. Synapse `Request.args` — the `?user_id=` / `?device_id=`
/// masquerade parameters an application service request carries.
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next()?;
        let value = parts.next().unwrap_or("");
        (percent_decode(key) == name).then(|| percent_decode(value))
    })
}

// ---------------------------------------------------------------------------
// the authenticated caller
// ---------------------------------------------------------------------------

/// Resolve the request's access token to the auth authority's answer.
///
/// Synapse `api/auth/internal.py:get_user_by_req` + `api/auth/base.py`:
/// application-service tokens first (`get_appservice_user`), then the opaque
/// access-token lookup; reject an expired `valid_until_ms` with a soft logout,
/// mark the token used, reject a locked account, reject an expired account,
/// record the request (`_record_request` -> `user_ips`), and reject a guest
/// unless the endpoint allows guests. The token is the `Authorization: Bearer`
/// header or the `access_token` query parameter (ruma extracts both).
///
/// The `appservice_id` of the returned lookup is the **authenticating**
/// application service — Synapse's `requester.app_service_id`, set only when
/// the presented token is an `as_token` — never `users.appservice_id` (the AS
/// that registered the account). MSC4190's UIAA-skip branches key on that.
async fn require_session(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    allow_guest: bool,
) -> Result<auth_repo::TokenLookupResult> {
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

    // Synapse `get_user_by_req` tries `get_appservice_user` before the
    // user-token lookup: an `as_token` request masquerades as
    // `?user_id=` (or the AS sender) and is not an `access_tokens` row.
    if let Some(service) = appservice::get_app_service_by_token(&ctx.database, &token)
        .await
        .map_err(db_err)?
    {
        return appservice_session(ctx, request, &service).await;
    }

    let mut lookup = auth_repo::get_user_by_access_token(&ctx.database, &token)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    // The authenticating party is the user; `users.appservice_id` (the AS
    // that registered the account) must not drive MSC4190's skips.
    lookup.appservice_id = None;

    if let Some(valid_until_ms) = lookup.valid_until_ms
        && valid_until_ms < now_ms()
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
            .map_err(db_err)?;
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

    if accounts::is_account_expired(&ctx.database, &lookup.user_id, now_ms()).await? {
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

    // Synapse `_record_request` -> `insert_client_ip` on every request, which
    // is what feeds `GET /devices`' `last_seen_*` and device expiry. The
    // client IP is not plumbed into `HttpRequest` at this edge, so the row is
    // keyed by the (empty) IP and the user agent — see the UIAA audit rows.
    let user_agent = request
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let last_seen = now_ms();
    accounts::insert_user_ip(
        &ctx.database,
        &lookup.user_id,
        &token,
        lookup.device_id.as_deref(),
        "",
        user_agent,
        last_seen,
    )
    .await?;
    // The `devices` row keeps the same denormalisation Synapse merges at read
    // time (`_update_device_from_client_ips`); this write path is what device
    // expiry reads.
    if let Some(device_id) = lookup.device_id.as_deref() {
        devices::update_device_last_seen(&ctx.database, &lookup.user_id, device_id, "", last_seen)
            .await
            .map_err(db_err)?;
    }

    Ok(lookup)
}

/// Synapse `api/auth/base.py:get_appservice_user`: the presented token is an
/// `as_token`, so the caller is the application service acting as
/// `?user_id=` (its own sender when the parameter is absent).
async fn appservice_session(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    service: &shitpost_core::types::ApplicationService,
) -> Result<auth_repo::TokenLookupResult> {
    let query = request.uri().query();
    let effective_user_id = match query_param(query, "user_id") {
        Some(user_id) => {
            // Synapse `validate_appservice_can_control_user_id`.
            if service.sender != user_id && !appservice::is_user_in_namespace(service, &user_id) {
                return Err(ApiError::forbidden(format!(
                    "Application service cannot masquerade as this user ({user_id})."
                )));
            }
            if accounts::get_user_by_id(&ctx.database, &user_id)
                .await?
                .is_none()
            {
                return Err(ApiError::forbidden(format!(
                    "Application service has not registered this user ({user_id})"
                )));
            }
            user_id
        }
        None => service.sender.clone(),
    };
    // Synapse reads `device_id` and the `org.matrix.msc3202.device_id` alias.
    let effective_device_id = query_param(query, "device_id")
        .or_else(|| query_param(query, "org.matrix.msc3202.device_id"));
    if let Some(device_id) = &effective_device_id {
        let user = owned_user_id(&effective_user_id)?;
        let device = OwnedDeviceId::from(device_id.as_str());
        if devices::get_device(&ctx.database, &user, &device)
            .await
            .map_err(db_err)?
            .is_none()
        {
            // Synapse `AuthError(400, ..., Codes.UNKNOWN_DEVICE)`.
            return Err(ApiError(RumaError::new(
                StatusCode::BAD_REQUEST,
                ErrorBody::Json(json!({
                    "errcode": "M_UNKNOWN_DEVICE",
                    "error": format!(
                        "Application service trying to use a device that doesn't exist ('{device_id}' for {effective_user_id})"
                    ),
                })),
            )));
        }
    }
    Ok(auth_repo::TokenLookupResult {
        user_id: effective_user_id,
        device_id: effective_device_id,
        token_id: None,
        is_guest: false,
        // The authenticating appservice (Synapse `requester.app_service_id`).
        appservice_id: Some(service.id.clone()),
        valid_until_ms: None,
    })
}

/// Parse a user id into the typed form the device/to-device repos want.
fn owned_user_id(user_id: &str) -> Result<OwnedUserId> {
    OwnedUserId::try_from(user_id).map_err(|error| {
        ApiError::internal_error(format!("access_tokens.user_id is not a user id: {error}"))
    })
}

/// Synapse `handlers/auth.py:validate_user_via_ui_auth` minus the
/// `ui_auth_session_timeout` skip (`Config` has no such knob): run the shared
/// UIAA machine with the reauth flows and require that the stage which
/// completed authenticated the caller themselves.
///
/// Reauth flows are Synapse's `_get_available_ui_auth_types`: `m.login.password`
/// when the account has a password, nothing otherwise (the SSO stage is a
/// dropped seam — `docs/design/RESOLVED.md` network-seams).
///
/// Failed attempts charge a Redis leaky bucket keyed on the user (Synapse's
/// `_failed_uia_attempts_ratelimiter`, `rc_login.failed_attempts`): the bucket
/// is peeked (`update=False`) before the round and a refused stage records the
/// failure (`can_do_action`), so a stolen token cannot brute-force the
/// `m.login.password` stage unbounded.
///
/// `Ok(outcome)` means the request may proceed; `outcome.session_id` is the
/// UIAA session that approved it (changePassword stages state against it) and
/// `outcome.clientdict` is the request parameters that session settled on
/// (Synapse's `params`). An `Err` carrying the 401 is the `UiaaInfo` describing
/// what is still missing (Synapse's `InteractiveAuthIncompleteError`); callers
/// that stage state across UIAA rounds can find the session in the error
/// body's `session` field ([`uiaa_session_of`]).
async fn validate_user_via_ui_auth(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    body: &Value,
    lookup: &auth_repo::TokenLookupResult,
    description: &str,
) -> Result<UiAuthOutcome> {
    // Synapse `ratelimit(requester, update=False)`: refuse before doing any
    // work when the failed-attempts bucket is already over its burst.
    uia_rate_limit_peek(ctx, &lookup.user_id).await?;

    let has_password = accounts::get_user_password_hash(&ctx.database, &lookup.user_id)
        .await?
        .is_some();
    let flows: Vec<Vec<String>> = if has_password {
        vec![vec!["m.login.password".to_owned()]]
    } else {
        Vec::new()
    };
    let outcome = match crate::auth::uia::check_ui_auth(
        ctx,
        request,
        &flows,
        body,
        description,
        None,
        Some(&lookup.user_id),
    )
    .await
    {
        Ok(crate::auth::uia::Checked::Done(outcome)) => outcome,
        Ok(crate::auth::uia::Checked::More { error, .. }) => {
            // A stage was presented and refused: the `UiaaInfo` carries
            // the merged `errcode` (Synapse's `errordict`). Charge the
            // bucket for it — that is the brute-force this limiter exists
            // to stop. A plain incomplete round (no `auth` yet) is not a
            // failure and does not charge.
            if uiaa_error_present(&error) {
                uia_rate_limit_record(ctx, &lookup.user_id).await;
            }
            return Err(error);
        }
        Err(error) => {
            uia_rate_limit_record(ctx, &lookup.user_id).await;
            return Err(error);
        }
    };
    // Synapse's tail of `validate_user_via_ui_auth`: the stage result is the
    // user the stage authenticated, and it must be the token's own user.
    let mut matched = false;
    for flow in &flows {
        for stage in flow {
            if let Some(value) = outcome.creds.get(stage) {
                matched = true;
                if value.as_str() != Some(lookup.user_id.as_str()) {
                    return Err(ApiError::forbidden("Invalid auth"));
                }
            }
        }
    }
    if !matched {
        return Err(ApiError::forbidden("Invalid auth"));
    }
    // Note that the access token has been validated (Synapse's
    // `update_access_token_last_validated`, the `can_skip_ui_auth` bookkeeping).
    if let Some(token_id) = lookup.token_id {
        auth_repo::update_access_token_last_validated(&ctx.database, token_id)
            .await
            .map_err(db_err)?;
    }
    Ok(outcome)
}

/// True when the 401 body merged a stage failure (`errcode`/`error`) into the
/// `UiaaInfo` — the failed-attempt shape, as opposed to a bare incomplete
/// round.
fn uiaa_error_present(error: &ApiError) -> bool {
    match &error.0.body {
        ErrorBody::Json(value) => value.get("errcode").is_some(),
        ErrorBody::Standard(_) | ErrorBody::NotJson { .. } => true,
    }
}

/// Peek at the failed-UIAA bucket without consuming (Synapse `update=False`).
/// Without Redis the limit is not enforced — the bucket is hardening, not
/// correctness (`Temp`'s docs put the decision on the caller).
async fn uia_rate_limit_peek(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let key = format!("uia_failed:{}", user_id.to_lowercase());
    let outcome = ctx
        .temp
        .rate_limit(&key, RC_UIA_FAILED, 0, false)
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

/// Charge one failed UIAA attempt (Synapse `can_do_action` — never raises).
async fn uia_rate_limit_record(ctx: &Ctx, user_id: &str) {
    if !ctx.temp.is_available() {
        return;
    }
    let key = format!("uia_failed:{}", user_id.to_lowercase());
    let _ = ctx.temp.rate_limit(&key, RC_UIA_FAILED, 1, true).await;
}

/// The UIAA session id of a 401 `UiaaInfo` error, when the error is one.
fn uiaa_session_of(error: &ApiError) -> Option<String> {
    match &error.0.body {
        ErrorBody::Json(value) => value
            .get("session")
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// device work (shared by deleteDevice, deleteDevices, changePassword,
// deactivateAccount)
// ---------------------------------------------------------------------------

/// Synapse `handlers/device.py:DeviceHandler.delete_devices`, one
/// transaction: device rows, e2e keys, queued to-device messages, access
/// tokens (and their refresh tokens), per-device pushers, and the device-list
/// stream poke.
///
/// The cascade is contract, not surprise (`docs/design/placement.json`):
/// `devices::delete_devices` deletes only its own rows and the handler calls
/// the other domains.
pub(crate) async fn apply_device_deletion(
    ctx: &Ctx,
    user_id: &str,
    device_ids: &[String],
    except_device_id: Option<&str>,
) -> Result<()> {
    let device_ids: Vec<String> = device_ids
        .iter()
        .filter(|id| Some(id.as_str()) != except_device_id)
        .cloned()
        .collect();
    if device_ids.is_empty() {
        return Ok(());
    }
    let user = owned_user_id(user_id)?;

    let txn = ctx.database.begin().await.map_err(db_err)?;
    // Synapse snapshots the to-device frontier first so a device id that is
    // re-registered immediately cannot inherit the deleted device's backlog.
    let to_device_stream_id = to_device::get_to_device_stream_token(&txn)
        .await
        .map_err(db_err)?;

    let typed: Vec<OwnedDeviceId> = device_ids
        .iter()
        .map(|id| OwnedDeviceId::from(id.as_str()))
        .collect();
    devices::delete_devices(&txn, &user, &typed)
        .await
        .map_err(db_err)?;

    for device_id in &device_ids {
        keys::delete_e2e_keys_by_device(&txn, user_id, device_id)
            .await
            .map_err(db_err)?;
        let device = OwnedDeviceId::from(device_id.as_str());
        to_device::delete_messages_for_device(&txn, &user, &device, to_device_stream_id)
            .await
            .map_err(db_err)?;
    }

    auth_repo::user_delete_access_tokens_for_devices(&txn, user_id, &device_ids)
        .await
        .map_err(db_err)?;

    // Synapse `PusherPool.remove_pushers_by_devices`: one tombstoned pusher
    // delete per pusher bound to a deleted device. Composed from the push
    // repo's free functions; a `remove_pushers_by_devices` would be the nicer
    // cut (see data_gaps).
    let pushers = push::get_pushers_by_user_id(&txn, user_id)
        .await
        .map_err(db_err)?;
    let doomed: Vec<_> = pushers
        .iter()
        .filter(|p| {
            p.device_id
                .as_deref()
                .is_some_and(|d| device_ids.iter().any(|id| id == d))
        })
        .collect();
    if !doomed.is_empty() {
        let stream_ids = push::allocate_pushers_stream_ids(&txn, doomed.len() as u32)
            .await
            .map_err(db_err)?;
        for (stream_id, pusher) in stream_ids.into_iter().zip(doomed.iter()) {
            push::delete_pusher_by_app_id_pushkey_user_id(
                &txn,
                &pusher.app_id,
                &pusher.pushkey,
                user_id,
                stream_id,
            )
            .await
            .map_err(db_err)?;
        }
    }

    // Device-list notification (local stream + federation pokes).
    crate::keys::notify_device_update(ctx, &txn, &user, &typed).await?;

    txn.commit().await.map_err(db_err)?;
    Ok(())
}

/// Synapse `handlers/device.py:DeviceHandler.delete_all_devices_for_user`.
async fn delete_all_devices_except(ctx: &Ctx, user_id: &str, except: Option<&str>) -> Result<()> {
    let existing = devices::get_devices_by_user(&ctx.database, &owned_user_id(user_id)?)
        .await
        .map_err(db_err)?;
    let ids: Vec<String> = existing
        .into_iter()
        .map(|row| row.device_id)
        .filter(|id| Some(id.as_str()) != except)
        .collect();
    apply_device_deletion(ctx, user_id, &ids, None).await
}

/// GET /devices, GET /devices/{id} row shape. Synapse attaches the
/// `user_ips` last-seen triple (already denormalized onto the `devices` row
/// here) and then the servlet strips `last_seen_user_agent` from client
/// responses (MSC3852).
fn device_response(row: &DeviceRow) -> r_device::Device {
    let mut device = r_device::Device::new(OwnedDeviceId::from(row.device_id.as_str()));
    device.display_name = row.display_name.clone();
    device.last_seen_ip = row.ip.clone();
    device.last_seen_ts = row.last_seen.map(ts_millis);
    device
}

/// Synapse `handlers/device.py:_check_device_name_length`.
pub(crate) fn check_device_name_length(name: Option<&str>) -> Result<()> {
    if let Some(name) = name
        && name.len() > MAX_DEVICE_DISPLAY_NAME_LEN
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::TooLarge,
            format!("Device display name is too long (max {MAX_DEVICE_DISPLAY_NAME_LEN})"),
        ));
    }
    Ok(())
}

/// Synapse `handlers/device.py:DeviceHandler.notify_device_update` — poke the
/// device-list stream for one device so room-mates see the change in `/sync`
/// `device_lists.changed` (the same composition `apply_device_deletion` uses).
async fn notify_device_update(ctx: &Ctx, user_id: &str, device_id: &str) -> Result<()> {
    let user = owned_user_id(user_id)?;
    let typed = [OwnedDeviceId::from(device_id)];
    let txn = ctx.database.begin().await.map_err(db_err)?;
    crate::keys::notify_device_update(ctx, &txn, &user, &typed).await?;
    txn.commit().await.map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 3pid work
// ---------------------------------------------------------------------------

/// Synapse `handlers/auth.py:AuthHandler.add_threepid`: validate the medium,
/// canonicalise an email address, and upsert the association.
async fn apply_threepid_add(
    ctx: &Ctx,
    user_id: &str,
    medium: &str,
    address: &str,
    validated_at: i64,
) -> Result<()> {
    if medium != "email" && medium != "msisdn" {
        return Err(ApiError::invalid_param(format!(
            "'{medium}' is not a valid value for 'medium'"
        )));
    }
    let address = if medium == "email" {
        canonicalise_email(address)?
    } else {
        address.to_owned()
    };
    accounts::user_add_threepid(
        &ctx.database,
        user_id,
        medium,
        &address,
        validated_at,
        now_ms(),
    )
    .await
}

/// Synapse `handlers/auth.py:AuthHandler.delete_local_threepid`, including
/// the email pusher that is keyed on the address.
async fn apply_threepid_delete(
    ctx: &Ctx,
    user_id: &str,
    medium: &str,
    address: &str,
) -> Result<()> {
    let address = if medium == "email" {
        canonicalise_email(address)?
    } else {
        address.to_owned()
    };
    accounts::user_delete_threepid(&ctx.database, user_id, medium, &address).await?;
    if medium == "email" {
        // The email pusher is not device-bound; tombstone it with the pushers
        // stream like any other pusher delete.
        let txn = ctx.database.begin().await.map_err(db_err)?;
        let stream_ids = push::allocate_pushers_stream_ids(&txn, 1)
            .await
            .map_err(db_err)?;
        push::delete_pusher_by_app_id_pushkey_user_id(
            &txn,
            "m.email",
            &address,
            user_id,
            stream_ids[0],
        )
        .await
        .map_err(db_err)?;
        txn.commit().await.map_err(db_err)?;
    }
    Ok(())
}

/// Synapse `handlers/identity.py:IdentityHandler.validate_threepid_session`
/// cut to the local durable session: a `(client_secret, sid)` pair whose
/// session row is already marked validated. The identity-server delegation
/// legs (email delegate, msisdn delegate) are network seams and never run.
async fn validated_session(
    ctx: &Ctx,
    client_secret: &str,
    sid: &str,
) -> Result<shitpost_core::types::ThreepidValidationSession> {
    let session =
        accounts::get_threepid_validation_session(&ctx.database, Some(sid), client_secret)
            .await?
            .filter(|session| session.validated_at.is_some());
    session.ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidAuthFailed,
            "No validated 3pid session found",
        )
    })
}

/// Synapse `rest/client/account.py:ThreepidRestServlet.on_POST` /
/// `ThreepidAddRestServlet.on_POST` after UIAA: claim the validated session.
/// The session row is deleted once claimed (Synapse
/// `delete_threepid_session` after `add_threepid`).
async fn claim_threepid(ctx: &Ctx, user_id: &str, client_secret: &str, sid: &str) -> Result<()> {
    let session = validated_session(ctx, client_secret, sid).await?;
    apply_threepid_add(
        ctx,
        user_id,
        &session.medium,
        &session.address,
        session.validated_at.unwrap_or_else(now_ms),
    )
    .await?;
    let txn = ctx.database.begin().await.map_err(db_err)?;
    accounts::delete_threepid_session(&txn, sid).await?;
    txn.commit().await.map_err(db_err)?;
    Ok(())
}

/// Synapse `handlers/identity.py:IdentityHandler.try_unbind_threepid`.
///
/// A named server is the only one asked; otherwise every server the user is
/// bound on is asked. `user_threepid_id_server` rows drop only after a
/// successful remote unbind (`crate::threepid`), and a server that does not
/// implement unbind reports "no support" rather than failing the request.
async fn try_unbind_threepid(
    ctx: &Ctx,
    user_id: &str,
    medium: &str,
    address: &str,
    id_server: Option<&str>,
) -> Result<bool> {
    crate::threepid::unbind_threepid(ctx, user_id, medium, address, id_server).await
}

/// The `id_server_unbind_result` field both 3pid-removal responses carry.
fn unbind_result(supported: bool) -> r_account::ThirdPartyIdRemovalStatus {
    if supported {
        r_account::ThirdPartyIdRemovalStatus::Success
    } else {
        r_account::ThirdPartyIdRemovalStatus::NoSupport
    }
}

/// Synapse `handlers/set_password.py:SetPasswordHandler.set_password`.
///
/// `password_hash` is already in `users.password_hash` form — the caller
/// hashes (or reuses a hash stashed on an earlier UIAA round).
async fn apply_password_change(
    ctx: &Ctx,
    lookup: &auth_repo::TokenLookupResult,
    password_hash: &str,
    logout_devices: bool,
) -> Result<()> {
    accounts::set_user_password_hash(&ctx.database, &lookup.user_id, Some(password_hash)).await?;
    if logout_devices {
        let except_device = lookup.device_id.as_deref();
        delete_all_devices_except(ctx, &lookup.user_id, except_device).await?;
        // Tokens that were not device-bound (or were this device's) go too,
        // except the caller's own token — Synapse `delete_access_tokens_for_user`.
        // One transaction: a crash between the access-token and refresh-token
        // deletes must not leave live refresh tokens behind (Synapse's
        // `user_delete_access_tokens` is one `runInteraction`).
        let txn = ctx.database.begin().await.map_err(db_err)?;
        auth_repo::user_delete_access_tokens_full(&txn, &lookup.user_id, lookup.token_id, None)
            .await
            .map_err(db_err)?;
        txn.commit().await.map_err(db_err)?;
    }
    Ok(())
}

/// Force a user's membership in each of `room_ids` to `leave`.
///
/// Synapse `DeactivateAccountHandler` parts a user through
/// `RoomMemberHandler.update_membership` with the user as requester, so the
/// parting writes a real `m.room.member` leave event through the message /
/// persist pipeline (which updates `local_current_membership` and
/// `room_memberships` as part of persisting the event). A room is skipped with
/// a warning when its leave cannot be written — Synapse logs and continues so
/// one bad room cannot strand the rest of the account (or the deactivation).
pub(super) async fn force_leave_rooms(ctx: &Ctx, user_id: &str, room_ids: &[String]) -> Result<()> {
    for room_id in room_ids {
        let request = crate::room_membership::MembershipRequest {
            requester: user_id.to_owned(),
            target: user_id.to_owned(),
            room_id: room_id.clone(),
            remote_room_hosts: Vec::new(),
            action: "leave".to_owned(),
            txn_id: None,
            content: json!({}),
            prev_event_ids: None,
            new_room: false,
            ratelimit: false,
            device_id: None,
        };
        if let Err(error) = crate::room_membership::update_membership(ctx, &request).await {
            tracing::warn!(%user_id, %room_id, %error, "parting: leave failed");
        }
    }
    Ok(())
}

/// Synapse `ServerNoticeRoomTag`.
const SERVER_NOTICE_ROOM_TAG: &str = "m.server_notice";

/// Configured author of server notices, if the feature is on.
fn server_notices_mxid(ctx: &Ctx) -> Option<&UserId> {
    ctx.config.server_notices.mxid.as_deref()
}

/// Synapse `ServerNoticesManager.maybe_get_notice_room_for_user`: a room the
/// user shares with the notices user, where the notices user is still joined.
async fn notice_room_for_user(ctx: &Ctx, user_id: &str, mxid: &str) -> Result<Option<String>> {
    let mut rooms: Vec<String> = rooms::get_rooms_for_user(&ctx.database, user_id)
        .await
        .map_err(db_err)?
        .into_iter()
        .collect();
    rooms.extend(
        rooms::get_invited_rooms_for_local_user(&ctx.database, user_id)
            .await
            .map_err(db_err)?,
    );
    rooms.sort();
    rooms.dedup();
    for room_id in rooms {
        let membership =
            rooms::get_local_current_membership_for_user_in_room(&ctx.database, mxid, &room_id)
                .await
                .map_err(db_err)?;
        if membership
            .as_ref()
            .map(|(_, membership)| membership.as_str())
            == Some("join")
        {
            return Ok(Some(room_id));
        }
    }
    Ok(None)
}

/// Is the notice user joined to `room_id`? The invite-reject gate consults it.
pub(crate) async fn is_server_notice_room(ctx: &Ctx, room_id: &str) -> Result<bool> {
    let Some(mxid) = server_notices_mxid(ctx) else {
        return Ok(false);
    };
    let membership =
        rooms::get_local_current_membership_for_user_in_room(&ctx.database, mxid.as_str(), room_id)
            .await
            .map_err(db_err)?;
    Ok(membership
        .as_ref()
        .map(|(_, membership)| membership.as_str())
        == Some("join"))
}

fn notice_room_id(server_name: &str) -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = now_ms();
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (nanos >> (index % 8 * 8)) as u8;
        }
    }
    let mut id = String::from("!");
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id.push(':');
    id.push_str(server_name);
    id
}

/// Synapse `ServerNoticesManager.get_or_create_notice_room_for_user` (create
/// half): a private room owned by the notices user, locked down with a server
/// ACL and negative `users_default`, tagged for the account.
async fn create_notice_room(ctx: &Ctx, user_id: &str, mxid: &str) -> Result<String> {
    let room_id = notice_room_id(ctx.config.server_name.as_str());
    rooms::store_room(&ctx.database, &room_id, mxid, false, "10")
        .await
        .map_err(db_err)?;

    let mut events = vec![
        message::NewRoomEvent {
            event_type: "m.room.create".to_owned(),
            state_key: Some(String::new()),
            content: json!({"creator": mxid, "room_version": "10"}),
        },
        message::NewRoomEvent {
            event_type: "m.room.member".to_owned(),
            state_key: Some(mxid.to_owned()),
            content: json!({"membership": "join"}),
        },
        message::NewRoomEvent {
            event_type: "m.room.power_levels".to_owned(),
            state_key: Some(String::new()),
            content: json!({
                "users": { mxid: 100 },
                "users_default": -10,
                "events": {
                    "m.room.power_levels": 100,
                    "m.room.server_acl": 100,
                },
                "events_default": 0,
                "state_default": 50,
                "ban": 50,
                "kick": 50,
                "redact": 50,
                "invite": 50,
            }),
        },
        message::NewRoomEvent {
            event_type: "m.room.server_acl".to_owned(),
            state_key: Some(String::new()),
            content: json!({"allow": ["*"], "allow_ip_literals": false, "deny": []}),
        },
        message::NewRoomEvent {
            event_type: "m.room.name".to_owned(),
            state_key: Some(String::new()),
            content: json!({"name": ctx.config.server_notices.room_name}),
        },
    ];
    if let Some(topic) = &ctx.config.server_notices.room_topic {
        events.push(message::NewRoomEvent {
            event_type: "m.room.topic".to_owned(),
            state_key: Some(String::new()),
            content: json!({"topic": topic}),
        });
    }
    let auto_join = ctx.config.server_notices.auto_join;
    events.push(message::NewRoomEvent {
        event_type: "m.room.member".to_owned(),
        state_key: Some(user_id.to_owned()),
        content: json!({"membership": if auto_join { "join" } else { "invite" }}),
    });

    let base = message::ClientEventRequest {
        room_id: room_id.clone(),
        sender: mxid.to_owned(),
        device_id: None,
        event_type: String::new(),
        state_key: None,
        content: Value::Null,
        txn_id: None,
        origin_server_ts: None,
        redacts: None,
        sticky_duration_ms: None,
    };
    message::create_and_send_new_client_events(ctx, &base, &events, false).await?;
    account_data::add_tag_to_room(
        &ctx.database,
        user_id,
        &room_id,
        SERVER_NOTICE_ROOM_TAG,
        &json!({}),
    )
    .await
    .map_err(db_err)?;
    Ok(room_id)
}

/// Synapse `ServerNoticesManager.send_notice`: ensure the room exists, invite
/// the account (or add it directly), then post the message.
pub(super) async fn send_server_notice(ctx: &Ctx, user_id: &str, body: &str) -> Result<()> {
    let Some(mxid) = server_notices_mxid(ctx) else {
        return Ok(());
    };
    let mxid = mxid.to_string();
    let room_id = match notice_room_for_user(ctx, user_id, &mxid).await? {
        Some(room_id) => room_id,
        None => create_notice_room(ctx, user_id, &mxid).await?,
    };

    let membership =
        rooms::get_local_current_membership_for_user_in_room(&ctx.database, user_id, &room_id)
            .await
            .map_err(db_err)?;
    let membership = membership
        .as_ref()
        .map(|(_, membership)| membership.as_str());
    if !matches!(membership, Some("join") | Some("invite")) {
        let invite = message::ClientEventRequest {
            room_id: room_id.clone(),
            sender: mxid.clone(),
            device_id: None,
            event_type: "m.room.member".to_owned(),
            state_key: Some(user_id.to_owned()),
            content: json!({"membership": "invite"}),
            txn_id: None,
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        };
        message::create_and_send_member_event(ctx, &invite).await?;
    }
    if ctx.config.server_notices.auto_join && membership != Some("join") {
        let join = message::ClientEventRequest {
            room_id: room_id.clone(),
            sender: user_id.to_owned(),
            device_id: None,
            event_type: "m.room.member".to_owned(),
            state_key: Some(user_id.to_owned()),
            content: json!({"membership": "join"}),
            txn_id: None,
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        };
        message::create_and_send_member_event(ctx, &join).await?;
    }

    message::create_and_send_nonmember_event(
        ctx,
        &message::ClientEventRequest {
            room_id,
            sender: mxid,
            device_id: None,
            event_type: "m.room.message".to_owned(),
            state_key: None,
            content: json!({"msgtype": "m.text", "body": body}),
            txn_id: None,
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        },
    )
    .await?;
    Ok(())
}

/// Synapse `handlers/deactivate_account.py:DeactivateAccountHandler.deactivate_account`
/// minus the thread-subscription purge (out of scope). The room parting runs
/// out of band (a background worker consumes `users_pending_deactivation`);
/// pending invites and knocks are rejected here synchronously, exactly as
/// Synapse's `_reject_pending_invites_and_knocks_for_user` runs before the
/// account is marked deactivated. Returns whether the identity server
/// supported unbinding, which is what the response reports.
async fn apply_account_deactivation(
    ctx: &Ctx,
    user_id: &str,
    erase: bool,
    id_server: Option<&str>,
) -> Result<bool> {
    let mut unbind_supported = true;

    // Unbind first: if a bound 3pid cannot be unbound the account is left
    // active so the user can try again (Synapse's ordering). A supplied
    // `id_server` is the only server asked and a server without unbind
    // support yields the "no-support" answer instead of a failure.
    for (medium, address) in accounts::user_get_bound_threepids(&ctx.database, user_id).await? {
        unbind_supported &= try_unbind_threepid(ctx, user_id, &medium, &address, id_server).await?;
    }

    for threepid in accounts::user_get_threepids(&ctx.database, user_id).await? {
        apply_threepid_delete(ctx, user_id, &threepid.medium, &threepid.address).await?;
    }

    delete_all_devices_except(ctx, user_id, None).await?;
    // One transaction: a crash between the token deletes must not leave live
    // sessions behind (Synapse `delete_access_tokens_for_user` is one
    // `runInteraction`).
    let txn = ctx.database.begin().await.map_err(db_err)?;
    auth_repo::user_delete_access_tokens(&txn, user_id)
        .await
        .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    accounts::set_user_password_hash(&ctx.database, user_id, None).await?;
    // `delete_all_pushers_for_user` allocates pushers stream ids and tombstones
    // the deleted rows; its own contract says the caller opens the
    // transaction, so the read-allocate-DELETE-tombstone sequence commits (or
    // rolls back) as one unit.
    let txn = ctx.database.begin().await.map_err(db_err)?;
    push::delete_all_pushers_for_user(&txn, user_id)
        .await
        .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;

    // Delayed events belong to a dead identity: drop the rows and their
    // retained content immediately (MSC4140 permits it).
    shitpost_data::repo::delayed_events::delete_all_for_user(&ctx.database, user_id)
        .await
        .map_err(db_err)?;

    // The room parting runs out of band; this row is the queue.
    accounts::add_user_pending_deactivation(&ctx.database, user_id).await?;
    directory::remove_from_user_dir(&ctx.database, user_id)
        .await
        .map_err(db_err)?;

    if erase {
        accounts::delete_profile(&ctx.database, user_id).await?;
        accounts::mark_user_erased(&ctx.database, user_id).await?;
    }

    // Synapse `_reject_pending_invites_and_knocks_for_user`: the user must
    // stop appearing in the inviter's `invited` list (and the knocker's
    // `knock` list) immediately — the background parter only walks *joined*
    // rooms (`get_rooms_for_user`). Per-room failures are ignored (Synapse
    // logs and continues) so one bad room cannot block deactivation.
    let pending = rooms::get_invited_rooms_for_local_user(&ctx.database, user_id)
        .await
        .map_err(db_err)?
        .into_iter()
        .chain(
            rooms::get_knocked_at_rooms_for_local_user(&ctx.database, user_id)
                .await
                .map_err(db_err)?,
        )
        .collect::<Vec<_>>();
    if !pending.is_empty() {
        force_leave_rooms(ctx, user_id, &pending).await?;
    }

    accounts::delete_account_validity_for_user(&ctx.database, user_id).await?;
    accounts::set_user_deactivated_status(&ctx.database, user_id, true).await?;
    // Synapse leaves a notice room behind for deactivated accounts; classify
    // it before the parter removes the last local membership.
    if let Err(error) = send_server_notice(
        ctx,
        user_id,
        "Your account has been deactivated. The server administrator can restore it.",
    )
    .await
    {
        tracing::warn!(%user_id, %error, "server notices: deactivation");
    }
    account_data::purge_account_data_for_user(&ctx.database, user_id)
        .await
        .map_err(db_err)?;
    keys::bulk_delete_backup_keys_and_versions_for_user(&ctx.database, user_id)
        .await
        .map_err(db_err)?;

    Ok(unbind_supported)
}

// ---------------------------------------------------------------------------
// account data
// ---------------------------------------------------------------------------

/// Synapse `rest/client/account_data.py:_check_can_set_account_data_type`.
fn check_can_set_account_data_type(account_data_type: &str) -> Result<()> {
    if account_data_type == "m.fully_read" {
        return Err(ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            ErrorKind::BadJson,
            "Cannot set m.fully_read through this API. \
             Use /rooms/!roomId:server.name/read_markers",
        ));
    }
    if account_data_type == "m.push_rules" {
        return Err(ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            ErrorKind::BadJson,
            "Cannot set m.push_rules through this API. Use /pushrules",
        ));
    }
    Ok(())
}

fn raw_json(value: &Value) -> Result<Raw<ruma::events::AnyGlobalAccountDataEventContent>> {
    let raw = serde_json::value::to_raw_value(value)?;
    Ok(Raw::from_json(raw))
}

fn raw_json_room(value: &Value) -> Result<Raw<ruma::events::AnyRoomAccountDataEventContent>> {
    let raw = serde_json::value::to_raw_value(value)?;
    Ok(Raw::from_json(raw))
}

fn raw_to_value<T>(raw: &Raw<T>) -> Result<Value> {
    Ok(serde_json::from_str(raw.json().get())?)
}

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------

/// `DELETE /_matrix/client/v3/devices/{deviceId}` — deleteDevice
///
/// Synapse: synapse/rest/client/devices.py:DeviceRestServlet + synapse/handlers/device.py
pub async fn delete_device(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let uia_request = request.clone();
    let body = body_json(&request)?;
    let path = request.uri().path().to_owned();
    let args = path_args(&path, "/_matrix/client/v3/devices/{device_id}")?;
    let (parts, body_bytes) = request.into_parts();
    let request = r_device::delete_device::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body_bytes.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;

    let lookup = require_session(ctx, &uia_request, false).await?;
    if lookup.appservice_id.is_none() {
        // MSC4190 lets an application service delete devices without UIAA.
        validate_user_via_ui_auth(
            ctx,
            &uia_request,
            &body,
            &lookup,
            "remove a device from your account",
        )
        .await?;
    }
    apply_device_deletion(ctx, &lookup.user_id, &[request.device_id.to_string()], None).await?;
    ruma_response(r_device::delete_device::v3::Response::new())
}

/// `GET /_matrix/client/v3/account/3pid` — getAccount3PIDs
///
/// Synapse: synapse/rest/client/account.py:ThreepidRestServlet + synapse/handlers/account.py
pub async fn get_account_3pids(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    let (parts, body) = request.into_parts();
    let _request = r_account::get_3pids::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let threepids = accounts::user_get_threepids(&ctx.database, &lookup.user_id).await?;
    ruma_response(r_account::get_3pids::v3::Response::new(
        threepids
            .iter()
            .map(|row| {
                ThirdPartyIdentifier::from(ThirdPartyIdentifierInit {
                    address: row.address.clone(),
                    medium: Medium::from(row.medium.as_str()),
                    validated_at: ts_millis(row.validated_at),
                    added_at: ts_millis(row.added_at),
                })
            })
            .collect(),
    ))
}

/// `GET /_matrix/client/v3/account/whoami` — getTokenOwner
///
/// Synapse: synapse/rest/client/account.py:WhoamiRestServlet
pub async fn get_token_owner(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, true).await?;
    let (parts, body) = request.into_parts();
    let _request = r_account::whoami::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let mut response =
        r_account::whoami::v3::Response::new(owned_user_id(&lookup.user_id)?, lookup.is_guest);
    response.device_id = lookup.device_id.as_deref().map(OwnedDeviceId::from);
    ruma_response(response)
}

/// `GET /_matrix/client/v3/devices` — getDevices
///
/// Synapse: synapse/rest/client/devices.py:RestDevicesRestServlet + synapse/handlers/device.py
pub async fn get_devices(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, true).await?;
    let (parts, body) = request.into_parts();
    let _request = r_device::get_devices::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let rows = devices::get_devices_by_user(&ctx.database, &owned_user_id(&lookup.user_id)?)
        .await
        .map_err(db_err)?;
    ruma_response(r_device::get_devices::v3::Response::new(
        rows.iter().map(device_response).collect(),
    ))
}

/// `GET /_matrix/client/v3/devices/{deviceId}` — getDevice
///
/// Synapse: synapse/rest/client/devices.py:DeviceRestServlet + synapse/handlers/device.py
pub async fn get_device(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, true).await?;
    let path = request.uri().path().to_owned();
    let args = path_args(&path, "/_matrix/client/v3/devices/{device_id}")?;
    let (parts, body) = request.into_parts();
    let request = r_device::get_device::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let row = devices::get_device(
        &ctx.database,
        &owned_user_id(&lookup.user_id)?,
        &request.device_id,
    )
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("No device found"))?;
    ruma_response(r_device::get_device::v3::Response::new(device_response(
        &row,
    )))
}

/// `GET /_matrix/client/v3/user/{userId}/account_data/{type}` — getAccountData
///
/// Synapse: synapse/rest/client/account_data.py + synapse/handlers/account_data.py
pub async fn get_account_data(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    let path = request.uri().path().to_owned();
    let args = path_args(
        &path,
        "/_matrix/client/v3/user/{user_id}/account_data/{event_type}",
    )?;
    let (parts, body) = request.into_parts();
    let request = r_config::get_global_account_data::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    if request.user_id.as_str() != lookup.user_id {
        return Err(ApiError::forbidden(
            "Cannot get account data for other users.",
        ));
    }
    let account_data_type = request.event_type.to_string();
    if account_data_type == "m.push_rules" {
        // Synapse `AccountDataServlet.on_GET` answers `m.push_rules` with the
        // formatted push-rules document
        // (`PushRulesHandler.push_rules_for_user`), not with a stored account
        // data row. Same composition `getPushRules` uses:
        // `{"global": {...}}` — the wrapped shape, unlike `global_ruleset`'s
        // unwrapped inner object.
        let user = owned_user_id(&lookup.user_id)?;
        let rows = push::get_push_rules_rows_for_user(&ctx.database, &lookup.user_id)
            .await
            .map_err(db_err)?;
        let enabled = push::get_push_rules_enabled_for_user(&ctx.database, &lookup.user_id)
            .await
            .map_err(db_err)?;
        let merged = base_rules::merged_rules(&rows, &enabled, ctx.config.msc4306_enabled);
        let document =
            clientformat::format_push_rules_for_user(&lookup.user_id, user.localpart(), &merged);
        return json_response(StatusCode::OK, &document);
    }
    let content = account_data::get_global_account_data_by_type_for_user(
        &ctx.database,
        &lookup.user_id,
        &account_data_type,
    )
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Account data not found"))?;
    ruma_response(r_config::get_global_account_data::v3::Response::new(
        raw_json(&content)?,
    ))
}

/// `GET /_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}` — getAccountDataPerRoom
///
/// Synapse: synapse/rest/client/account_data.py + synapse/handlers/account_data.py
pub async fn get_account_data_per_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    let path = request.uri().path().to_owned();
    let args = path_args(
        &path,
        "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/account_data/{event_type}",
    )?;
    let (parts, body) = request.into_parts();
    let request = r_config::get_room_account_data::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    if request.user_id.as_str() != lookup.user_id {
        return Err(ApiError::forbidden(
            "Cannot get account data for other users.",
        ));
    }
    let account_data_type = request.event_type.to_string();
    // Room-scoped push rules are not a thing; Synapse answers `{}`.
    let content = if account_data_type == "m.push_rules" {
        json!({})
    } else {
        account_data::get_account_data_for_room_and_type(
            &ctx.database,
            &lookup.user_id,
            request.room_id.as_str(),
            &account_data_type,
        )
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("Room account data not found"))?
    };
    ruma_response(r_config::get_room_account_data::v3::Response::new(
        raw_json_room(&content)?,
    ))
}

/// `POST /_matrix/client/v3/account/3pid` — post3PIDs
///
/// Synapse: synapse/rest/client/account.py:ThreepidRestServlet + synapse/handlers/account.py
///
/// The deprecated claim endpoint: no UIAA (Synapse's `on_POST` has none), a
/// `three_pid_creds` / `threePidCreds` object carrying `client_secret` + `sid`.
pub async fn post_3pids(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    if !ctx.config.registration.enable_3pid_changes {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Forbidden,
            "3PID changes are disabled on this server",
        ));
    }
    let body = body_json(&request)?;
    let creds = body
        .get("threePidCreds")
        .or_else(|| body.get("three_pid_creds"))
        .cloned();
    let Some(creds) = creds else {
        return Err(ApiError::missing_param("Missing param three_pid_creds"));
    };
    // No `serde` derive here: this crate has `serde_json` only, and the two
    // fields are cheap to read by hand. Synapse's `assert_params_in_dict`
    // reports the first missing key.
    let client_secret = match creds.get("client_secret") {
        Some(Value::String(secret)) => secret.clone(),
        _ => return Err(ApiError::missing_param("Missing param: client_secret")),
    };
    let sid = match creds.get("sid") {
        Some(Value::String(sid)) => sid.clone(),
        _ => return Err(ApiError::missing_param("Missing param: sid")),
    };
    if !valid_client_secret(&client_secret) {
        return Err(ApiError::invalid_param("Invalid client_secret parameter"));
    }
    claim_threepid(ctx, &lookup.user_id, &client_secret, &sid).await?;
    json_response(StatusCode::OK, &json!({}))
}

/// `POST /_matrix/client/v3/account/3pid/add` — add3PID
///
/// Synapse: synapse/rest/client/account.py:AddThreepidRestServlet + synapse/handlers/account.py
pub async fn add_3pid(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let uia_request = request.clone();
    let body = body_json(&request)?;
    let lookup = require_session(ctx, &uia_request, false).await?;
    if !ctx.config.registration.enable_3pid_changes {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Forbidden,
            "3PID changes are disabled on this server",
        ));
    }
    let (parts, body_bytes) = request.into_parts();
    let request = r_account::add_3pid::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body_bytes.as_ref()),
        &[],
    )?;
    validate_user_via_ui_auth(
        ctx,
        &uia_request,
        &body,
        &lookup,
        "add a third-party identifier to your account",
    )
    .await?;
    if !valid_client_secret(request.client_secret.as_str()) {
        return Err(ApiError::invalid_param("Invalid client_secret parameter"));
    }
    claim_threepid(
        ctx,
        &lookup.user_id,
        request.client_secret.as_str(),
        request.sid.as_str(),
    )
    .await?;
    ruma_response(r_account::add_3pid::v3::Response::new())
}

/// `POST /_matrix/client/v3/account/3pid/bind` — bind3PID
///
/// Synapse: synapse/rest/client/account.py:ThreepidBindRestServlet + synapse/handlers/identity.py
///
/// The identity server named by the request (or the configured fallback when
/// it names none) is called; its status and errcode are proxied unchanged.
pub async fn bind_3pid(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    let (parts, body) = request.into_parts();
    let request = r_account::bind_3pid::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let id_server = match request.identity_server_info.id_server.as_str() {
        "" => ctx
            .config
            .threepid
            .identity_server
            .as_deref()
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorKind::BadJson,
                    "No identity server is configured",
                )
            })?
            .to_owned(),
        server => {
            crate::threepid::validate_id_server(server)?;
            server.to_owned()
        }
    };
    crate::threepid::bind_threepid(
        ctx,
        &lookup.user_id,
        &id_server,
        request.sid.as_str(),
        request.client_secret.as_str(),
        &request.identity_server_info.id_access_token,
    )
    .await?;
    ruma_response(r_account::bind_3pid::v3::Response::new())
}

/// `POST /_matrix/client/v3/account/3pid/delete` — delete3pidFromAccount
///
/// Synapse: synapse/rest/client/account.py:ThreepidDeleteRestServlet + synapse/handlers/account.py
pub async fn delete_3pid_from_account(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    if !ctx.config.registration.enable_3pid_changes {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Forbidden,
            "3PID changes are disabled on this server",
        ));
    }
    let (parts, body) = request.into_parts();
    let request = r_account::delete_3pid::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let medium = request.medium.as_str().to_owned();
    let supported = try_unbind_threepid(
        ctx,
        &lookup.user_id,
        &medium,
        &request.address,
        request.id_server.as_deref(),
    )
    .await?;
    apply_threepid_delete(ctx, &lookup.user_id, &medium, &request.address).await?;
    ruma_response(r_account::delete_3pid::v3::Response::new(unbind_result(
        supported,
    )))
}

/// `POST /_matrix/client/v3/account/3pid/email/requestToken` — requestTokenTo3PIDEmail
///
/// Synapse: synapse/rest/client/account.py + synapse/handlers/register.py
///
/// Email-gateway seam: without an email config Synapse answers 400
/// `M_THREEPID_MEDIUM_NOT_SUPPORTED` and no validation session is created.
pub async fn request_token_to_3pid_email(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    if !ctx.config.registration.enable_3pid_changes {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Forbidden,
            "3PID changes are disabled on this server",
        ));
    }
    let (parts, body) = request.into_parts();
    let request =
        r_account::request_3pid_management_token_via_email::v3::Request::try_from_http_request(
            http::Request::from_parts(parts, body.as_ref()),
            &[],
        )?;
    if !crate::threepid::medium_available(ctx, "email") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidMediumNotSupported,
            "Adding an email to your account is disabled on this server",
        ));
    }
    let email = crate::threepid::validate_email(&request.email)?;
    crate::threepid::ensure_allowed(ctx, "email", &email)?;
    if let Some(next_link) = request.next_link.as_deref() {
        crate::threepid::assert_valid_next_link(next_link)?;
    }
    if accounts::get_user_id_by_threepid(&ctx.database, "email", &email)
        .await?
        .is_some()
    {
        return Err(crate::threepid::threepid_in_use("Email"));
    }
    let sid = crate::threepid::send_validation(
        ctx,
        &crate::threepid::ValidationRequest {
            medium: "email",
            address: &email,
            client_secret: request.client_secret.as_str(),
            send_attempt: request.send_attempt.into(),
            next_link: request.next_link.as_deref(),
            session_id: None,
            purpose: crate::threepid::Purpose::AddThreepid,
        },
    )
    .await?;
    let sid = ruma::OwnedSessionId::try_from(sid)
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    ruma_response(r_account::request_3pid_management_token_via_email::v3::Response::new(sid))
}

/// `POST /_matrix/client/v3/account/3pid/msisdn/requestToken` — requestTokenTo3PIDMSISDN
///
/// Synapse: synapse/rest/client/account.py + synapse/handlers/register.py
///
/// SMS-gateway seam: no `account_threepid_delegate_msisdn`, so the request
/// never leaves the server (Synapse raises the same error when the delegate
/// is unset).
pub async fn request_token_to_3pid_msisdn(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    if !ctx.config.registration.enable_3pid_changes {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Forbidden,
            "3PID changes are disabled on this server",
        ));
    }
    let (parts, body) = request.into_parts();
    let request =
        r_account::request_3pid_management_token_via_msisdn::v3::Request::try_from_http_request(
            http::Request::from_parts(parts, body.as_ref()),
            &[],
        )?;
    if !crate::threepid::medium_available(ctx, "msisdn") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidMediumNotSupported,
            "Adding phone numbers to user account is not supported by this homeserver",
        ));
    }
    let msisdn = crate::threepid::canonicalise_msisdn(&request.country, &request.phone_number)?;
    crate::threepid::ensure_allowed(ctx, "msisdn", &msisdn)?;
    if let Some(next_link) = request.next_link.as_deref() {
        crate::threepid::assert_valid_next_link(next_link)?;
    }
    if accounts::get_user_id_by_threepid(&ctx.database, "msisdn", &msisdn)
        .await?
        .is_some()
    {
        return Err(crate::threepid::threepid_in_use("MSISDN"));
    }
    let sid = crate::threepid::send_validation(
        ctx,
        &crate::threepid::ValidationRequest {
            medium: "msisdn",
            address: &msisdn,
            client_secret: request.client_secret.as_str(),
            send_attempt: request.send_attempt.into(),
            next_link: request.next_link.as_deref(),
            session_id: None,
            purpose: crate::threepid::Purpose::AddThreepid,
        },
    )
    .await?;
    let sid = ruma::OwnedSessionId::try_from(sid)
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    ruma_response(r_account::request_3pid_management_token_via_msisdn::v3::Response::new(sid))
}

/// `POST /_matrix/client/v3/account/3pid/unbind` — unbind3pidFromAccount
///
/// Synapse: synapse/rest/client/account.py:ThreepidUnbindRestServlet + synapse/handlers/identity.py
///
/// Unbind is identity-server-side only: Synapse's servlet never touches the
/// local `user_threepids` row (`delete3pidFromAccount` is the one that does).
pub async fn unbind_3pid_from_account(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    if !ctx.config.registration.enable_3pid_changes {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Forbidden,
            "3PID changes are disabled on this server",
        ));
    }
    let (parts, body) = request.into_parts();
    let request = r_account::unbind_3pid::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let medium = request.medium.as_str().to_owned();
    // A named server wins; the configured one is the fallback, otherwise
    // every server the user is known-bound on is asked (Synapse).
    let configured = ctx.config.threepid.identity_server.as_deref();
    let id_server = match request.id_server.as_deref() {
        Some(server) if !server.is_empty() => {
            crate::threepid::validate_id_server(server)?;
            Some(server)
        }
        _ => configured,
    };
    let supported = crate::threepid::unbind_threepid(
        ctx,
        &lookup.user_id,
        &medium,
        &request.address,
        id_server,
    )
    .await?;
    ruma_response(r_account::unbind_3pid::v3::Response::new(unbind_result(
        supported,
    )))
}

/// `POST /_matrix/client/v3/account/deactivate` — deactivateAccount
///
/// Synapse: synapse/rest/client/account.py:AccountDeactivateRestServlet + synapse/handlers/deactivate_account.py
pub async fn deactivate_account(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let uia_request = request.clone();
    let body = body_json(&request)?;
    let lookup = require_session(ctx, &uia_request, false).await?;
    let (parts, body_bytes) = request.into_parts();
    let request = r_account::deactivate::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body_bytes.as_ref()),
        &[],
    )?;
    // A named identity server is the only one asked during the unbind; check
    // its shape before any state is torn down.
    let id_server = match request.id_server.as_deref() {
        Some(server) if !server.is_empty() => {
            crate::threepid::validate_id_server(server)?;
            Some(server)
        }
        _ => None,
    };
    if lookup.appservice_id.is_none() {
        // Application services may deactivate their own users without UIAA.
        validate_user_via_ui_auth(ctx, &uia_request, &body, &lookup, "deactivate your account")
            .await?;
    }
    let supported =
        apply_account_deactivation(ctx, &lookup.user_id, request.erase, id_server).await?;
    ruma_response(r_account::deactivate::v3::Response::new(unbind_result(
        supported,
    )))
}

/// `POST /_matrix/client/v3/account/password` — changePassword
///
/// Synapse: synapse/rest/client/account.py:PasswordRestServlet + synapse/handlers/set_password.py
///
/// Without an access token the request is a logged-out reset: the validated
/// `m.login.email.identity` / `m.login.msisdn` UIAA stage names the account
/// and the reset applies to it (Synapse's `PasswordRestServlet`
/// no-requester branch). Only media with a delivery channel are offered.
///
/// The body is read by hand (Synapse's `PostBody`: `new_password` is optional
/// with a 512-char cap) rather than through ruma's `change_password::v3::Request`,
/// whose required `new_password` rejects the documented UIAA continuation
/// round that omits it because the hash was stashed on an earlier round.
pub async fn change_password(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    if !ctx.config.auth.can_change_password() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Password change is disabled on this server",
        ));
    }
    let uia_request = request.clone();
    let mut body = body_json(&request)?;
    // Synapse `PostBody.new_password`: optional, strict string, max 512. A
    // missing or empty value means "not provided" — the hash may come from an
    // earlier UIAA round instead.
    let new_password: Option<String> = match body.get("new_password") {
        None | Some(Value::Null) => None,
        Some(Value::String(password)) => {
            if password.is_empty() {
                None
            } else if password.len() > 512 {
                return Err(ApiError::invalid_param("new_password too long (max 512)"));
            } else {
                Some(password.clone())
            }
        }
        Some(_) => {
            return Err(ApiError::bad_json("new_password must be a string"));
        }
    };
    // Synapse passes `body.dict(exclude_unset=True, exclude={"new_password"})`
    // into the UIAA layer precisely so the plaintext password is never stored
    // in `ui_auth_sessions.clientdict` — only its hash goes in the session
    // (under `PASSWORD_HASH`).
    if let Some(object) = body.as_object_mut() {
        object.remove("new_password");
    }

    let has_token = ruma::api::auth_scheme::extract_bearer_or_query_token(&request)
        .map_err(|_| ApiError::missing_token())?
        .is_some();
    let (lookup, outcome) = if has_token {
        let lookup = require_session(ctx, &uia_request, false).await?;
        match validate_user_via_ui_auth(
            ctx,
            &uia_request,
            &body,
            &lookup,
            "modify your account password",
        )
        .await
        {
            Ok(outcome) => (lookup, outcome),
            Err(error) => {
                stash_password_hash(ctx, &error, new_password.as_deref()).await?;
                return Err(error);
            }
        }
    } else {
        match reset_without_token(ctx, &uia_request, &body).await {
            Ok(reset) => reset,
            Err(error) => {
                stash_password_hash(ctx, &error, new_password.as_deref()).await?;
                return Err(error);
            }
        }
    };
    // Prefer the password of this request; otherwise the hash stashed on an
    // earlier round (Synapse's `existing_session_password_hash`).
    let password_hash = match &new_password {
        Some(password) => crate::auth::login::hash_password(&ctx.database, password)
            .await
            .map_err(db_err)?,
        None => {
            let stashed = auth_repo::get_ui_auth_session_data_key(
                &ctx.database,
                &outcome.session_id,
                crate::auth::uia::SESSION_KEY_PASSWORD_HASH,
            )
            .await
            .map_err(db_err)?
            .and_then(|value| value.as_str().map(str::to_owned));
            match stashed {
                Some(hash) => hash,
                // Synapse: "Missing params: password".
                None => return Err(ApiError::missing_param("Missing params: password")),
            }
        }
    };
    // Synapse `logout_devices = params.get("logout_devices", True)` where
    // `params` is the UIAA session's merged `clientdict` — a value given on an
    // earlier round is honoured (it persisted with the session).
    let logout_devices = outcome
        .clientdict
        .get("logout_devices")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    apply_password_change(ctx, &lookup, &password_hash, logout_devices).await?;
    ruma_response(r_account::change_password::v3::Response::new())
}

/// Stash the submitted password's hash against a mid-flow UIAA session so the
/// client need not re-send it with every stage (Synapse's
/// `UIAuthSessionDataConstants.PASSWORD_HASH` and `AuthHandler.hash`). Only an
/// incomplete/failed round with a session is stashed; later rounds read it
/// back.
async fn stash_password_hash(ctx: &Ctx, error: &ApiError, password: Option<&str>) -> Result<()> {
    let Some(password) = password else {
        return Ok(());
    };
    let Some(session_id) = uiaa_session_of(error) else {
        return Ok(());
    };
    let stashed = auth_repo::get_ui_auth_session_data_key(
        &ctx.database,
        &session_id,
        crate::auth::uia::SESSION_KEY_PASSWORD_HASH,
    )
    .await
    .map_err(db_err)?;
    if stashed.is_none() {
        let hash = crate::auth::login::hash_password(&ctx.database, password)
            .await
            .map_err(db_err)?;
        auth_repo::set_ui_auth_session_data_key(
            &ctx.database,
            &session_id,
            crate::auth::uia::SESSION_KEY_PASSWORD_HASH,
            &json!(hash),
        )
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// Synapse `PasswordRestServlet`'s logged-out reset: resolve the account the
/// submitted `threepid_creds` validated, then complete UIAA against the
/// enabled email/msisdn stages.
///
/// An unknown address is `M_THREEPID_NOT_FOUND` before any session opens; a
/// `threepid_creds` naming no validated session of the presented medium is
/// the stage checker's own failure. A request with no `auth` yet only starts
/// the session and answers the `UiaaInfo` 401.
async fn reset_without_token(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    body: &Value,
) -> Result<(auth_repo::TokenLookupResult, UiAuthOutcome)> {
    let mut flows: Vec<Vec<String>> = Vec::new();
    if crate::threepid::medium_available(ctx, "email") {
        flows.push(vec![
            crate::auth::uia::SESSION_KEY_THREEPID_EMAIL.to_owned(),
        ]);
    }
    if crate::threepid::medium_available(ctx, "msisdn") {
        flows.push(vec![
            crate::auth::uia::SESSION_KEY_THREEPID_MSISDN.to_owned(),
        ]);
    }
    if flows.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Email-based password resets have been disabled on this server",
        ));
    }

    let Some(auth) = body.get("auth").and_then(Value::as_object) else {
        // First round: the flows are the only answer.
        return match crate::auth::uia::check_ui_auth(
            ctx,
            request,
            &flows,
            body,
            "modify your account password",
            None,
            None,
        )
        .await?
        {
            crate::auth::uia::Checked::Done(outcome) => Err(session_only(outcome)),
            crate::auth::uia::Checked::More { error, .. } => Err(error),
        };
    };
    let medium = match auth.get("type").and_then(Value::as_str).unwrap_or_default() {
        crate::auth::uia::SESSION_KEY_THREEPID_EMAIL => "email",
        crate::auth::uia::SESSION_KEY_THREEPID_MSISDN => "msisdn",
        stage => {
            return Err(ApiError::invalid_param(format!(
                "Unsupported auth type: {stage}"
            )));
        }
    };
    let creds = auth
        .get("threepid_creds")
        .and_then(Value::as_object)
        .ok_or_else(|| ApiError::missing_param("Missing 'threepid_creds' argument"))?;
    let sid = creds
        .get("sid")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing 'sid'"))?;
    let client_secret = creds
        .get("client_secret")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing 'client_secret'"))?;
    let validation =
        accounts::get_threepid_validation_session(&ctx.database, Some(sid), client_secret)
            .await?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorKind::ThreepidAuthFailed,
                    "Validation session not complete",
                )
            })?;
    if validation.medium != medium || validation.validated_at.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidAuthFailed,
            "Validation session not complete",
        ));
    }
    let user_id =
        accounts::get_user_id_by_threepid(&ctx.database, &validation.medium, &validation.address)
            .await?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorKind::ThreepidNotFound,
                    "Email not found",
                )
            })?;

    let outcome = match crate::auth::uia::check_ui_auth(
        ctx,
        request,
        &flows,
        body,
        "modify your account password",
        None,
        None,
    )
    .await?
    {
        crate::auth::uia::Checked::Done(outcome) => outcome,
        crate::auth::uia::Checked::More { error, .. } => return Err(error),
    };
    let lookup = auth_repo::TokenLookupResult {
        user_id,
        device_id: None,
        token_id: None,
        is_guest: false,
        appservice_id: None,
        valid_until_ms: None,
    };
    Ok((lookup, outcome))
}

fn session_only(outcome: UiAuthOutcome) -> ApiError {
    ApiError::internal_error(format!(
        "UIAA completed with no stage ({})",
        outcome.session_id
    ))
}

/// `POST /_matrix/client/v3/account/password/email/requestToken` — requestTokenToResetPasswordEmail
///
/// Synapse: synapse/rest/client/account.py + synapse/handlers/register.py
pub async fn request_token_to_reset_password_email(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let request =
        r_account::request_password_change_token_via_email::v3::Request::try_from_http_request(
            http::Request::from_parts(parts, body.as_ref()),
            &[],
        )?;
    if !crate::threepid::medium_available(ctx, "email") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Email-based password resets have been disabled on this server",
        ));
    }
    let email = crate::threepid::validate_email(&request.email)?;
    crate::threepid::ensure_allowed(ctx, "email", &email)?;
    if let Some(next_link) = request.next_link.as_deref() {
        crate::threepid::assert_valid_next_link(next_link)?;
    }
    if accounts::get_user_id_by_threepid(&ctx.database, "email", &email)
        .await?
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidNotFound,
            "Email not found",
        ));
    }
    let sid = crate::threepid::send_validation(
        ctx,
        &crate::threepid::ValidationRequest {
            medium: "email",
            address: &email,
            client_secret: request.client_secret.as_str(),
            send_attempt: request.send_attempt.into(),
            next_link: request.next_link.as_deref(),
            session_id: None,
            purpose: crate::threepid::Purpose::ResetPassword,
        },
    )
    .await?;
    let sid = ruma::OwnedSessionId::try_from(sid)
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    ruma_response(r_account::request_password_change_token_via_email::v3::Response::new(sid))
}

/// `POST /_matrix/client/v3/account/password/msisdn/requestToken` — requestTokenToResetPasswordMSISDN
///
/// Synapse: synapse/rest/client/account.py + synapse/handlers/register.py
pub async fn request_token_to_reset_password_msisdn(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let request =
        r_account::request_password_change_token_via_msisdn::v3::Request::try_from_http_request(
            http::Request::from_parts(parts, body.as_ref()),
            &[],
        )?;
    if !crate::threepid::medium_available(ctx, "msisdn") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidMediumNotSupported,
            "Adding phone numbers to user account is not supported by this homeserver",
        ));
    }
    let msisdn = crate::threepid::canonicalise_msisdn(&request.country, &request.phone_number)?;
    crate::threepid::ensure_allowed(ctx, "msisdn", &msisdn)?;
    if let Some(next_link) = request.next_link.as_deref() {
        crate::threepid::assert_valid_next_link(next_link)?;
    }
    if accounts::get_user_id_by_threepid(&ctx.database, "msisdn", &msisdn)
        .await?
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidNotFound,
            "MSISDN not found",
        ));
    }
    let sid = crate::threepid::send_validation(
        ctx,
        &crate::threepid::ValidationRequest {
            medium: "msisdn",
            address: &msisdn,
            client_secret: request.client_secret.as_str(),
            send_attempt: request.send_attempt.into(),
            next_link: request.next_link.as_deref(),
            session_id: None,
            purpose: crate::threepid::Purpose::ResetPassword,
        },
    )
    .await?;
    let sid = ruma::OwnedSessionId::try_from(sid)
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    ruma_response(r_account::request_password_change_token_via_msisdn::v3::Response::new(sid))
}

/// `POST /_matrix/client/v3/delete_devices` — deleteDevices
///
/// Synapse: synapse/rest/client/devices.py:RestDeleteDevicesRestServlet + synapse/handlers/device.py
pub async fn delete_devices(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let uia_request = request.clone();
    let body = body_json(&request)?;
    let lookup = require_session(ctx, &uia_request, false).await?;
    let (parts, body_bytes) = request.into_parts();
    let request = r_device::delete_devices::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body_bytes.as_ref()),
        &[],
    )?;
    if lookup.appservice_id.is_none() {
        validate_user_via_ui_auth(
            ctx,
            &uia_request,
            &body,
            &lookup,
            "remove device(s) from your account",
        )
        .await?;
    }
    let ids: Vec<String> = request.devices.iter().map(ToString::to_string).collect();
    apply_device_deletion(ctx, &lookup.user_id, &ids, None).await?;
    ruma_response(r_device::delete_devices::v3::Response::new())
}

/// `PUT /_matrix/client/v3/devices/{deviceId}` — updateDevice
///
/// Synapse: synapse/rest/client/devices.py:DeviceRestServlet + synapse/handlers/device.py
pub async fn update_device(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, true).await?;
    let path = request.uri().path().to_owned();
    let args = path_args(&path, "/_matrix/client/v3/devices/{device_id}")?;
    let (parts, body) = request.into_parts();
    let request = r_device::update_device::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    check_device_name_length(request.display_name.as_deref())?;
    if request.display_name.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::BadJson,
            "No fields to update",
        ));
    }
    let user = owned_user_id(&lookup.user_id)?;
    crate::auth::login::validate_device_id_for_user(ctx, &user, &request.device_id).await?;
    if lookup.appservice_id.is_some() {
        // MSC4190: an application service may create the device here.
        let created = devices::store_device(
            &ctx.database,
            &user,
            &request.device_id,
            request.display_name.as_deref(),
        )
        .await
        .map_err(db_err)?;
        if !created {
            devices::update_device(
                &ctx.database,
                &user,
                &request.device_id,
                request.display_name.as_deref(),
            )
            .await
            .map_err(db_err)?;
        }
        // Synapse `upsert_device` notifies after the store write either way.
        notify_device_update(ctx, &lookup.user_id, request.device_id.as_str()).await?;
        let response = r_device::update_device::v3::Response::new();
        return if created {
            json_response(StatusCode::CREATED, &json!({}))
        } else {
            ruma_response(response)
        };
    }
    let updated = devices::update_device(
        &ctx.database,
        &user,
        &request.device_id,
        request.display_name.as_deref(),
    )
    .await
    .map_err(db_err)?;
    if updated == 0 {
        return Err(ApiError::not_found("Not found"));
    }
    // Synapse `DeviceHandler.update_device` notifies after the store write;
    // that poke is what puts the user in `/sync` `device_lists.changed` for
    // room-mates (a rename is otherwise invisible).
    notify_device_update(ctx, &lookup.user_id, request.device_id.as_str()).await?;
    ruma_response(r_device::update_device::v3::Response::new())
}

/// `PUT /_matrix/client/v3/user/{userId}/account_data/{type}` — setAccountData
///
/// Synapse: synapse/rest/client/account_data.py + synapse/handlers/account_data.py
pub async fn set_account_data(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    let path = request.uri().path().to_owned();
    let args = path_args(
        &path,
        "/_matrix/client/v3/user/{user_id}/account_data/{event_type}",
    )?;
    let (parts, body) = request.into_parts();
    let request = r_config::set_global_account_data::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    if request.user_id.as_str() != lookup.user_id {
        return Err(ApiError::forbidden(
            "Cannot add account data for other users.",
        ));
    }
    let account_data_type = request.event_type.to_string();
    check_can_set_account_data_type(&account_data_type)?;
    let content = raw_to_value(&request.data)?;
    if !content.is_object() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::BadJson,
            "Content must be a JSON object",
        ));
    }
    // One transaction: the `m.ignored_user_list` upsert, its `ignored_users`
    // denormalisation, and the account-data stream bump commit together
    // (Synapse `_add_account_data_for_user` is one `runInteraction`; the repo
    // asks the caller for the writing transaction).
    let txn = ctx.database.begin().await.map_err(db_err)?;
    account_data::add_account_data_for_user(&txn, &lookup.user_id, &account_data_type, &content)
        .await
        .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    ctx.notify.publish("account_data");
    ruma_response(r_config::set_global_account_data::v3::Response::new())
}

/// `PUT /_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}` — setAccountDataPerRoom
///
/// Synapse: synapse/rest/client/account_data.py + synapse/handlers/account_data.py
pub async fn set_account_data_per_room(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let lookup = require_session(ctx, &request, false).await?;
    let path = request.uri().path().to_owned();
    let args = path_args(
        &path,
        "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/account_data/{event_type}",
    )?;
    let (parts, body) = request.into_parts();
    let request = r_config::set_room_account_data::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    if request.user_id.as_str() != lookup.user_id {
        return Err(ApiError::forbidden(
            "Cannot add account data for other users.",
        ));
    }
    let account_data_type = request.event_type.to_string();
    check_can_set_account_data_type(&account_data_type)?;
    let content = raw_to_value(&request.data)?;
    if !content.is_object() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::BadJson,
            "Content must be a JSON object",
        ));
    }
    // Same one-transaction contract as `set_account_data`.
    let txn = ctx.database.begin().await.map_err(db_err)?;
    account_data::add_account_data_to_room(
        &txn,
        &lookup.user_id,
        request.room_id.as_str(),
        &account_data_type,
        &content,
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    ctx.notify.publish("account_data");
    ruma_response(r_config::set_room_account_data::v3::Response::new())
}

#[cfg(test)]
mod tests {
    //! Handler-level tests against SQLite in-memory, through the same entry
    //! point each op uses. UIAA-coupled ops are covered through their post-UIAA
    //! helpers plus the gate: `check_ui_auth` is the shared seam
    //! (`handlers/src/auth/uia.rs`) and is not this group's to implement.

    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::DatabaseConnection;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

    const USER: &str = "@alice:example.org";
    const OTHER: &str = "@bob:example.org";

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
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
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

    async fn test_ctx(db: DatabaseConnection, enable_3pid_changes: bool) -> Ctx {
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
                enable_3pid_changes,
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
        Ctx::new(config, db).await.unwrap()
    }

    use std::time::Duration;

    /// Insert a user + a device + an access token, the way login would.
    async fn seed_user(ctx: &Ctx, user_id: &str, device_id: &str, token: &str) {
        accounts::register_user(
            &ctx.database,
            user_id,
            Some("hash"),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .expect("register");
        seed_device(ctx, user_id, device_id, Some(token)).await;
    }

    /// Add one more device (and optionally a token for it) to an existing user.
    async fn seed_device(ctx: &Ctx, user_id: &str, device_id: &str, token: Option<&str>) {
        let user = OwnedUserId::try_from(user_id).unwrap();
        let device = OwnedDeviceId::from(device_id);
        devices::store_device(&ctx.database, &user, &device, Some("test device"))
            .await
            .expect("device");
        if let Some(token) = token {
            auth_repo::add_access_token_to_user(
                &ctx.database,
                user_id,
                token,
                Some(device_id),
                None,
                None,
                None,
            )
            .await
            .expect("token");
        }
    }

    fn request(
        method: http::Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let bytes = match body {
            Some(body) => Bytes::from(body.to_string()),
            None => Bytes::new(),
        };
        builder.body(bytes).unwrap()
    }

    async fn json_body(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn errcode(error: &ApiError) -> String {
        error.errcode().as_str().to_owned()
    }

    fn message(error: &ApiError) -> String {
        match &error.0.body {
            ErrorBody::Standard(standard) => standard.message.clone(),
            ErrorBody::Json(_) | ErrorBody::NotJson { .. } => "json".to_owned(),
        }
    }

    /// The 401 every UIAA-wrapped op answers with before a stage completes:
    /// a bare `UiaaInfo` body carrying the session and the flows to complete.
    fn assert_uiaa_info(error: &ApiError) -> String {
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED, "{error}");
        let body = match &error.0.body {
            ErrorBody::Json(value) => value.clone(),
            other => panic!("UIAA error body is not JSON: {other:?}"),
        };
        assert!(
            body.get("flows").is_some(),
            "UiaaInfo carries flows: {body:?}"
        );
        body.get("session")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .expect("UiaaInfo carries a session id")
    }

    // -- whoami ------------------------------------------------------------

    #[tokio::test]
    async fn get_token_owner_reports_the_token_owner() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let response = get_token_owner(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/account/whoami",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["user_id"], USER);
        assert_eq!(body["device_id"], "DEVICE");
        // Ruma omits `is_guest` when false (the default); a guest sends `true`.
        assert!(body.get("is_guest").is_none());
    }

    #[tokio::test]
    async fn get_token_owner_needs_a_known_token() {
        let ctx = test_ctx(test_db().await, true).await;
        let err = get_token_owner(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/account/whoami",
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_MISSING_TOKEN");
        let err = get_token_owner(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/account/whoami",
                Some("nope"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_UNKNOWN_TOKEN");
    }

    #[tokio::test]
    async fn get_token_owner_rejects_an_expired_token_with_a_soft_logout() {
        let ctx = test_ctx(test_db().await, true).await;
        accounts::register_user(&ctx.database, USER, None, true, false, None, None, false)
            .await
            .unwrap();
        auth_repo::add_access_token_to_user(
            &ctx.database,
            USER,
            "stale",
            Some("DEVICE"),
            Some(1),
            None,
            None,
        )
        .await
        .unwrap();
        let err = get_token_owner(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/account/whoami",
                Some("stale"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_UNKNOWN_TOKEN");
        assert_eq!(err.0.status_code, StatusCode::UNAUTHORIZED);
    }

    // -- devices -----------------------------------------------------------

    #[tokio::test]
    async fn get_devices_lists_non_hidden_devices_without_user_agents() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        seed_device(&ctx, USER, "D2", None).await;
        let response = get_devices(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/devices",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = json_body(response).await;
        let devices = body["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        assert!(devices[0].get("last_seen_user_agent").is_none());
    }

    #[tokio::test]
    async fn get_device_is_404_for_a_missing_device() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        let err = get_device(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/devices/NOPE",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn update_device_renames_and_404s() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        let response = update_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                Some(json!({"display_name": "new name"})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = get_device(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = json_body(response).await;
        assert_eq!(body["display_name"], "new name");

        let err = update_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/devices/NOPE",
                Some("tok"),
                Some(json!({"display_name": "x"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn update_device_without_fields_is_bad_json() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        let err = update_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(errcode(&err), "M_BAD_JSON");
        assert_eq!(message(&err), "No fields to update");
        // The request did not touch the row.
        let response = get_device(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(json_body(response).await["display_name"], "test device");
    }

    #[tokio::test]
    async fn update_device_rejects_a_display_name_over_100_chars() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        let err = update_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                Some(json!({"display_name": "x".repeat(101)})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_TOO_LARGE");
    }

    #[tokio::test]
    async fn update_device_rejects_a_device_id_owned_by_cross_signing() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        // A cross-signing public key occupies its own id in the device
        // namespace (`ed25519:<pubkey>`); the appservice upsert path must not
        // silently create a device under it.
        keys::set_e2e_cross_signing_key(
            &ctx.database,
            USER,
            "master",
            &json!({
                "user_id": USER,
                "usage": ["master"],
                "keys": {"ed25519:PUBKEY": "PUBKEY"},
                "signatures": {},
            })
            .as_object()
            .cloned()
            .unwrap(),
            1,
        )
        .await
        .unwrap();

        let err = update_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/devices/PUBKEY",
                Some("tok"),
                Some(json!({"display_name": "x"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0.status_code, StatusCode::BAD_REQUEST);
        assert!(err.0.to_string().contains("already in use"));
    }

    #[tokio::test]
    async fn delete_devices_wipes_keys_tokens_and_to_device() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        seed_device(&ctx, USER, "D2", Some("tok2")).await;

        // Give D2 some per-device state for the cascade to clear.
        let dict = |value: Value| value.as_object().cloned().unwrap();
        keys::set_e2e_device_keys(
            &ctx.database,
            USER,
            "D2",
            now_ms(),
            &dict(json!({"algorithms": []})),
        )
        .await
        .unwrap();
        let mut by_user = std::collections::BTreeMap::new();
        let mut by_device = std::collections::BTreeMap::new();
        by_device.insert(
            OwnedDeviceId::from("D2"),
            dict(json!({"type": "m.room_key"})),
        );
        by_user.insert(OwnedUserId::try_from(USER).unwrap(), by_device);
        let txn = ctx.database.begin().await.unwrap();
        to_device::add_local_messages_from_client_to_device_inbox(&txn, &by_user, "master")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        apply_device_deletion(&ctx, USER, &["D2".to_owned()], None)
            .await
            .unwrap();

        let user = OwnedUserId::try_from(USER).unwrap();
        let rows = devices::get_devices_by_user(&ctx.database, &user)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].device_id, "D1");
        let lookup = auth_repo::get_user_by_access_token(&ctx.database, "tok2")
            .await
            .unwrap();
        assert!(lookup.is_none(), "deleted device's token is gone");
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "tok")
                .await
                .unwrap()
                .is_some()
        );
    }

    // -- account data ------------------------------------------------------

    #[tokio::test]
    async fn account_data_round_trips_and_404s() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let set = set_account_data(
            &ctx,
            request(
                http::Method::PUT,
                &format!("/_matrix/client/v3/user/{USER}/account_data/m.direct"),
                Some("tok"),
                Some(json!({"@bob:example.org": ["!room:example.org"]})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(set.status(), StatusCode::OK);

        let get = get_account_data(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/user/{USER}/account_data/m.direct"),
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = json_body(get).await;
        assert_eq!(body["@bob:example.org"][0], "!room:example.org");

        let err = get_account_data(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/user/{USER}/account_data/m.absent"),
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_NOT_FOUND");
    }

    #[tokio::test]
    async fn account_data_rejects_non_object_content() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let err = set_account_data(
            &ctx,
            request(
                http::Method::PUT,
                &format!("/_matrix/client/v3/user/{USER}/account_data/m.direct"),
                Some("tok"),
                Some(json!(["not", "an", "object"])),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(errcode(&err), "M_BAD_JSON");
        assert_eq!(message(&err), "Content must be a JSON object");

        let room = "%21room%3Aexample.org";
        let err = set_account_data_per_room(
            &ctx,
            request(
                http::Method::PUT,
                &format!("/_matrix/client/v3/user/{USER}/rooms/{room}/account_data/m.tag"),
                Some("tok"),
                Some(json!("scalar")),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(errcode(&err), "M_BAD_JSON");
        assert_eq!(message(&err), "Content must be a JSON object");
    }

    #[tokio::test]
    async fn account_data_refuses_foreign_users_and_reserved_types() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let err = set_account_data(
            &ctx,
            request(
                http::Method::PUT,
                &format!("/_matrix/client/v3/user/{OTHER}/account_data/m.direct"),
                Some("tok"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_FORBIDDEN");

        for reserved in ["m.fully_read", "m.push_rules"] {
            let err = set_account_data(
                &ctx,
                request(
                    http::Method::PUT,
                    &format!("/_matrix/client/v3/user/{USER}/account_data/{reserved}"),
                    Some("tok"),
                    Some(json!({})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(errcode(&err), "M_BAD_JSON");
            assert_eq!(err.0.status_code, StatusCode::METHOD_NOT_ALLOWED);
        }
    }

    #[tokio::test]
    async fn room_account_data_rejects_a_malformed_room_id_with_invalid_param() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;

        for (method, body) in [
            (http::Method::GET, None),
            (http::Method::PUT, Some(json!({"a": 1}))),
        ] {
            let error = if method == http::Method::GET {
                get_account_data_per_room(
                    &ctx,
                    request(
                        http::Method::GET,
                        &format!(
                            "/_matrix/client/v3/user/{USER}/rooms/notaroom/account_data/m.tag"
                        ),
                        Some("tok"),
                        None,
                    ),
                )
                .await
                .unwrap_err()
            } else {
                set_account_data_per_room(
                    &ctx,
                    request(
                        http::Method::PUT,
                        &format!(
                            "/_matrix/client/v3/user/{USER}/rooms/notaroom/account_data/m.tag"
                        ),
                        Some("tok"),
                        body,
                    ),
                )
                .await
                .unwrap_err()
            };
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
            assert_eq!(errcode(&error), "M_INVALID_PARAM");
        }
    }

    #[tokio::test]
    async fn room_account_data_round_trips_and_push_rules_is_an_empty_object() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let room = "%21room%3Aexample.org";
        set_account_data_per_room(
            &ctx,
            request(
                http::Method::PUT,
                &format!("/_matrix/client/v3/user/{USER}/rooms/{room}/account_data/m.tag"),
                Some("tok"),
                Some(json!({"tags": {"m.favourite": {}}})),
            ),
        )
        .await
        .unwrap();
        let get = get_account_data_per_room(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/user/{USER}/rooms/{room}/account_data/m.tag"),
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = json_body(get).await;
        assert_eq!(body["tags"]["m.favourite"], json!({}));

        let get = get_account_data_per_room(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/user/{USER}/rooms/{room}/account_data/m.push_rules"),
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(json_body(get).await, json!({}));
    }

    // -- 3pids -------------------------------------------------------------

    #[tokio::test]
    async fn get_account_3pids_lists_and_omits_when_empty() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let response = get_account_3pids(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/account/3pid",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = json_body(response).await;
        assert!(body.get("threepids").is_none(), "empty list is omitted");

        apply_threepid_add(&ctx, USER, "email", "Alice@Example.Org", 5)
            .await
            .unwrap();
        let response = get_account_3pids(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/account/3pid",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        let body = json_body(response).await;
        let threepids = body["threepids"].as_array().unwrap();
        assert_eq!(threepids.len(), 1);
        assert_eq!(threepids[0]["medium"], "email");
        assert_eq!(threepids[0]["address"], "alice@example.org");
        assert_eq!(threepids[0]["validated_at"], 5);
    }

    /// Seed a validated threepid session the requestToken seam would have
    /// created, then claim it through `post3PIDs`.
    async fn seed_validation_session(ctx: &Ctx, sid: &str, client_secret: &str, address: &str) {
        let txn = ctx.database.begin().await.unwrap();
        accounts::start_or_continue_validation_session(
            &txn,
            "email",
            address,
            sid,
            client_secret,
            1,
            None,
            "token",
            now_ms() + 60_000,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        accounts::validate_threepid_session(&ctx.database, sid, client_secret, "token", now_ms())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn post_3pids_claims_a_validated_session() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        seed_validation_session(&ctx, "sid1", "secret", "Alice@Example.Org").await;
        let response = post_3pids(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid",
                Some("tok"),
                Some(json!({"three_pid_creds": {"client_secret": "secret", "sid": "sid1"}})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let threepids = accounts::user_get_threepids(&ctx.database, USER)
            .await
            .unwrap();
        assert_eq!(threepids.len(), 1);
        assert_eq!(threepids[0].address, "alice@example.org", "canonicalised");
    }

    #[tokio::test]
    async fn post_3pids_rejects_unvalidated_sessions_and_missing_creds() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        seed_validation_session(&ctx, "sid1", "secret", "a@example.org").await;

        let err = post_3pids(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid",
                Some("tok"),
                Some(json!({"three_pid_creds": {"client_secret": "wrong", "sid": "sid1"}})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_THREEPID_AUTH_FAILED");

        let err = post_3pids(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid",
                Some("tok"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_MISSING_PARAM");
    }

    #[tokio::test]
    async fn post_3pids_honours_the_3pid_changes_gate() {
        let ctx = test_ctx(test_db().await, false).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let err = post_3pids(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid",
                Some("tok"),
                Some(json!({"three_pid_creds": {"client_secret": "secret", "sid": "sid"}})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn delete_3pid_removes_the_local_row_unbind_is_no_support() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        apply_threepid_add(&ctx, USER, "email", "alice@example.org", 5)
            .await
            .unwrap();

        let response = unbind_3pid_from_account(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid/unbind",
                Some("tok"),
                Some(json!({"medium": "email", "address": "alice@example.org"})),
            ),
        )
        .await
        .unwrap();
        let body = json_body(response).await;
        assert_eq!(body["id_server_unbind_result"], "no-support");
        assert_eq!(
            accounts::user_get_threepids(&ctx.database, USER)
                .await
                .unwrap()
                .len(),
            1,
            "unbind does not delete the local association (Synapse)"
        );

        let response = delete_3pid_from_account(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid/delete",
                Some("tok"),
                Some(json!({"medium": "email", "address": "alice@example.org"})),
            ),
        )
        .await
        .unwrap();
        let body = json_body(response).await;
        assert_eq!(body["id_server_unbind_result"], "no-support");
        assert!(
            accounts::user_get_threepids(&ctx.database, USER)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn bind_3pid_is_the_identity_server_seam() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "DEVICE", "tok").await;
        let err = bind_3pid(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid/bind",
                Some("tok"),
                Some(json!({
                    "client_secret": "secret",
                    "id_access_token": "idat",
                    "id_server": "",
                    "sid": "sid",
                })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&err), "M_BAD_JSON");
        assert!(err.to_string().contains("No identity server is configured"));
    }

    #[tokio::test]
    async fn request_token_seams_report_their_gateways_as_unavailable() {
        let ctx = test_ctx(test_db().await, true).await;
        let email = request_token_to_3pid_email(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid/email/requestToken",
                None,
                Some(json!({
                    "client_secret": "secret",
                    "email": "alice@example.org",
                    "send_attempt": 1,
                })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&email), "M_THREEPID_MEDIUM_NOT_SUPPORTED");

        let msisdn = request_token_to_3pid_msisdn(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/3pid/msisdn/requestToken",
                None,
                Some(json!({
                    "client_secret": "secret",
                    "country": "GB",
                    "phone_number": "7470674927",
                    "send_attempt": 1,
                })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&msisdn), "M_THREEPID_MEDIUM_NOT_SUPPORTED");

        let reset = request_token_to_reset_password_email(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password/email/requestToken",
                None,
                Some(json!({
                    "client_secret": "secret",
                    "email": "alice@example.org",
                    "send_attempt": 1,
                })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(reset.0.status_code, StatusCode::BAD_REQUEST);

        let reset = request_token_to_reset_password_msisdn(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password/msisdn/requestToken",
                None,
                Some(json!({
                    "client_secret": "secret",
                    "country": "GB",
                    "phone_number": "7470674927",
                    "send_attempt": 1,
                })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&reset), "M_THREEPID_MEDIUM_NOT_SUPPORTED");
    }

    // -- password / deactivation / UIAA gates ------------------------------

    #[tokio::test]
    async fn password_change_logs_out_other_devices_but_keeps_the_caller() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok1").await;
        seed_device(&ctx, USER, "D2", Some("tok2")).await;
        let user = OwnedUserId::try_from(USER).unwrap();

        let lookup = auth_repo::get_user_by_access_token(&ctx.database, "tok1")
            .await
            .unwrap()
            .unwrap();
        apply_password_change(&ctx, &lookup, "pbkdf2-sha256$stored", true)
            .await
            .unwrap();

        assert_eq!(
            accounts::get_user_password_hash(&ctx.database, USER)
                .await
                .unwrap()
                .as_deref(),
            Some("pbkdf2-sha256$stored")
        );
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "tok1")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "tok2")
                .await
                .unwrap()
                .is_none()
        );
        let rows = devices::get_devices_by_user(&ctx.database, &user)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "only the caller's device survives");
        assert_eq!(rows[0].device_id, "D1");
    }

    #[tokio::test]
    async fn password_change_without_logout_devices_keeps_everything() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok1").await;
        let lookup = auth_repo::get_user_by_access_token(&ctx.database, "tok1")
            .await
            .unwrap()
            .unwrap();
        apply_password_change(&ctx, &lookup, "pbkdf2-sha256$stored", false)
            .await
            .unwrap();
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "tok1")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn deactivation_clears_account_state_and_queues_room_parting() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        apply_threepid_add(&ctx, USER, "email", "alice@example.org", 5)
            .await
            .unwrap();
        account_data::add_account_data_for_user(&ctx.database, USER, "m.direct", &json!({}))
            .await
            .unwrap();

        let supported = apply_account_deactivation(&ctx, USER, true, None)
            .await
            .unwrap();
        // Synapse's `identity_server_supports_unbinding` is an AND over the
        // *bound* 3pids: with none bound it stays `True` and the response says
        // "success" even though no identity server was contacted.
        assert!(
            supported,
            "no bound 3pids: the unbind AND is vacuously true"
        );

        assert!(
            accounts::get_user_deactivated_status(&ctx.database, USER)
                .await
                .unwrap()
        );
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "tok")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            accounts::user_get_threepids(&ctx.database, USER)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            accounts::get_user_pending_deactivation(&ctx.database)
                .await
                .unwrap()
                .is_some()
        );
        assert!(accounts::is_user_erased(&ctx.database, USER).await.unwrap());
        assert!(
            account_data::get_global_account_data_for_user(&ctx.database, USER)
                .await
                .unwrap()
                .is_empty()
        );
    }

    const NOTICES: &str = "@notices:example.org";

    /// A context with server notices enabled and the notice author registered.
    async fn notices_ctx() -> Ctx {
        let mut ctx = test_ctx(test_db().await, true).await;
        accounts::register_user(&ctx.database, NOTICES, None, true, false, None, None, false)
            .await
            .unwrap();
        ctx.config.server_notices.mxid = Some(NOTICES.try_into().unwrap());
        ctx
    }

    #[tokio::test]
    async fn server_notice_creates_a_locked_room_and_invites_the_account() {
        let ctx = notices_ctx().await;
        seed_user(&ctx, USER, "D1", "tok").await;

        send_server_notice(&ctx, USER, "hello").await.unwrap();

        let invited = rooms::get_invited_rooms_for_local_user(&ctx.database, USER)
            .await
            .unwrap();
        assert_eq!(invited.len(), 1);
        let room = &invited[0];
        let membership =
            rooms::get_local_current_membership_for_user_in_room(&ctx.database, NOTICES, room)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(membership.1, "join", "the notice author owns the room");

        let acl = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            room,
            "m.room.server_acl",
            "",
        )
        .await
        .unwrap();
        assert!(acl.is_some(), "notice rooms carry a server ACL");
        let power = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            room,
            "m.room.power_levels",
            "",
        )
        .await
        .unwrap()
        .expect("power levels");
        let stored = shitpost_data::repo::events::get_event(&ctx.database, power.as_str())
            .await
            .unwrap()
            .unwrap();
        let content = shitpost_data::repo::events::get_event_json(&ctx.database, power.as_str())
            .await
            .unwrap()
            .unwrap();
        let content: Value = serde_json::from_str(&content).unwrap();
        assert_eq!(content["content"]["users_default"], json!(-10));
        assert_eq!(stored.event.sender(), NOTICES);

        let recent =
            shitpost_data::repo::events::get_recent_event_jsons_for_room(&ctx.database, room, 10)
                .await
                .unwrap();
        assert!(recent.iter().any(|json| json.contains("hello")));
        let tags = account_data::get_tags_for_room(&ctx.database, USER, room)
            .await
            .unwrap();
        assert!(tags.contains_key("m.server_notice"));
    }

    #[tokio::test]
    async fn deactivation_writes_a_notice_invite() {
        let ctx = notices_ctx().await;
        seed_user(&ctx, USER, "D1", "tok").await;

        apply_account_deactivation(&ctx, USER, true, None)
            .await
            .unwrap();

        let invited = rooms::get_invited_rooms_for_local_user(&ctx.database, USER)
            .await
            .unwrap();
        assert_eq!(invited.len(), 1);
        let recent = shitpost_data::repo::events::get_recent_event_jsons_for_room(
            &ctx.database,
            &invited[0],
            10,
        )
        .await
        .unwrap();
        assert!(
            recent.iter().any(|json| json.contains("deactivated")),
            "the account is told why"
        );
    }

    #[tokio::test]
    async fn rejecting_a_notice_invite_is_refused() {
        let ctx = notices_ctx().await;
        seed_user(&ctx, USER, "D1", "tok").await;
        send_server_notice(&ctx, USER, "hello").await.unwrap();
        let room = rooms::get_invited_rooms_for_local_user(&ctx.database, USER)
            .await
            .unwrap()
            .remove(0);

        let error = crate::room_membership::leave_room(
            &ctx,
            request(
                http::Method::POST,
                &format!("/_matrix/client/v3/rooms/{room}/leave"),
                Some("tok"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        let body = match &error.0.body {
            ErrorBody::Json(body) => body.clone(),
            _ => json!({}),
        };
        assert_eq!(body["errcode"], json!("M_CANNOT_LEAVE_SERVER_NOTICE_ROOM"));
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn expiry_notice_is_sent_once_and_marks_the_row() {
        let ctx = notices_ctx().await;
        seed_user(&ctx, USER, "D1", "tok").await;
        accounts::set_account_validity_for_user(&ctx.database, USER, 5, false)
            .await
            .unwrap();

        assert_eq!(background::send_expiry_notices(&ctx).await.unwrap(), 1);
        assert_eq!(background::send_expiry_notices(&ctx).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn uiaa_wrapped_operations_ask_for_reauth_first() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;

        for (op, uri, method, body) in [
            (
                "deleteDevice",
                "/_matrix/client/v3/devices/D1",
                http::Method::DELETE,
                json!({}),
            ),
            (
                "deleteDevices",
                "/_matrix/client/v3/delete_devices",
                http::Method::POST,
                json!({"devices": ["D1"]}),
            ),
            (
                "changePassword",
                "/_matrix/client/v3/account/password",
                http::Method::POST,
                json!({"new_password": "p"}),
            ),
            (
                "deactivateAccount",
                "/_matrix/client/v3/account/deactivate",
                http::Method::POST,
                json!({}),
            ),
            (
                "add3PID",
                "/_matrix/client/v3/account/3pid/add",
                http::Method::POST,
                json!({"client_secret": "secret", "sid": "sid"}),
            ),
        ] {
            let response = match op {
                "deleteDevice" => {
                    delete_device(&ctx, request(method, uri, Some("tok"), Some(body)))
                        .await
                        .unwrap_err()
                }
                "deleteDevices" => {
                    delete_devices(&ctx, request(method, uri, Some("tok"), Some(body)))
                        .await
                        .unwrap_err()
                }
                "changePassword" => {
                    change_password(&ctx, request(method, uri, Some("tok"), Some(body)))
                        .await
                        .unwrap_err()
                }
                "deactivateAccount" => {
                    deactivate_account(&ctx, request(method, uri, Some("tok"), Some(body)))
                        .await
                        .unwrap_err()
                }
                _ => add_3pid(&ctx, request(method, uri, Some("tok"), Some(body)))
                    .await
                    .unwrap_err(),
            };
            assert_uiaa_info(&response);
        }
    }

    #[tokio::test]
    async fn delete_device_completes_ui_auth_with_a_password_stage() {
        let ctx = test_ctx(test_db().await, true).await;
        // A password the `m.login.password` reauth stage can verify.
        let password = "correct horse battery staple";
        let hash = crate::auth::login::hash_password(&ctx.database, password)
            .await
            .unwrap();
        accounts::register_user(
            &ctx.database,
            USER,
            Some(&hash),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        seed_device(&ctx, USER, "D1", Some("tok")).await;

        // Round one: no `auth` -> the UiaaInfo 401 and a session.
        let error = delete_device(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap_err();
        let session = assert_uiaa_info(&error);

        // Round two: the password stage completes the single-stage flow.
        let response = delete_device(
            &ctx,
            request(
                http::Method::DELETE,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                Some(json!({
                    "auth": {
                        "type": "m.login.password",
                        "identifier": {"type": "m.id.user", "user": USER},
                        "password": password,
                        "session": session,
                    }
                })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let user = OwnedUserId::try_from(USER).unwrap();
        assert!(
            devices::get_devices_by_user(&ctx.database, &user)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn change_password_without_a_token_is_the_email_reset_seam() {
        let ctx = test_ctx(test_db().await, true).await;
        let err = change_password(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password",
                None,
                Some(json!({"new_password": "p"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0.status_code, StatusCode::BAD_REQUEST);
    }

    /// One stored event with its current-state / extremity rows, the way the
    /// persist path leaves them, so a later leave builds on real state.
    async fn seed_event(
        ctx: &Ctx,
        room_id: &str,
        event_id: &str,
        sender: &str,
        event_type: &str,
        state_key: &str,
        content: Value,
    ) {
        static STREAM: AtomicI64 = AtomicI64::new(10_000);
        let stream = STREAM.fetch_add(1, Ordering::Relaxed);
        let json = json!({
            "event_id": event_id,
            "room_id": room_id,
            "sender": sender,
            "type": event_type,
            "state_key": state_key,
            "origin_server_ts": 1000,
            "depth": stream,
            "prev_events": [],
            "auth_events": [],
            "content": content,
        })
        .to_string()
        .replace('\'', "''");
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, \
                 depth, origin_server_ts, received_ts, sender, stream_ordering, state_key) \
                 VALUES ({stream}, '{event_id}', '{event_type}', '{room_id}', 0, {stream}, \
                 1000, 1000, '{sender}', {stream}, '{state_key}')"
            ))
            .await
            .expect("events row");
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json, \
                 format_version) VALUES ('{event_id}', '{room_id}', '{{}}', '{json}', 2)"
            ))
            .await
            .expect("event_json row");
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key, \
                 membership, event_stream_ordering) VALUES ('{event_id}', '{room_id}', \
                 '{event_type}', '{state_key}', NULL, {stream})"
            ))
            .await
            .expect("current_state row");
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_forward_extremities (event_id, room_id) \
                 VALUES ('{event_id}', '{room_id}')"
            ))
            .await
            .expect("extremity row");
    }

    /// A real local room (create / power levels / join rules plus the user's
    /// member event) so the leave goes through the membership pipeline.
    async fn seed_room(ctx: &Ctx, room_id: &str, user_id: &str, membership: &str) -> String {
        let slug: String = room_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        rooms::store_room(&ctx.database, room_id, OTHER, false, "10")
            .await
            .unwrap();
        let create = format!("$create-{slug}");
        seed_event(
            ctx,
            room_id,
            &create,
            OTHER,
            "m.room.create",
            "",
            json!({"creator": OTHER, "room_version": "10"}),
        )
        .await;
        seed_event(
            ctx,
            room_id,
            &format!("$power-{slug}"),
            OTHER,
            "m.room.power_levels",
            "",
            json!({"users_default": 0, "invite": 0}),
        )
        .await;
        seed_event(
            ctx,
            room_id,
            &format!("$joinrules-{slug}"),
            OTHER,
            "m.room.join_rules",
            "",
            json!({"join_rule": "private"}),
        )
        .await;
        let member = format!("${membership}-{slug}");
        seed_event(
            ctx,
            room_id,
            &member,
            user_id,
            "m.room.member",
            user_id,
            json!({"membership": membership}),
        )
        .await;
        seed_membership(ctx, room_id, user_id, &member, membership).await;
        // One state group per seeded event over the same full state, so the
        // leave's DAG build resolves the state the room already has.
        let power = format!("$power-{slug}");
        let joinrules = format!("$joinrules-{slug}");
        let full: shitpost_core::types::StateMap<ruma::OwnedEventId> = [
            ("m.room.create".to_owned(), String::new(), create.clone()),
            (
                "m.room.power_levels".to_owned(),
                String::new(),
                power.clone(),
            ),
            (
                "m.room.join_rules".to_owned(),
                String::new(),
                joinrules.clone(),
            ),
            (
                "m.room.member".to_owned(),
                user_id.to_owned(),
                member.clone(),
            ),
        ]
        .into_iter()
        .map(|(event_type, state_key, event_id)| {
            (
                (event_type, state_key),
                event_id.parse().expect("valid event id"),
            )
        })
        .collect();
        let txn = ctx.database.begin().await.unwrap();
        for event_id in [&create, &power, &joinrules, &member] {
            shitpost_data::repo::state::store_state_group(
                &txn,
                event_id,
                room_id,
                None,
                None,
                Some(full.clone()),
            )
            .await
            .unwrap();
        }
        txn.commit().await.unwrap();
        member
    }

    /// One `local_current_membership` row, the way the persist path writes it.
    async fn seed_membership(
        ctx: &Ctx,
        room_id: &str,
        user_id: &str,
        event_id: &str,
        membership: &str,
    ) {
        let txn = ctx.database.begin().await.unwrap();
        rooms::upsert_local_current_membership(
            &txn,
            room_id,
            user_id,
            event_id,
            membership,
            Some(1),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn change_password_follows_the_capability_switch() {
        let ctx = test_ctx(test_db().await, true).await;
        let hash = crate::auth::login::hash_password(&ctx.database, "old")
            .await
            .unwrap();
        accounts::register_user(
            &ctx.database,
            USER,
            Some(&hash),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        seed_device(&ctx, USER, "D1", Some("tok1")).await;

        let mut ctx = ctx;
        for (login, localdb) in [(false, true), (true, false), (false, false)] {
            ctx.config.auth.password_enabled_for_login = login;
            ctx.config.auth.password_localdb_enabled = localdb;
            let error = change_password(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/account/password",
                    Some("tok1"),
                    Some(json!({ "new_password": "new" })),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
            assert_eq!(
                message(&error),
                "Password change is disabled on this server"
            );
        }
    }

    #[tokio::test]
    async fn change_password_uiaa_strips_plaintext_and_honours_staged_params() {
        let ctx = test_ctx(test_db().await, true).await;
        let old_password = "correct horse battery staple";
        let hash = crate::auth::login::hash_password(&ctx.database, old_password)
            .await
            .unwrap();
        accounts::register_user(
            &ctx.database,
            USER,
            Some(&hash),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        seed_device(&ctx, USER, "D1", Some("tok1")).await;
        seed_device(&ctx, USER, "D2", Some("tok2")).await;

        // Round one: the new password and an explicit `logout_devices: false`,
        // no `auth` yet. The response is the UiaaInfo 401.
        let error = change_password(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password",
                Some("tok1"),
                Some(json!({
                    "new_password": "brand new password",
                    "logout_devices": false,
                })),
            ),
        )
        .await
        .unwrap_err();
        let session = assert_uiaa_info(&error);

        // The plaintext password must not have been stored in the UIAA
        // session; `logout_devices` must have been (it is a session param).
        let stored = auth_repo::get_ui_auth_session(&ctx.database, &session)
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.clientdict.get("new_password").is_none(),
            "plaintext new_password must not reach ui_auth_sessions.clientdict: {}",
            stored.clientdict
        );
        assert_eq!(
            stored.clientdict.get("logout_devices"),
            Some(&json!(false)),
            "session params keep logout_devices"
        );
        let stashed = auth_repo::get_ui_auth_session_data_key(
            &ctx.database,
            &session,
            crate::auth::uia::SESSION_KEY_PASSWORD_HASH,
        )
        .await
        .unwrap()
        .expect("the submitted password hash is stashed on the session");

        // Round two completes UIAA with NO `new_password` and NO
        // `logout_devices`: the stashed hash is used and the staged
        // `logout_devices: false` is honoured.
        let response = change_password(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password",
                Some("tok1"),
                Some(json!({
                    "auth": {
                        "type": "m.login.password",
                        "identifier": {"type": "m.id.user", "user": USER},
                        "password": old_password,
                        "session": session,
                    }
                })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let stored_hash = accounts::get_user_password_hash(&ctx.database, USER)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Value::String(stored_hash),
            stashed,
            "the stashed hash is the one that was set"
        );
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "tok2")
                .await
                .unwrap()
                .is_some(),
            "logout_devices=false staged on round one keeps other sessions"
        );
    }

    #[tokio::test]
    async fn get_account_data_serves_push_rules_as_the_formatted_document() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        let response = get_account_data(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/user/@alice:example.org/account_data/m.push_rules",
                Some("tok"),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        // Synapse's shape: the ruleset wrapped in `global`.
        let global = body
            .get("global")
            .and_then(Value::as_object)
            .expect("m.push_rules account data is {\"global\": ...}");
        for kind in ["override", "content", "room", "sender", "underride"] {
            assert!(
                global.get(kind).and_then(Value::as_array).is_some(),
                "global carries the {kind} list"
            );
        }
        // The base rules are present even for a user with no custom rules.
        assert!(
            !global["underride"].as_array().unwrap().is_empty(),
            "base underride rules are in the document"
        );
    }

    #[tokio::test]
    async fn deactivation_rejects_pending_invites_and_knocks() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        seed_room(&ctx, "!invite:example.org", USER, "invite").await;
        seed_room(&ctx, "!knock:example.org", USER, "knock").await;
        seed_room(&ctx, "!joined:example.org", USER, "join").await;

        apply_account_deactivation(&ctx, USER, false, None)
            .await
            .unwrap();

        assert!(
            rooms::get_invited_rooms_for_local_user(&ctx.database, USER)
                .await
                .unwrap()
                .is_empty(),
            "the inviter's invited list no longer carries the deactivated user"
        );
        assert!(
            rooms::get_knocked_at_rooms_for_local_user(&ctx.database, USER)
                .await
                .unwrap()
                .is_empty(),
            "the knocker's knock list no longer carries the deactivated user"
        );
        // The rejects are real leave events in current state, not the old
        // `$sh-leave` placeholders.
        for room in ["!invite:example.org", "!knock:example.org"] {
            let member = shitpost_data::repo::state::get_current_state_event_id(
                &ctx.database,
                room,
                "m.room.member",
                USER,
            )
            .await
            .unwrap()
            .expect("member state");
            assert!(
                !member.as_str().starts_with("$sh-leave"),
                "real event id expected, got {member}"
            );
            let stored =
                shitpost_data::repo::events::get_event_json(&ctx.database, member.as_str())
                    .await
                    .unwrap()
                    .expect("stored leave");
            let stored: Value = serde_json::from_str(&stored).unwrap();
            assert_eq!(stored["content"]["membership"], "leave");
        }
        // Joined rooms are the background parter's share (Synapse's split).
        assert_eq!(
            rooms::get_rooms_for_user(&ctx.database, USER)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn user_parter_parts_queued_users_and_clears_the_queue() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        seed_room(&ctx, "!a:example.org", USER, "join").await;
        seed_room(&ctx, "!b:example.org", USER, "invite").await;
        accounts::add_user_pending_deactivation(&ctx.database, USER)
            .await
            .unwrap();

        let parted = background::drain_pending_deactivations(&ctx, "test-instance")
            .await
            .unwrap();
        assert_eq!(parted, 1);
        assert!(
            rooms::get_rooms_for_user(&ctx.database, USER)
                .await
                .unwrap()
                .is_empty(),
            "the deactivated user has left every room"
        );
        assert!(
            rooms::get_invited_rooms_for_local_user(&ctx.database, USER)
                .await
                .unwrap()
                .is_empty()
        );
        // The parting wrote real leave events.
        for room in ["!a:example.org", "!b:example.org"] {
            let member = shitpost_data::repo::state::get_current_state_event_id(
                &ctx.database,
                room,
                "m.room.member",
                USER,
            )
            .await
            .unwrap()
            .expect("member state");
            let stored =
                shitpost_data::repo::events::get_event_json(&ctx.database, member.as_str())
                    .await
                    .unwrap()
                    .expect("stored leave");
            let stored: Value = serde_json::from_str(&stored).unwrap();
            assert_eq!(stored["content"]["membership"], "leave");
        }
        assert!(
            accounts::get_user_pending_deactivation(&ctx.database)
                .await
                .unwrap()
                .is_none(),
            "the queue row is deleted only after the parting"
        );
    }

    #[tokio::test]
    async fn update_device_pokes_the_device_list_stream() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        rooms::store_room(&ctx.database, "!r:example.org", OTHER, false, "10")
            .await
            .unwrap();
        seed_membership(&ctx, "!r:example.org", USER, "$join", "join").await;

        let response = update_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/devices/D1",
                Some("tok"),
                Some(json!({"display_name": "laptop"})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let changed = devices::get_all_devices_changed(&ctx.database, 0, i64::MAX)
            .await
            .unwrap();
        assert!(
            changed
                .iter()
                .any(|(user, device, _)| user.as_str() == USER && device.as_str() == "D1"),
            "renaming a device notifies room-mates via the device-list stream: {changed:?}"
        );
        // And the room-local marker /sync reads for shared rooms.
        let in_room = devices::get_device_list_changes_in_room(&ctx.database, "!r:example.org", 0)
            .await
            .unwrap();
        assert!(
            in_room.iter().any(|(user, _device)| user.as_str() == USER),
            "the room the user shares with room-mates carries the change: {in_room:?}"
        );
    }

    /// One identity-server double: records request paths and answers a fixed
    /// status (200 = unbind supported, 400 = not supported).
    async fn spawn_identity(
        status: u16,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = axum::Router::new().fallback(move |request: http::Request<axum::body::Body>| {
            let recorded = recorded.clone();
            async move {
                recorded
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(request.uri().to_string());
                http::Response::builder()
                    .status(status)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from("{}"))
                    .unwrap()
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::task::yield_now().await;
        (format!("http://127.0.0.1:{port}"), seen)
    }

    #[tokio::test]
    async fn deactivation_unbinds_only_the_supplied_id_server() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        apply_threepid_add(&ctx, USER, "email", "alice@example.org", 5)
            .await
            .unwrap();
        apply_threepid_add(&ctx, USER, "email", "other@example.org", 5)
            .await
            .unwrap();
        let (asked, asked_seen) = spawn_identity(200).await;
        let (untouched, untouched_seen) = spawn_identity(200).await;
        accounts::add_user_bound_threepid(
            &ctx.database,
            USER,
            "email",
            "alice@example.org",
            &asked,
        )
        .await
        .unwrap();
        accounts::add_user_bound_threepid(
            &ctx.database,
            USER,
            "email",
            "other@example.org",
            &untouched,
        )
        .await
        .unwrap();

        let supported = apply_account_deactivation(&ctx, USER, false, Some(&asked))
            .await
            .unwrap();
        assert!(supported, "the supplied server supports unbinding");
        let asked = asked_seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(asked.len(), 2, "every bound 3pid is unbound: {asked:?}");
        assert!(
            asked
                .iter()
                .all(|uri| uri == "/_matrix/identity/v2/3pid/unbind"),
            "{asked:?}"
        );
        assert!(
            untouched_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "the configured-but-unsupplied server is not asked"
        );
        let bound = accounts::user_get_bound_threepids(&ctx.database, USER)
            .await
            .unwrap();
        assert_eq!(
            bound,
            vec![("email".to_owned(), "other@example.org".to_owned())]
        );
    }

    #[tokio::test]
    async fn deactivation_from_a_server_without_unbind_reports_no_support() {
        let ctx = test_ctx(test_db().await, true).await;
        seed_user(&ctx, USER, "D1", "tok").await;
        apply_threepid_add(&ctx, USER, "email", "alice@example.org", 5)
            .await
            .unwrap();
        let (server, _seen) = spawn_identity(400).await;
        accounts::add_user_bound_threepid(
            &ctx.database,
            USER,
            "email",
            "alice@example.org",
            &server,
        )
        .await
        .unwrap();

        let supported = apply_account_deactivation(&ctx, USER, false, Some(&server))
            .await
            .unwrap();
        assert!(!supported, "a 400 from the identity server is no-support");
        assert!(matches!(
            unbind_result(supported),
            r_account::ThirdPartyIdRemovalStatus::NoSupport
        ));
        assert_eq!(
            accounts::user_get_bound_threepids(&ctx.database, USER)
                .await
                .unwrap()
                .len(),
            1,
            "the bind row survives a refused remote unbind"
        );
    }

    /// A context that can deliver email and SMS (the reset stages only need
    /// the channels to be enabled; no send happens here).
    async fn reset_ctx() -> Ctx {
        let mut ctx = test_ctx(test_db().await, true).await;
        ctx.config.threepid.email_gateway_url = Some("http://127.0.0.1:1/gw".to_owned());
        ctx.config.threepid.sms_gateway_url = Some("http://127.0.0.1:1/gw".to_owned());
        ctx
    }

    /// A validated email validation session for `address`, the state
    /// `/account/password/email/requestToken` + validation leaves behind.
    async fn seed_validated_session(ctx: &Ctx, medium: &str, address: &str, sid: &str) {
        let now = now_ms();
        accounts::start_or_continue_validation_session(
            &ctx.database,
            medium,
            address,
            sid,
            "secret",
            1,
            None,
            "token",
            now + 600_000,
        )
        .await
        .unwrap();
        accounts::validate_threepid_session(&ctx.database, sid, "secret", "token", now)
            .await
            .unwrap();
    }

    fn reset_auth(session: &str, sid: &str) -> Value {
        json!({
            "type": "m.login.email.identity",
            "threepid_creds": {
                "sid": sid,
                "client_secret": "secret",
                "session": session,
            },
            "session": session,
        })
    }

    #[tokio::test]
    async fn tokenless_password_reset_offers_the_enabled_stages_and_resets() {
        let ctx = reset_ctx().await;
        let old = "correct horse battery staple";
        let hash = crate::auth::login::hash_password(&ctx.database, old)
            .await
            .unwrap();
        accounts::register_user(
            &ctx.database,
            USER,
            Some(&hash),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        seed_device(&ctx, USER, "D1", Some("tok1")).await;
        seed_device(&ctx, USER, "D2", Some("tok2")).await;
        apply_threepid_add(&ctx, USER, "email", "alice@example.org", 5)
            .await
            .unwrap();
        seed_validated_session(&ctx, "email", "alice@example.org", "sid").await;

        // Round one, no token and no auth: the UiaaInfo offers both enabled
        // stages and a session.
        let error = change_password(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password",
                None,
                Some(json!({"new_password": "brand new password"})),
            ),
        )
        .await
        .unwrap_err();
        let session = assert_uiaa_info(&error);
        let body = match &error.0.body {
            ErrorBody::Json(value) => value.clone(),
            other => panic!("not JSON: {other:?}"),
        };
        let offered: Vec<Vec<String>> = body["flows"]
            .as_array()
            .expect("flows array")
            .iter()
            .map(|flow| {
                flow["stages"]
                    .as_array()
                    .expect("stages array")
                    .iter()
                    .map(|stage| stage.as_str().unwrap().to_owned())
                    .collect()
            })
            .collect();
        assert!(
            offered.contains(&vec!["m.login.email.identity".to_owned()]),
            "email is offered: {offered:?}"
        );
        assert!(
            offered.contains(&vec!["m.login.msisdn".to_owned()]),
            "msisdn is offered: {offered:?}"
        );

        // Round two: the validated address names the account and the stage
        // completes; the reset applies to it and logs the other devices out.
        let mut auth = reset_auth(&session, "sid");
        auth["session"] = json!(session);
        let response = change_password(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password",
                None,
                Some(json!({"new_password": "brand new password", "auth": auth})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let stored = accounts::get_user_password_hash(&ctx.database, USER)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(stored, hash);
        assert!(
            crate::auth::login::verify_password("brand new password", &stored),
            "the reset password verifies"
        );
        assert!(
            auth_repo::get_user_by_access_token(&ctx.database, "tok1")
                .await
                .unwrap()
                .is_none(),
            "a tokenless reset logs every device out"
        );
    }

    #[tokio::test]
    async fn tokenless_reset_of_an_unknown_address_is_threepid_not_found() {
        let ctx = reset_ctx().await;
        seed_validated_session(&ctx, "email", "nobody@example.org", "sid").await;

        let error = change_password(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/account/password",
                None,
                Some(json!({
                    "new_password": "p",
                    "auth": reset_auth("", "sid"),
                })),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&error), "M_THREEPID_NOT_FOUND");
    }
}
