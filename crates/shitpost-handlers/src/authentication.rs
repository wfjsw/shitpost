//! `authentication` service group. One function per operationId.
//!
//! Synapse's cut: `rest/client/login.py`, `rest/client/register.py`,
//! `rest/client/logout.py`, `rest/client/login_token_request.py`,
//! `rest/client/openid.py`, `rest/client/auth_metadata.py` on top of
//! `handlers/auth.py`, `handlers/login.py`, `handlers/register.py`. The shared
//! credential machinery those servlets cut against lives in [`crate::auth`].
//!
//! Every function is `(Ctx, request) -> Response`: the request is parsed with
//! ruma, the work goes through `shitpost-data` free functions (and
//! `shitpost-ephemeral` for rate limits), and the response is built back
//! through ruma. Nothing here keeps state across calls.

use std::time::Duration;

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use ruma::api::IncomingRequestExt;
use ruma::api::client::account::{
    check_registration_token_validity, get_username_availability, register, request_openid_token,
    request_registration_token_via_email, request_registration_token_via_msisdn,
};
use ruma::api::client::discovery::get_authorization_server_metadata;
use ruma::api::client::session::{
    get_login_token, get_login_types, login as login_api, logout, logout_all, refresh_token,
    sso_login, sso_login_with_provider,
};
use ruma::api::{OutgoingResponseExt, error::ErrorKind};
use ruma::authentication::TokenType;
use serde_json::Value as JsonValue;
use shitpost_core::{ApiError, Permission, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::TransactionTrait;
use shitpost_ephemeral::RateLimit;
use shitpost_http::error_response;

use crate::Ctx;
use crate::account;
use crate::auth::{login as credentials, uia};
use crate::threepid::{self, Purpose, ValidationRequest};

/// Synapse `MAX_USERID_LENGTH` (`types/__init__.py`).
const MAX_USERID_LENGTH: usize = 255;

/// Synapse `rc_login.account` (`config/ratelimiting.py:135-139`): five
/// sessions in a burst, refilling at one every ~333s. "It is reasonable to
/// login with a bunch of devices at once" — the generic `RatelimitSettings`
/// fallback of 0.17/3 does NOT apply to this key.
const RC_LOGIN_ACCOUNT: RateLimit = RateLimit {
    burst_count: 5,
    rate_hz: 0.003,
};

/// Synapse `rc_login.failed_attempts` — the failed-login bucket. This key
/// takes the generic `RatelimitSettings` fallback (`config/ratelimiting.py:57`):
/// three attempts, refilling at 0.17/s.
const RC_LOGIN_FAILED: RateLimit = RateLimit {
    burst_count: 3,
    rate_hz: 0.17,
};

/// The `/refresh` bucket: ten rotations in a burst, refilling at one every
/// two seconds. A device that rotates normally never notices; a runaway loop
/// is stopped before it can mint pairs without bound.
const RC_REFRESH: RateLimit = RateLimit {
    burst_count: 10,
    rate_hz: 0.5,
};

/// Synapse `login_via_existing_token_timeout` default (`config/auth.py`).
const LOGIN_TOKEN_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Query key that carries a UIAA session through the SSO redirect so the
/// callback can mark the matching stage complete.
const UIA_SESSION_QUERY: &str = "org.shitpost.uia_session";

/// Synapse `IdTokenServlet.EXPIRES_MS`.
const OPEN_ID_TOKEN_EXPIRES: Duration = Duration::from_secs(3600);

/// `400 M_UNKNOWN` — Synapse's plain `SynapseError(400, message)`, which is
/// what every "this server does not do that" seam raises. The spec has no
/// dedicated errcode for it and Synapse defaults to `M_UNKNOWN`.
fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, ErrorKind::Unknown, message)
}

// ---------------------------------------------------------------------------
// Parse / respond plumbing
// ---------------------------------------------------------------------------

/// Rebuild a ruma request from the raw HTTP request. Path arguments are the
/// percent-decoded values of the route's `{param}` components, in order —
/// the generated route table matched the path, so anything here is the right
/// shape or the client is not talking to this route at all.
fn parse<R: ruma::api::IncomingRequest>(
    request: HttpRequest<Bytes>,
    path_args: &[&str],
) -> Result<R> {
    let (parts, body) = request.into_parts();
    R::try_from_http_request(http::Request::from_parts(parts, body.as_ref()), path_args)
        .map_err(Into::into)
}

/// Serialise a ruma response into the HTTP edge's body type.
fn respond<R: ruma::api::OutgoingResponse>(response: R) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// The body as a JSON object, for the paths where Synapse reads the raw dict
/// (UIAA's `clientdict`, the login submission). An empty body is `{}`.
fn body_json(request: &HttpRequest<Bytes>) -> Result<JsonValue> {
    let body = request.body().as_ref();
    if body.is_empty() {
        return Ok(JsonValue::Object(serde_json::Map::new()));
    }
    Ok(serde_json::from_slice(body)?)
}

/// One `{param}` of a route, percent-decoded, taken from the request path.
///
/// `prefix` is the literal path text the parameter follows; the value runs to
/// the next `/` (or the end). Both operations that carry a path parameter
/// (`redirectToIdP`, `requestOpenIdToken`) use this.
fn path_arg(path: &str, prefix: &str) -> Result<String> {
    let Some(start) = path.find(prefix) else {
        return Err(ApiError::invalid_param(format!(
            "path does not contain {prefix}"
        )));
    };
    let rest = &path[start + prefix.len()..];
    let value = rest.split('/').next().unwrap_or_default();
    if value.is_empty() {
        return Err(ApiError::missing_param("missing path parameter"));
    }
    Ok(percent_decode(value))
}

/// Percent-decode a path component (`+` is a literal plus in a path).
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi as u8) << 4) | (lo as u8));
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| value.to_owned())
}

/// Consume one unit of a Redis leaky bucket.
///
/// Synapse raises `429 M_LIMIT_EXCEEDED` with `retry_after_ms`. Without Redis
/// the limit is not enforced — the bucket is hardening, not correctness, and
/// failing every login because the cache tier is down would be the wrong
/// failure mode (the store is explicitly allowed to be absent; `Temp`'s docs
/// put the decision on the caller).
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

/// Peek at a bucket without consuming (Synapse `update=False`).
async fn rate_limit_peek(ctx: &Ctx, key: &str, limit: RateLimit) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(key, limit, 0, false)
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

/// Record a failed login attempt against the account (Synapse
/// `can_do_action` — charges the bucket without raising).
async fn record_failure(ctx: &Ctx, key: &str, limit: RateLimit) {
    if !ctx.temp.is_available() {
        return;
    }
    let _ = ctx.temp.rate_limit(key, limit, 1, true).await;
}

/// True when the 401 body is a `UiaaInfo` carrying a failed stage's
/// `errcode`/`error` merge — Synapse's `LoginError` from a stage checker, the
/// only failure the UIAA failed-attempt bucket charges. A bare incomplete
/// 401 (no stage presented yet) has no `errcode`.
fn uia_error_has_errcode(error: &ApiError) -> bool {
    match &error.0.body {
        ruma::api::error::ErrorBody::Json(value) => value.get("errcode").is_some(),
        ruma::api::error::ErrorBody::Standard(_) | ruma::api::error::ErrorBody::NotJson { .. } => {
            true
        }
    }
}

/// Synapse `_failed_login_attempts_ratelimiter` key for a login submission
/// (`handlers/auth.py:1215-1255`): the qualified MXID lowercased for a user
/// identifier, `(medium, address)` for a 3pid identifier (so a 3pid cannot
/// bypass the per-user bucket), and `None` when the submission carries no
/// usable identifier — nothing to charge.
fn login_failure_key(submission: &JsonValue, server_name: &ruma::ServerName) -> Option<String> {
    let identifier = submission.get("identifier");
    let (id_type, user, medium, address) = match identifier {
        Some(JsonValue::Object(map)) => (
            map.get("type").and_then(JsonValue::as_str).unwrap_or(""),
            map.get("user")
                .or_else(|| map.get("user_id"))
                .and_then(JsonValue::as_str),
            map.get("medium").and_then(JsonValue::as_str),
            map.get("address").and_then(JsonValue::as_str),
        ),
        _ => (
            "m.id.user",
            submission.get("user").and_then(JsonValue::as_str),
            submission.get("medium").and_then(JsonValue::as_str),
            submission.get("address").and_then(JsonValue::as_str),
        ),
    };
    match id_type {
        "m.id.user" | "" => {
            let user = user?;
            Some(format!(
                "login_failed:{}",
                credentials::qualify_user_id(user, server_name).to_lowercase()
            ))
        }
        "m.id.thirdparty" | "m.id.email" | "m.id.phone" => {
            let (medium, address) = match id_type {
                "m.id.email" => (Some("email"), address.or(user)),
                "m.id.phone" => (Some("msisdn"), address.or(user)),
                _ => (medium, address),
            };
            let (medium, address) = match (medium, address) {
                (Some(medium), Some(address)) => (medium, address),
                _ => return None,
            };
            let address = if medium == "email" {
                credentials::canonicalise_email(address).ok()?
            } else {
                address.to_owned()
            };
            // One bucket per 3pid, not per user — Synapse keys on the pair.
            Some(format!("login_failed:{medium}:{address}"))
        }
        _ => None,
    }
}

/// True when `error` is Synapse's `LoginError` (`403 M_FORBIDDEN`,
/// "Invalid username or password") — the only failure that charges the
/// failed-login bucket. A `Bad parameter` rejection is a `SynapseError` and
/// does not.
fn is_invalid_credentials(error: &ApiError) -> bool {
    matches!(
        &error.0.body,
        ruma::api::error::ErrorBody::Standard(standard)
            if standard.message == credentials::INVALID_CREDENTIALS
    )
}

// ---------------------------------------------------------------------------
// getAuthMetadata
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/auth_metadata` — getAuthMetadata
///
/// Synapse: synapse/rest/client/auth_metadata.py. The servlet only registers
/// when an OAuth issuer is configured and answers with that issuer's RFC 8414
/// metadata; with no issuer the servlet's graceful fallback is `404
/// M_UNRECOGNIZED`. The document is fetched per request — a process-local
/// discovery cache is forbidden by the stateless contract.
pub async fn get_auth_metadata(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _request = parse::<get_authorization_server_metadata::v1::Request>(request, &[])?;
    let document = crate::idp::oidc::metadata_document(ctx).await?;
    let body = serde_json::to_vec(&document)
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    http::Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

fn registration_hash(token: &str) -> String {
    shitpost_cluster::token::hash(token)
}

fn registration_value(uses_allowed: Option<i64>, expiry: Option<i64>) -> JsonValue {
    serde_json::json!({
        "created_by": null,
        "expiry": expiry,
        "uses_allowed": uses_allowed,
        "pending": 0,
        "completed": 0,
    })
}

fn registration_value_valid(value: &JsonValue) -> bool {
    if !value.is_object() {
        return false;
    }
    if value["expiry"]
        .as_i64()
        .is_some_and(|expiry| expiry < credentials::now_ms())
    {
        return false;
    }
    value["uses_allowed"].as_u64().is_none_or(|allowed| {
        value["pending"].as_u64().unwrap_or(0) + value["completed"].as_u64().unwrap_or(0) < allowed
    })
}

pub async fn put_registration_token(
    ctx: &Ctx,
    token: &str,
    uses_allowed: Option<i64>,
    expiry: Option<i64>,
) -> Result<()> {
    if let Some(cluster) = &ctx.cluster {
        cluster
            .put_registration_token(
                &registration_hash(token),
                registration_value(uses_allowed, expiry),
            )
            .await
            .map_err(|error| {
                ApiError::internal_error(format!("registration directory: {error}"))
            })?;
    }
    Ok(())
}

pub async fn update_registration_token(
    ctx: &Ctx,
    token: &str,
    uses_allowed: Option<i64>,
    expiry: Option<i64>,
) -> Result<()> {
    if let Some(cluster) = &ctx.cluster {
        let hash = registration_hash(token);
        let mut value =
            match cluster.registration_token(&hash).await.map_err(|error| {
                ApiError::internal_error(format!("registration directory: {error}"))
            })? {
                Some(value) => value,
                None => repo::accounts::get_registration_token_json(&ctx.database, token)
                    .await?
                    .ok_or_else(|| ApiError::not_found("No row found"))?,
            };
        value["uses_allowed"] = serde_json::json!(uses_allowed);
        value["expiry"] = serde_json::json!(expiry);
        cluster
            .put_registration_token(&hash, value)
            .await
            .map_err(|error| {
                ApiError::internal_error(format!("registration directory: {error}"))
            })?;
    }
    Ok(())
}

pub async fn delete_registration_token(ctx: &Ctx, token: &str) -> Result<()> {
    if let Some(cluster) = &ctx.cluster {
        cluster
            .delete_registration_token(&registration_hash(token))
            .await
            .map_err(|error| {
                ApiError::internal_error(format!("registration directory: {error}"))
            })?;
    }
    Ok(())
}

pub async fn reserve_registration_token(ctx: &Ctx, token: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return repo::accounts::set_registration_token_pending(&ctx.database, token).await;
    };
    let hash = registration_hash(token);
    let row = repo::accounts::get_registration_token_json(&ctx.database, token).await?;
    let directory = cluster
        .registration_token(&hash)
        .await
        .map_err(|error| ApiError::internal_error(format!("registration directory: {error}")))?;
    if row.is_none() {
        if directory.is_some() {
            let _ = cluster.delete_registration_token(&hash).await;
        }
        return Err(ApiError::not_found("No row found"));
    }
    if directory.is_none() {
        let row = row.expect("checked");
        if !registration_value_valid(&row) {
            return Err(ApiError::forbidden("Registration token has been used up"));
        }
        cluster
            .create_registration_token(&hash, row)
            .await
            .map_err(|error| {
                ApiError::internal_error(format!("registration directory: {error}"))
            })?;
    }
    if cluster
        .reserve_registration_token(&hash)
        .await
        .map_err(|error| ApiError::internal_error(format!("registration directory: {error}")))?
    {
        return Ok(());
    }
    Err(ApiError::forbidden("Registration token has been used up"))
}

pub async fn complete_registration_token(ctx: &Ctx, token: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return repo::accounts::use_registration_token(&ctx.database, token).await;
    };
    if cluster
        .complete_registration_token(&registration_hash(token))
        .await
        .map_err(|error| ApiError::internal_error(format!("registration directory: {error}")))?
    {
        return Ok(());
    }
    Err(ApiError::not_found("No row found"))
}

pub async fn release_registration_token(ctx: &Ctx, token: &str, count: u64) -> Result<()> {
    if let Some(cluster) = &ctx.cluster {
        cluster
            .release_registration_token(&registration_hash(token), count)
            .await
            .map_err(|error| {
                ApiError::internal_error(format!("registration directory: {error}"))
            })?;
        return Ok(());
    }
    repo::accounts::release_registration_token_pending(&ctx.database, token, count as i64).await
}

// ---------------------------------------------------------------------------
// registrationTokenValidity
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/register/m.login.registration_token/validity` — registrationTokenValidity
///
/// Synapse: synapse/rest/client/register.py:RegistrationTokenValidityRestServlet.
/// Reads the `registration_tokens` table; a token is valid while it exists,
/// has not expired, and has `pending + completed < uses_allowed` when the
/// allowance is finite.
#[allow(unused_variables)]
pub async fn registration_token_validity(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let request = parse::<check_registration_token_validity::v1::Request>(request, &[])?;
    if !ctx.config.registration.enable_registration {
        return Err(ApiError::forbidden("Registration has been disabled"));
    }
    // Abandoned UIAA sessions release their `pending` claim at 48h
    // (Synapse `_expire_old_sessions`); this read is one of the two places
    // that claim's liveness is observed, so it takes a lazy reaper pass first.
    crate::auth::reaper::reap_if_due(ctx).await;
    let valid = if let Some(cluster) = &ctx.cluster {
        match cluster
            .registration_token(&registration_hash(&request.token))
            .await
            .map_err(|error| ApiError::internal_error(format!("registration directory: {error}")))?
        {
            Some(value) => {
                registration_value_valid(&value)
                    && repo::accounts::get_registration_token_json(&ctx.database, &request.token)
                        .await?
                        .is_some()
            }
            None => {
                repo::accounts::registration_token_is_valid(&ctx.database, &request.token).await?
            }
        }
    } else {
        repo::accounts::registration_token_is_valid(&ctx.database, &request.token).await?
    };
    respond(check_registration_token_validity::v1::Response::new(valid))
}

// ---------------------------------------------------------------------------
// generateLoginToken
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v1/login/get_token` — generateLoginToken
///
/// Synapse: synapse/rest/client/login_token_request.py:LoginTokenRequestServlet.
/// UIAA (`login_via_existing_require_ui_auth` defaults to on), then a
/// one-per-minute per-user rate limit, then a single-use `m.login.token` that
/// lives five minutes. The token is a `login_tokens` row: consuming it is a
/// conditional UPDATE, so two processes cannot both spend it.
pub async fn generate_login_token(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    if !ctx.config.auth.login_via_existing_enabled {
        return Err(bad_request(
            "Logging in with login tokens is disabled on this server",
        ));
    }
    let body = body_json(&request)?;
    let _request = parse::<get_login_token::v1::Request>(request.clone(), &[])?;
    // Synapse `LoginTokenRequestServlet.on_POST` calls `get_user_by_req` with
    // its defaults: no guest may mint a login token.
    let session =
        credentials::authenticate_with(ctx, &request, credentials::AuthOptions::no_guests())
            .await?;

    // Reauth: the flow is the password stage, and its result must be this
    // user (Synapse `validate_user_via_ui_auth`).
    let has_password =
        repo::accounts::get_user_password_hash(&ctx.database, session.user_id.as_str())
            .await?
            .is_some();
    let flows = credentials::reauth_flows(has_password);

    // Synapse `_failed_uia_attempts_ratelimiter` (handlers/auth.py:352-373):
    // peek before the stages run, charge the bucket only when a stage is
    // actually refused (LoginError) — a client that has not yet presented an
    // auth dict is never charged for its own 401.
    let uia_key = format!("uia_failed:{}", session.user_id.as_str().to_lowercase());
    rate_limit_peek(ctx, &uia_key, RC_LOGIN_FAILED).await?;
    let checked = uia::check_ui_auth(
        ctx,
        &request,
        &flows,
        &body,
        "issue a new access token for your account",
        None,
        Some(session.user_id.as_str()),
    )
    .await?;
    match checked {
        uia::Checked::More { error, .. } => {
            if uia_error_has_errcode(&error) {
                record_failure(ctx, &uia_key, RC_LOGIN_FAILED).await;
            }
            return Err(error);
        }
        uia::Checked::Done(outcome) => {
            let validated = outcome
                .creds
                .get("m.login.password")
                .and_then(JsonValue::as_str)
                .unwrap_or_default();
            if validated != session.user_id.as_str() {
                return Err(ApiError::forbidden("Invalid auth"));
            }
        }
    }

    // Synapse's rate limit is 1/minute keyed on the user; the charge lands
    // after UIAA so a client cannot lock itself out by mistyping a password.
    rate_limit(
        ctx,
        &format!("login_token:{}", session.user_id.as_str().to_lowercase()),
        RateLimit {
            burst_count: 1,
            rate_hz: 1.0 / 60.0,
        },
    )
    .await?;

    let login_token = credentials::create_login_token_for_user_id(
        ctx,
        session.user_id.as_str(),
        LOGIN_TOKEN_TIMEOUT,
        None,
        None,
    )
    .await?;
    respond(get_login_token::v1::Response::new(
        LOGIN_TOKEN_TIMEOUT,
        login_token,
    ))
}

// ---------------------------------------------------------------------------
// getLoginFlows
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/login` — getLoginFlows
///
/// Synapse: synapse/rest/client/login.py:LoginRestServlet.on_GET. Password,
/// token (with `get_login_token` because `generateLoginToken` is served), and
/// application-service are the always-present flows. `m.login.sso` is
/// prepended with every configured provider, which is what Synapse does for
/// each registered SSO module. An OIDC issuer also advertises the OAuth/MAS
/// compatibility flow with its discovered authorization endpoint; SSO remains
/// available to OAuth-aware legacy clients. LDAP adds no flow of its own: it
/// answers the password flow.
pub async fn get_login_flows(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _request = parse::<get_login_types::v3::Request>(request, &[])?;
    let mut flows = credentials::login_flows();
    // The flow list only offers what the server will actually accept.
    flows.retain(|flow| match flow.get("type").and_then(JsonValue::as_str) {
        Some("m.login.password") => ctx.config.auth.password_enabled_for_login,
        Some("m.login.token") => ctx.config.auth.login_via_existing_enabled,
        _ => true,
    });
    let providers = sso_providers(ctx);
    let oauth_flow_index = usize::from(!providers.is_empty());
    if !providers.is_empty() {
        flows.insert(
            0,
            serde_json::json!({
                "type": "m.login.sso",
                "identity_providers": providers
                    .into_iter()
                    .map(|(id, name)| serde_json::json!({ "id": id, "name": name }))
                    .collect::<Vec<_>>(),
            }),
        );
    }
    if ctx.config.idp.is_oidc_enabled() {
        flows.insert(
            oauth_flow_index,
            serde_json::json!({
                "type": "m.login.oauth",
                "authorization_url": crate::idp::oidc::authorization_url(ctx).await?,
            }),
        );
    }
    if ctx.config.recaptcha.is_configured() {
        // Between the real flows and the always-last application-service
        // fallback, as Synapse appends it.
        let at = flows.len().saturating_sub(1);
        flows.insert(
            at,
            serde_json::json!({
                "type": "m.login.recaptcha",
                "public_key": ctx.config.recaptcha.site_key.clone().unwrap_or_default(),
            }),
        );
    }
    // One source of truth for the flow list: the JSON `login_flows` builds is
    // what ruma's `LoginType` deserialises back into its typed variants.
    let flows = flows
        .into_iter()
        .map(|flow| {
            let login_type = flow
                .get("type")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_owned();
            let mut data = flow.as_object().cloned().unwrap_or_default();
            data.remove("type");
            get_login_types::v3::LoginType::new(&login_type, data).expect("flow serialises")
        })
        .collect();
    respond(get_login_types::v3::Response::new(flows))
}

/// The configured SSO providers as `(id, display name)`, OIDC first.
fn sso_providers(ctx: &Ctx) -> Vec<(String, String)> {
    let mut providers = Vec::new();
    if ctx.config.idp.is_oidc_enabled() {
        providers.push((
            crate::idp::oidc::IDP_ID.to_owned(),
            ctx.config.idp.display_name.clone(),
        ));
    }
    if ctx.config.idp.is_saml_enabled() {
        providers.push((crate::idp::saml::IDP_ID.to_owned(), "SAML".to_owned()));
    }
    if ctx.config.idp.is_cas_enabled() {
        providers.push((crate::idp::cas::IDP_ID.to_owned(), "CAS".to_owned()));
    }
    providers
}

async fn begin_sso(ctx: &Ctx, idp_id: &str, redirect_url: &str) -> Result<String> {
    match idp_id {
        crate::idp::oidc::IDP_ID => {
            crate::idp::oidc::begin(ctx, crate::idp::oidc::IDP_ID, redirect_url).await
        }
        crate::idp::saml::IDP_ID => {
            crate::idp::saml::begin(ctx, crate::idp::saml::IDP_ID, redirect_url).await
        }
        crate::idp::cas::IDP_ID => crate::idp::cas::begin(ctx, redirect_url).await,
        _ => Err(ApiError::not_found("Unknown SSO provider")),
    }
}

/// A minimal provider chooser for the bare redirect endpoint when more than
/// one provider is configured.
fn chooser_page(ctx: &Ctx, redirect_url: &str) -> Response {
    let mut links = String::new();
    for (id, name) in sso_providers(ctx) {
        links.push_str(&format!(
            "<li><a href=\"/_matrix/client/v3/login/sso/redirect/{id}?redirectUrl={}\">{}</a></li>",
            crate::idp::url_encode(redirect_url),
            crate::idp::saml::xml_escape_public(&name),
        ));
    }
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Sign in</title>\
         <h1>Sign in</h1><ul>{links}</ul>"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| error_response(ApiError::internal_error("chooser page")))
}

/// Only the two documented SSO actions are accepted; an unknown one is a
/// `400 M_UNKNOWN` rather than being forwarded to the client.
fn check_sso_action(action: Option<&str>) -> Result<()> {
    match action {
        None | Some("login" | "register") => Ok(()),
        Some(other) => Err(bad_request(format!("Unknown action {other}"))),
    }
}

// ---------------------------------------------------------------------------
// redirectToSSO / redirectToIdP / callback
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/login/sso/redirect` — redirectToSSO
///
/// Synapse: synapse/rest/client/login.py:BaseSSORedirectServlet. With no IdP
/// configured the redirect is refused with the pinned seam error rather than a
/// half-built flow; one provider is a 302 into it; several produce the
/// selection page the spec allows.
pub async fn redirect_to_sso(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    if !ctx.config.idp.is_enabled() {
        let _request = parse::<sso_login::v3::Request>(request, &[])?;
        return Err(bad_request("No SSO provider configured"));
    }
    let session = query_value(request.uri().query().unwrap_or_default(), "session");
    let request = parse::<sso_login::v3::Request>(request, &[])?;
    let action = request
        .action
        .as_ref()
        .map(|action| action.as_str().to_owned());
    check_sso_action(action.as_deref())?;
    let target = sso_redirect_url(
        &crate::idp::resolve_redirect(ctx, &request.redirect_url),
        session.as_deref(),
        action.as_deref(),
    );
    let providers = sso_providers(ctx);
    if providers.len() > 1 {
        return Ok(chooser_page(ctx, &target));
    }
    let location = begin_sso(ctx, &providers[0].0, &target).await?;
    crate::idp::found(&location)
}

/// `GET /_matrix/client/v3/login/sso/redirect/{idpId}` — redirectToIdP
///
/// Synapse: synapse/rest/client/login.py:IdPRedirectionServlet. The `{idpId}`
/// selects among the configured providers.
pub async fn redirect_to_id_p(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let idp_id = path_arg(request.uri().path(), "/sso/redirect/")?;
    if !ctx.config.idp.is_enabled() {
        let _request = parse::<sso_login_with_provider::v3::Request>(request, &[&idp_id])?;
        return Err(bad_request("No SSO provider configured"));
    }
    let session = query_value(request.uri().query().unwrap_or_default(), "session");
    let request = parse::<sso_login_with_provider::v3::Request>(request, &[&idp_id])?;
    let action = request
        .action
        .as_ref()
        .map(|action| action.as_str().to_owned());
    check_sso_action(action.as_deref())?;
    let location = begin_sso(
        ctx,
        &idp_id,
        &sso_redirect_url(
            &crate::idp::resolve_redirect(ctx, &request.redirect_url),
            session.as_deref(),
            action.as_deref(),
        ),
    )
    .await?;
    crate::idp::found(&location)
}

/// `GET` (OIDC) / `POST` (SAML) `/_matrix/client/v3/login/sso/callback/{idpId}`
/// — the IdP return leg.
///
/// Not in the generated catalog: it is mounted by the authentication binary
/// (see `operations/client-server/authentication/src/main.rs`) and dispatches
/// here directly. A success redirects to the client with `loginToken`; every
/// failure is the `M_*` shape the provider module produced.
pub async fn sso_callback(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let idp_id = path_arg(request.uri().path(), "/sso/callback/")?;
    if !ctx.config.idp.is_enabled() {
        return Err(bad_request("No SSO provider configured"));
    }
    let location = match (request.method(), idp_id.as_str()) {
        (&http::Method::GET, crate::idp::oidc::IDP_ID) => {
            crate::idp::oidc::complete(ctx, &crate::idp::oidc::query_of(&request)).await?
        }
        (&http::Method::POST, crate::idp::saml::IDP_ID) => {
            crate::idp::saml::complete(ctx, &crate::idp::saml::form_of(&request)).await?
        }
        (&http::Method::GET, crate::idp::saml::IDP_ID) => {
            crate::idp::saml::complete(ctx, &crate::idp::saml::form_of(&request)).await?
        }
        (&http::Method::GET, crate::idp::cas::IDP_ID) => {
            crate::idp::cas::complete(ctx, &crate::idp::cas::query_of(&request)).await?
        }
        (&http::Method::POST, crate::idp::oidc::IDP_ID) => {
            crate::idp::oidc::complete(ctx, &crate::idp::oidc::query_of(&request)).await?
        }
        _ => return Err(ApiError::not_found("Unknown SSO provider")),
    };
    // The redirect carried the UIAA session; the callback is what completes
    // the `m.login.sso` stage for it, so the checker can require that.
    let (location, uia_session) = take_uia_session(&location);
    if let Some(session_id) = uia_session
        && crate::auth::session_store::get(ctx, &session_id)
            .await?
            .is_some()
    {
        crate::auth::session_store::mark_complete(
            ctx,
            &session_id,
            uia::SESSION_KEY_SSO,
            &JsonValue::Bool(true),
        )
        .await?;
    }
    crate::idp::found(&location)
}

/// One query parameter of a raw URI query.
fn query_value(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key && !value.is_empty()).then(|| value.to_owned())
    })
}

/// Append the SSO `action` and the UIAA session (from the redirect request's
/// `session` query) to the already-resolved client return URL, before any
/// fragment. Both travel through the provider's state and come back on the
/// callback's return URL.
fn sso_redirect_url(redirect_url: &str, session: Option<&str>, action: Option<&str>) -> String {
    let mut url = match action {
        None => redirect_url.to_owned(),
        Some(action) => with_query_marker(redirect_url, "action", action),
    };
    if let Some(session) = session {
        url = with_uia_session(&url, session);
    }
    url
}

/// Append or replace the UIAA session marker on a URL.
fn with_uia_session(url: &str, session: &str) -> String {
    with_query_marker(url, UIA_SESSION_QUERY, session)
}

/// Append or replace `key=value` on a URL's query, before any fragment.
fn with_query_marker(url: &str, key: &str, value: &str) -> String {
    let (base, fragment) = match url.split_once('#') {
        Some((base, fragment)) => (base, Some(fragment)),
        None => (url, None),
    };
    let (path, query) = match base.split_once('?') {
        Some((path, query)) => (path, query),
        None => (base, ""),
    };
    let prefix = format!("{key}=");
    let mut pairs: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with(&prefix))
        .collect();
    let marker = format!("{key}={value}");
    pairs.push(&marker);
    let marked = format!("{path}?{}", pairs.join("&"));
    match fragment {
        Some(fragment) => format!("{marked}#{fragment}"),
        None => marked,
    }
}

/// Remove the UIAA session marker from a callback return URL and hand it back.
fn take_uia_session(location: &str) -> (String, Option<String>) {
    let Some((base, rest)) = location.split_once('?') else {
        return (location.to_owned(), None);
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((query, fragment)) => (query, Some(fragment)),
        None => (rest, None),
    };
    let mut found = None;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| match pair.split_once('=') {
            Some((key, value)) if key == UIA_SESSION_QUERY => {
                found = Some(value.to_owned());
                false
            }
            _ => true,
        })
        .filter(|pair| !pair.is_empty())
        .collect();
    let mut out = base.to_owned();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    (out, found)
}

// ---------------------------------------------------------------------------
// checkUsernameAvailability
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/register/available` — checkUsernameAvailability
///
/// Synapse: synapse/rest/client/register.py:UsernameAvailabilityRestServlet.
/// "Available" is the absence of an error: an invalid or taken localpart
/// raises `M_INVALID_USERNAME` / `M_USER_IN_USE`, and the 200 body is always
/// `{"available": true}`.
#[allow(unused_variables)]
pub async fn check_username_availability(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let request = parse::<get_username_availability::v3::Request>(request, &[])?;
    if !ctx.config.registration.enable_registration {
        return Err(ApiError::forbidden("Registration has been disabled"));
    }
    check_username(ctx, &request.username, None, None).await?;
    respond(get_username_availability::v3::Response::new(true))
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/login` — login
///
/// Synapse: synapse/rest/client/login.py:LoginRestServlet +
/// handlers/auth.py:validate_login + `_complete_login`. Password,
/// `m.login.token` (plus 3pid identifiers), `m.login.oauth` (the one-shot
/// token minted by the OIDC mapping callback), and
/// `m.login.application_service` are the credential types. Failed attempts
/// charge a Redis leaky bucket keyed on the canonical account (or the
/// `(medium, address)` 3pid) — never on the raw identifier spelling.
pub async fn login(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let raw = request.clone();
    let mut body = body_json(&request)?;

    // No `type` is `M_MISSING_PARAM`: the typed parse would otherwise fail as
    // `M_BAD_JSON`, and since MSC3757 there is no fallback to password
    // (Synapse LoginRestServlet).
    let Some(login_type) = body.get("type").and_then(JsonValue::as_str) else {
        return Err(ApiError::missing_param("Missing 'type' key"));
    };
    let login_type = login_type.to_owned();

    let request = parse::<login_api::v3::Request>(request, &[])?;

    // Synapse rejects a non-bool `refresh_token` before anything else.
    let should_issue_refresh_token = request.refresh_token;

    if login_type != "m.login.application_service" {
        if !ctx.config.auth.password_enabled_for_login && login_type == "m.login.password" {
            return Err(bad_request("Password login has been disabled"));
        }
        if !ctx.config.auth.login_via_existing_enabled && login_type == "m.login.token" {
            return Err(bad_request(
                "Logging in with login tokens is disabled on this server",
            ));
        }
    }
    match login_type.as_str() {
        "m.login.password" | "m.login.token" => {}
        "m.login.oauth" if ctx.config.idp.is_oidc_enabled() => {
            // The OIDC callback has already mapped/provisioned the subject and
            // minted the one-shot token. Consume that exact credential so the
            // external-id and IdP-session ids survive into the local session.
            body["type"] = JsonValue::String("m.login.token".to_owned());
        }
        "m.login.application_service" => {
            return login_via_appservice(ctx, &raw, &request, &body, should_issue_refresh_token)
                .await;
        }
        other => {
            return Err(ApiError::invalid_param(format!(
                "Unknown login type {other}"
            )));
        }
    }

    // A configured recaptcha is a UIAA stage in front of every interactive
    // login: no `auth` creates the session and returns its 401; a presented
    // response completes it. Appservice logins returned above.
    if ctx.config.recaptcha.is_configured() {
        let flows = vec![vec!["m.login.recaptcha".to_owned()]];
        let params = serde_json::json!({ "m.login.recaptcha": ctx.config.recaptcha.params() });
        match uia::check_ui_auth(ctx, &raw, &flows, &body, "login", Some(&params), None).await? {
            uia::Checked::Done(_) => {}
            uia::Checked::More { error, .. } => return Err(error),
        }
    }

    // Synapse `validate_login(ratelimit=True)`: peek the failed-attempt bucket
    // on the resolved identity (`update=False`), and charge it only for
    // `LoginError` — a `Bad parameter` rejection must not lock the account out.
    let failure_key = login_failure_key(&body, &ctx.config.server_name);
    if let Some(key) = &failure_key {
        rate_limit_peek(ctx, key, RC_LOGIN_FAILED).await?;
    }

    let validated = match credentials::validate_login(ctx, &body, &ctx.config.server_name).await {
        Ok(validated) => validated,
        Err(error) => {
            if let Some(key) = &failure_key
                && is_invalid_credentials(&error)
            {
                record_failure(ctx, key, RC_LOGIN_FAILED).await;
            }
            return Err(error);
        }
    };

    // Successful logins are limited per account (Synapse
    // `_account_ratelimiter` in `_complete_login`).
    rate_limit(
        ctx,
        &format!(
            "login_account:{}",
            validated.user_id.as_str().to_lowercase()
        ),
        RC_LOGIN_ACCOUNT,
    )
    .await?;

    // Deactivated / locked accounts cannot log in (Synapse raises
    // `UserDeactivatedError` / `UserLockedError` before any token is minted).
    reject_unusable_account(ctx, validated.user_id.as_str()).await?;

    let issued = credentials::issue_session(
        ctx,
        &validated.user_id,
        request.device_id.as_deref(),
        request.initial_device_display_name.as_deref(),
        false,
        should_issue_refresh_token,
    )
    .await?;

    finish_login_response(ctx, &validated.user_id, issued)
}

/// Synapse `LoginRestServlet._do_appservice_login` (login.py:281-327): the
/// request's `as_token` names the application service, the identifier must be
/// an `m.id.user` inside that service's namespace, and the login mints a
/// session for that user. A caller who is not an application service gets
/// `InvalidClientTokenError("This login method is only valid for application
/// services")` = `401 M_UNKNOWN_TOKEN`, never
/// `M_APPSERVICE_LOGIN_UNSUPPORTED` (that errcode is reserved for MSC4190
/// services, which this registry mirror cannot express — see the report).
async fn login_via_appservice(
    ctx: &Ctx,
    raw: &HttpRequest<Bytes>,
    request: &login_api::v3::Request,
    body: &JsonValue,
    should_issue_refresh_token: bool,
) -> Result<Response> {
    // `get_user_by_req` first: missing / unrecognised token is its own error.
    let session = credentials::authenticate(ctx, raw).await?;
    let appservice_login_unsupported = |message: &str| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            ErrorKind::UnknownToken(ruma::api::error::UnknownTokenErrorData::new()),
            message,
        )
    };
    let Some(as_id) = session.appservice_id else {
        return Err(appservice_login_unsupported(
            "This login method is only valid for application services",
        ));
    };
    let Some(service) = repo::appservice::get_app_service_by_id(&ctx.database, &as_id)
        .await
        .map_err(credentials::db_err)?
    else {
        return Err(appservice_login_unsupported(
            "This login method is only valid for application services",
        ));
    };

    // Synapse `_do_appservice_login`: only `m.id.user` identifiers.
    let identifier = match body.get("identifier") {
        Some(JsonValue::Object(map)) => map.clone(),
        _ => {
            return Err(ApiError::invalid_param(
                "Invalid identifier in login submission",
            ));
        }
    };
    if identifier
        .get("type")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        != "m.id.user"
    {
        return Err(ApiError::invalid_param("Unknown login identifier type"));
    }
    let Some(user) = identifier.get("user").and_then(JsonValue::as_str) else {
        return Err(ApiError::invalid_param("Invalid user in identifier"));
    };
    let qualified_user_id = credentials::qualify_user_id(user, &ctx.config.server_name);

    if !repo::appservice::is_interested_in_user_str(&service, &qualified_user_id) {
        return Err(ApiError::forbidden("Invalid access_token"));
    }

    // `_complete_login(ratelimit=appservice.is_rate_limited())`.
    if repo::appservice::is_rate_limited(&service) {
        rate_limit(
            ctx,
            &format!("login_account:{}", qualified_user_id.to_lowercase()),
            RC_LOGIN_ACCOUNT,
        )
        .await?;
    }

    // The user represented by an appservice's `sender` is not a real account
    // row, so `_complete_login` skips the deactivated/locked gate for it.
    let is_sender = qualified_user_id == service.sender;
    if !is_sender {
        reject_unusable_account(ctx, &qualified_user_id).await?;
    }

    let user_id: ruma::OwnedUserId = qualified_user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("appservice login user_id: {error}")))?;
    let issued = credentials::issue_session(
        ctx,
        &user_id,
        request.device_id.as_deref(),
        request.initial_device_display_name.as_deref(),
        false,
        should_issue_refresh_token,
    )
    .await?;
    finish_login_response(ctx, &user_id, issued)
}

/// The `200` body every successful login variant builds (Synapse
/// `LoginResponse`).
fn finish_login_response(
    ctx: &Ctx,
    user_id: &ruma::UserId,
    issued: credentials::IssuedSession,
) -> Result<Response> {
    let mut response = login_api::v3::Response::new(
        user_id.to_owned(),
        issued.access_token.clone(),
        issued.device_id.clone(),
    );
    #[allow(deprecated)]
    {
        response.home_server = Some(ctx.config.server_name.clone());
    }
    response.refresh_token = issued.refresh_token.clone();
    // The configured client document travels with a successful login so a
    // client that reached the wrong host reconfigures from here (Synapse
    // `LoginRestServlet`'s `well_known`). Absent when no public base URL is
    // configured, exactly like `/.well-known/matrix/client`.
    response.well_known = crate::discovery::well_known_document(&ctx.config)
        .and_then(|document| serde_json::from_value(document).ok());
    if let Some(valid_until_ms) = issued.valid_until_ms {
        response.expires_in = Some(Duration::from_millis(
            (valid_until_ms - credentials::now_ms()).max(0) as u64,
        ));
    }
    respond(response)
}

// ---------------------------------------------------------------------------
// logout / logout_all
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/logout` — logout
///
/// Synapse: synapse/rest/client/logout.py:LogoutRestServlet. A token with a
/// device logs the device out (device + its tokens); a bare token deletes only
/// itself. Expired tokens may still log out (Synapse `allow_expired=True`).
pub async fn logout(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _request = parse::<logout::v3::Request>(request.clone(), &[])?;
    let session = credentials::authenticate_allow_expired(ctx, &request).await?;

    match session.device_id {
        Some(device_id) => {
            account::apply_device_deletion(
                ctx,
                session.user_id.as_str(),
                &[device_id.to_string()],
                None,
            )
            .await?;
        }
        None => {
            if let Some(token) = credentials::access_token_from_request(&request) {
                repo::auth::delete_access_token(&ctx.database, &token)
                    .await
                    .map_err(credentials::db_err)?;
            }
        }
    }
    respond(logout::v3::Response::new())
}

/// `POST /_matrix/client/v3/logout/all` — logout_all
///
/// Synapse: synapse/rest/client/logout.py:LogoutAllRestServlet: every device
/// goes first, then any tokens not attached to a device. Like `logout`, the
/// call runs with `allow_expired=True, allow_locked=True` — the endpoint
/// exists to recover from exactly those sessions.
pub async fn logout_all(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _request = parse::<logout_all::v3::Request>(request.clone(), &[])?;
    let session = credentials::authenticate_allow_expired(ctx, &request).await?;

    // Devices first: deleting a device revokes its tokens (and the rest of its
    // per-device state) along the way.
    let devices = repo::devices::get_devices_by_user(&ctx.database, &session.user_id)
        .await
        .map_err(credentials::db_err)?;
    let device_ids: Vec<String> = devices.into_iter().map(|device| device.device_id).collect();
    account::apply_device_deletion(ctx, session.user_id.as_str(), &device_ids, None).await?;
    // Then the tokens that belong to no device at all.
    repo::auth::user_delete_access_tokens(&ctx.database, session.user_id.as_str())
        .await
        .map_err(credentials::db_err)?;
    respond(logout_all::v3::Response::new())
}

// ---------------------------------------------------------------------------
// refresh
// ---------------------------------------------------------------------------

/// A spent, expired, or unknown refresh token is the same
/// `401 M_UNKNOWN_TOKEN` with `soft_logout: true` (Synapse's
/// `TokenRefreshRestServlet` answers every "this token cannot be used"
/// with an unknown-token error, which tells the client to log in again
/// rather than retry).
fn refresh_unknown_token() -> ApiError {
    ApiError::unknown_token(true)
}

/// The `/refresh` bucket, keyed on the token's account and device so a
/// rotating pair cannot dodge its own bucket and one busy device does not
/// starve another's.
async fn refresh_rate_limit(
    ctx: &Ctx,
    existing: &repo::auth::RefreshTokenLookupResult,
) -> Result<()> {
    let key = format!(
        "refresh:{}:{}",
        existing.user_id.to_lowercase(),
        existing.device_id
    );
    rate_limit(ctx, &key, RC_REFRESH).await
}

/// `POST /_matrix/client/v3/refresh` — refresh
///
/// Synapse: synapse/rest/client/login.py:RefreshTokenServlet +
/// handlers/auth.py:refresh_token. MSC2918 rotation: a fresh pair is minted
/// and the old refresh token is linked to it inside one transaction, so the
/// "used once, revokes on reuse" rule holds across processes.
pub async fn refresh(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let request = parse::<refresh_token::v3::Request>(request, &[])?;
    let refresh_token = &request.refresh_token;

    let Some(existing) = repo::auth::lookup_refresh_token(&ctx.database, refresh_token)
        .await
        .map_err(credentials::db_err)?
    else {
        return Err(refresh_unknown_token());
    };
    refresh_rate_limit(ctx, &existing).await?;

    // MSC2918 reuse detection: once the replacement has been used (or itself
    // rotated), this token is spent for good.
    if existing.has_next_access_token_been_used || existing.has_next_refresh_token_been_refreshed {
        return Err(refresh_unknown_token());
    }

    let now = credentials::now_ms();
    if let Some(expiry_ts) = existing.expiry_ts
        && expiry_ts < now
    {
        return Err(refresh_unknown_token());
    }

    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let user_id: ruma::OwnedUserId = existing
        .user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("refresh user: {error}")))?;
    let new_refresh_token = credentials::mint_bearer(
        ctx,
        &txn,
        &user_id,
        shitpost_cluster::token::TokenKind::Refresh,
        24,
    )
    .await?;
    let new_refresh_token_id = repo::auth::add_refresh_token_to_user(
        &txn,
        &existing.user_id,
        &existing.device_id,
        &new_refresh_token,
        existing.expiry_ts,
        existing.ultimate_session_expiry_ts,
    )
    .await
    .map_err(credentials::db_err)?;
    let new_access_token = credentials::mint_bearer(
        ctx,
        &txn,
        &user_id,
        shitpost_cluster::token::TokenKind::Access,
        24,
    )
    .await?;
    repo::auth::add_access_token_to_user(
        &txn,
        &existing.user_id,
        &new_access_token,
        Some(&existing.device_id),
        None,
        None,
        Some(new_refresh_token_id),
    )
    .await
    .map_err(credentials::db_err)?;
    repo::auth::replace_refresh_token(&txn, existing.token_id, new_refresh_token_id)
        .await
        .map_err(credentials::db_err)?;
    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    let mut response = refresh_token::v3::Response::new(new_access_token);
    response.refresh_token = Some(new_refresh_token);
    respond(response)
}

// ---------------------------------------------------------------------------
// register
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/register` — register
///
/// Synapse: synapse/rest/client/register.py:RegisterRestServlet +
/// handlers/register.py. Guest accounts skip UIAA; user accounts go through
/// the registration flows (dummy, plus the registration-token stage when the
/// config demands verification) and remember the hashed password in the UIAA
/// session so the client is not asked twice.
pub async fn register(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let raw = request.clone();
    let access_token = credentials::access_token_from_request(&request);
    let body = body_json(&request)?;
    let request = parse::<register::v3::Request>(request, &[])?;

    match request.kind {
        register::RegistrationKind::Guest => {
            return register_guest(ctx, &request).await;
        }
        register::RegistrationKind::User => {}
        other => {
            return Err(ApiError::unrecognized(format!(
                "Do not understand membership kind: {other}"
            )));
        }
    }

    // == Application Service Registration == (Synapse forks before the
    // normal-user config check: ASes register even when registration is off).
    if matches!(
        request.login_type,
        Some(register::LoginType::ApplicationService)
    ) {
        return register_appservice(ctx, &request, access_token).await;
    }
    if access_token.is_some() {
        return Err(bad_request(
            "An access token should not be provided on requests to /register (except if type is m.login.application_service)",
        ));
    }

    // Same lazy pass as `registrationTokenValidity`: a registration-token
    // stage's `pending` claim must be released when its session expires.
    crate::auth::reaper::reap_if_due(ctx).await;

    // Synapse removes the password before the body is persisted as the UIAA
    // session's `clientdict`; the hash lives in the session's serverdict.
    let mut client_body = body.clone();
    if let Some(object) = client_body.as_object_mut() {
        object.remove("password");
        // Synapse register.py:569-575: a well-known client bug retries a
        // finishing request with `initial_device_display_name` alone (no
        // password), which would replace the remembered clientdict and lose
        // the username. Drop the key in that case so the session keeps the
        // parameters the first request stored.
        if request.password.is_none() && object.remove("initial_device_display_name").is_some() {
            tracing::warn!(
                "Ignoring initial_device_display_name without password \
                 (client bug workaround, Synapse register.py:569)"
            );
        }
    }

    // Synapse `guest_access_token` (register.py:559): the guest-to-user
    // upgrade credential. The username is required alongside it.
    let guest_access_token = request
        .guest_access_token
        .as_deref()
        .map(str::to_owned)
        .or_else(|| {
            body.get("guest_access_token")
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        });

    let desired_username = request
        .username
        .as_deref()
        .map(str::to_lowercase)
        .or_else(|| {
            client_body
                .get("username")
                .and_then(JsonValue::as_str)
                .map(str::to_lowercase)
        });
    if let Some(username) = &desired_username
        && username.len() > 512
    {
        return Err(bad_request("Invalid username"));
    }
    // == Normal User Registration ==
    // `registration_bypass` lets an IdP-provisioned account finish registering
    // while the server is otherwise closed.
    if !ctx.config.registration.enable_registration
        && !bypasses_closed_registration(ctx, desired_username.as_deref()).await?
    {
        return Err(ApiError::forbidden("Registration has been disabled"));
    }
    let password = request.password.as_deref();
    if let Some(password) = password
        && password.len() > 512
    {
        return Err(bad_request("Invalid password"));
    }

    // Previously registered for this session? Synapse carries the user id and
    // the hashed password in the UIAA session so a re-post of the finishing
    // request is idempotent.
    let session_id = body
        .get("auth")
        .and_then(|auth| auth.get("session"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let registered_user_id = match &session_id {
        Some(sid) => uia::get_session_data(ctx, sid, uia::SESSION_KEY_REGISTERED_USER_ID)
            .await?
            .and_then(|value| value.as_str().map(str::to_owned)),
        None => None,
    };
    let mut password_hash = match &session_id {
        Some(sid) => uia::get_session_data(ctx, sid, uia::SESSION_KEY_PASSWORD_HASH)
            .await?
            .and_then(|value| value.as_str().map(str::to_owned)),
        None => None,
    };

    if let Some(username) = &desired_username {
        check_username(
            ctx,
            username,
            guest_access_token.as_deref(),
            registered_user_id.as_deref(),
        )
        .await?;
    }

    let flows = uia::registration_flows(ctx);
    let stage_params = uia::registration_stage_params(ctx);
    let outcome = match uia::check_ui_auth(
        ctx,
        &raw,
        &flows,
        &client_body,
        "register a new account",
        Some(&stage_params),
        None,
    )
    .await?
    {
        uia::Checked::Done(outcome) => outcome,
        uia::Checked::More { session_id, error } => {
            // Stash the hashed password so the client need only present the
            // auth stages on the next attempt (Synapse's PASSWORD_HASH).
            if password_hash.is_none()
                && let Some(password) = password
            {
                let hashed = credentials::hash_password(&ctx.database, password)
                    .await
                    .map_err(credentials::db_err)?;
                uia::set_session_data(
                    ctx,
                    &session_id,
                    uia::SESSION_KEY_PASSWORD_HASH,
                    &JsonValue::String(hashed),
                )
                .await?;
            }
            return Err(error);
        }
    };

    // Synapse `params`: whatever the session settled on. A stage-only call
    // (the usual second request) supplies no parameters of its own.
    let params = &outcome.clientdict;
    let desired_username = desired_username.or_else(|| {
        params
            .get("username")
            .and_then(JsonValue::as_str)
            .map(str::to_lowercase)
    });
    // Synapse register.py:655: `guest_access_token` is read from the settled
    // params, so a two-step UIAA flow that presented it on the first request
    // still upgrades on the finishing one.
    let guest_access_token = params
        .get("guest_access_token")
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .or_else(|| guest_access_token.clone());
    let registered_user_id = match registered_user_id {
        Some(user_id) => user_id,
        None => {
            // A password is required for a fresh account; an earlier stage of
            // the same session may already have supplied its hash.
            if password.is_none() && password_hash.is_none() {
                return Err(ApiError::missing_param("Missing params: password"));
            }
            if let Some(password) = password {
                password_hash = Some(
                    credentials::hash_password(&ctx.database, password)
                        .await
                        .map_err(credentials::db_err)?,
                );
            }
            let localpart = desired_username.clone().unwrap_or_else(String::new);
            // Synapse `register_user` re-runs `check_username` on the name the
            // session settled on (register.py:309) — it may have come from
            // `params` rather than this request.
            if !localpart.is_empty() {
                check_username(ctx, &localpart, guest_access_token.as_deref(), None).await?;
            }
            // Synapse `register_user` (handlers/register.py:228-370): the
            // users row, its profile row, and the default display name are one
            // `runInteraction` transaction — a crash leaves none of them. A
            // guest upgrade rewrites the guest's row in place (`was_guest`)
            // and keeps its profile. A generated localpart that collides is
            // retried up to 10 times (Synapse's `fail_count` loop).
            let was_guest = guest_access_token.is_some();
            if was_guest && localpart.is_empty() {
                return Err(ApiError::invalid_param(
                    "You must specify a username when upgrading a guest account",
                ));
            }
            let mut user_id = None;
            let mut last_error = None;
            for _ in 0..10 {
                let txn = ctx
                    .database
                    .begin()
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                match create_account_row(
                    &txn,
                    &ctx.config.server_name,
                    &localpart,
                    password_hash.as_deref(),
                    guest_access_token.as_deref(),
                    was_guest,
                )
                .await
                {
                    Ok(created) => {
                        // The UIAA session's `registered_user_id` bookkeeping
                        // joins the registering transaction: a crash must not
                        // leave a created account the session has never heard
                        // of (a retry would re-register and die on
                        // `M_USER_IN_USE`).
                        uia::set_session_data_in_txn(
                            &txn,
                            &outcome.session_id,
                            uia::SESSION_KEY_REGISTERED_USER_ID,
                            &JsonValue::String(created.clone()),
                        )
                        .await?;
                        txn.commit()
                            .await
                            .map_err(|error| ApiError::internal_error(error.to_string()))?;
                        if let Err(error) = crate::auth::session_store::set_data_key(
                            ctx,
                            &outcome.session_id,
                            uia::SESSION_KEY_REGISTERED_USER_ID,
                            &JsonValue::String(created.clone()),
                        )
                        .await
                        {
                            tracing::warn!(%error, "session store registered_user_id");
                        }
                        user_id = Some(created);
                        break;
                    }
                    Err(error) => {
                        let _ = txn.rollback().await;
                        // Synapse retries only "User ID already taken." on the
                        // generated-localpart path; anything else is final.
                        if localpart.is_empty() && is_user_in_use(&error) {
                            last_error = Some(error);
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
            match user_id {
                Some(user_id) => user_id,
                None => {
                    return Err(last_error.unwrap_or_else(|| {
                        ApiError::internal_error("Unable to find a suitable guest user ID")
                    }));
                }
            }
        }
    };

    ctx.place_user(&registered_user_id).await?;

    // A validated email/msisdn stage binds its address to the new account and
    // consumes the validation session (Synapse's post-registration 3pid add).
    bind_registration_threepids(ctx, &registered_user_id, &outcome.creds).await?;

    // A registration token, if one was presented, converts its `pending`
    // claim into `completed` exactly once (Synapse's post-registration step).
    let registration_token = outcome
        .creds
        .get(uia::SESSION_KEY_REGISTRATION_TOKEN)
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    if let Some(token) = &registration_token {
        // One transaction: the `pending -> completed` conversion and the stage
        // result rewrite that makes it exactly-once either both land or the
        // retry re-runs them (Synapse `use_registration_token` +
        // `mark_ui_auth_stage_complete`, registration.py:762-774).
        let txn = ctx
            .database
            .begin()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if ctx.cluster.is_none() {
            repo::accounts::use_registration_token(&txn, token).await?;
        }
        repo::auth::mark_ui_auth_stage_complete(
            &txn,
            &outcome.session_id,
            uia::SESSION_KEY_REGISTRATION_TOKEN,
            &JsonValue::Bool(true),
        )
        .await
        .map_err(credentials::db_err)?;
        txn.commit()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if let Err(error) = crate::auth::session_store::mark_complete(
            ctx,
            &outcome.session_id,
            uia::SESSION_KEY_REGISTRATION_TOKEN,
            &JsonValue::Bool(true),
        )
        .await
        {
            tracing::warn!(%error, "session store registration completion");
        }
        if ctx.cluster.is_some()
            && let Err(error) = complete_registration_token(ctx, token).await
        {
            tracing::warn!(%error, "complete registration token claim");
        }
    }

    let mut response = register::v3::Response::new(
        registered_user_id
            .parse::<ruma::OwnedUserId>()
            .map_err(|error| ApiError::internal_error(format!("registered user id: {error}")))?,
    );
    let inhibit_login = request.inhibit_login
        || params
            .get("inhibit_login")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
    let device_id = request.device_id.clone().or_else(|| {
        params
            .get("device_id")
            .and_then(JsonValue::as_str)
            .map(ruma::OwnedDeviceId::from)
    });
    let initial_device_display_name = request.initial_device_display_name.clone().or_else(|| {
        params
            .get("initial_device_display_name")
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
    });
    if !inhibit_login {
        let user_id = response.user_id.clone();
        let issued = credentials::issue_session(
            ctx,
            &user_id,
            device_id.as_deref(),
            initial_device_display_name.as_deref(),
            false,
            request.refresh_token,
        )
        .await?;
        response.access_token = Some(issued.access_token);
        response.device_id = Some(issued.device_id);
        response.refresh_token = issued.refresh_token;
        if let Some(valid_until_ms) = issued.valid_until_ms {
            response.expires_in = Some(Duration::from_millis(
                (valid_until_ms - credentials::now_ms()).max(0) as u64,
            ));
        }
    } else if let Some(device_id) = device_id.as_deref() {
        // No login mints no device, but a requested device id is still checked
        // so a client learns about a bad one (Synapse validates the id before
        // the `inhibit_login` branch).
        credentials::validate_device_id_for_user(ctx, &response.user_id, device_id).await?;
    }
    respond(response)
}

/// Bind every email/msisdn stage this UIAA session validated to the freshly
/// created account, in one transaction with the session deletes so a retry
/// cannot bind twice. A session the client stopped using stays unconsumed.
async fn bind_registration_threepids(
    ctx: &Ctx,
    user_id: &str,
    creds: &std::collections::HashMap<String, JsonValue>,
) -> Result<()> {
    let mut stages = Vec::new();
    for (stage, medium) in [
        (uia::SESSION_KEY_THREEPID_EMAIL, "email"),
        (uia::SESSION_KEY_THREEPID_MSISDN, "msisdn"),
    ] {
        let Some(value) = creds.get(stage) else {
            continue;
        };
        let Some(address) = value.get("address").and_then(JsonValue::as_str) else {
            continue;
        };
        let Some(sid) = value.get("sid").and_then(JsonValue::as_str) else {
            continue;
        };
        stages.push((medium, address.to_owned(), sid.to_owned()));
    }
    if stages.is_empty() {
        return Ok(());
    }
    let now = credentials::now_ms();
    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    for (medium, address, sid) in stages {
        repo::accounts::user_add_threepid(&txn, user_id, medium, &address, now, now).await?;
        repo::accounts::delete_threepid_session(&txn, &sid).await?;
    }
    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(())
}

/// Synapse `registration.allow_guest_access` (config/registration.py:93).
fn allow_guest_access(ctx: &Ctx) -> bool {
    ctx.config.guest.allow_guest_access
}
/// Whether a closed registration still lets this localpart through because the
/// (already provisioned) account holds `registration_bypass`.
async fn bypasses_closed_registration(ctx: &Ctx, username: Option<&str>) -> Result<bool> {
    let Some(username) = username else {
        return Ok(false);
    };
    let user_id = format!("@{}:{}", username, ctx.config.server_name);
    if repo::accounts::get_user_by_id(&ctx.database, &user_id)
        .await?
        .is_none()
    {
        return Ok(false);
    }
    crate::idp::permissions::has(ctx, &user_id, Permission::RegistrationBypass).await
}

/// Synapse `_do_guest_registration` (register.py:862-891). Synapse gates the
/// whole flow on `registration.allow_guest_access`, which defaults to
/// **false**: a server that never opted in raises `403 "Guest access is
/// disabled"`.
async fn register_guest(ctx: &Ctx, request: &register::v3::Request) -> Result<Response> {
    if !allow_guest_access(ctx) {
        return Err(ApiError::forbidden("Guest access is disabled"));
    }
    // One transaction: sequence bump + users row + profile row
    // (Synapse `_do_guest_registration` runs `_register_user` in one
    // `runInteraction`). A generated-id collision is retried like Synapse's
    // `fail_count` loop.
    let mut issued_user = None;
    for _ in 0..10 {
        let txn = ctx
            .database
            .begin()
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let generated = repo::accounts::generate_user_id(&txn).await?;
        let user_id = format!("@{generated}:{}", ctx.config.server_name);
        match repo::accounts::register_user(&txn, &user_id, None, true, true, None, None, false)
            .await
        {
            Ok(_) => {
                txn.commit()
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                issued_user = Some(user_id);
                break;
            }
            Err(error) => {
                let _ = txn.rollback().await;
                if !is_user_in_use(&error) {
                    return Err(error);
                }
            }
        }
    }
    let user_id = issued_user
        .ok_or_else(|| ApiError::internal_error("Unable to find a suitable guest user ID"))?;
    ctx.place_user(&user_id).await?;
    let owned = user_id
        .parse::<ruma::OwnedUserId>()
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let issued = credentials::issue_session(
        ctx,
        &owned,
        None,
        request.initial_device_display_name.as_deref(),
        true,
        false,
    )
    .await?;
    let mut response = register::v3::Response::new(owned);
    response.access_token = Some(issued.access_token);
    response.device_id = Some(issued.device_id.clone());
    // Synapse `_do_guest_registration`'s `auto_join_rooms_for_guests` pass:
    // a failure to join one room is logged, never fatal to the registration.
    if ctx.config.guest.auto_join_rooms_for_guests {
        let joins = ctx.config.guest.auto_join_rooms.iter().map(|room_id| {
            let room_id = room_id.clone();
            let user_id = user_id.clone();
            let device_id = issued.device_id.to_string();
            async move {
                let result = crate::room_membership::update_membership(
                    ctx,
                    &crate::room_membership::MembershipRequest {
                        requester: user_id.clone(),
                        target: user_id.clone(),
                        room_id: room_id.to_string(),
                        remote_room_hosts: Vec::new(),
                        action: "join".to_owned(),
                        txn_id: None,
                        content: serde_json::json!({}),
                        prev_event_ids: None,
                        new_room: false,
                        ratelimit: false,
                        device_id: Some(device_id),
                    },
                )
                .await;
                (room_id, result)
            }
        });
        for (room_id, result) in futures_util::future::join_all(joins).await {
            if let Err(error) = result {
                tracing::warn!(%room_id, %error, "guest auto-join failed");
            }
        }
    }
    respond(response)
}

/// Synapse `_do_appservice_registration` +
/// `RegistrationHandler.appservice_register`: an AS token registers a user
/// inside its own namespace, bypassing the UIAA flows.
async fn register_appservice(
    ctx: &Ctx,
    request: &register::v3::Request,
    access_token: Option<String>,
) -> Result<Response> {
    let Some(token) = access_token else {
        return Err(bad_request(
            "Appservice token must be provided when using a type of m.login.application_service",
        ));
    };
    let Some(username) = request.username.as_deref() else {
        return Err(bad_request("Desired Username is missing or not a string"));
    };
    let user_id = credentials::qualify_user_id(username, &ctx.config.server_name);

    let Some(service) = repo::appservice::get_app_service_by_token(&ctx.database, &token)
        .await
        .map_err(credentials::db_err)?
    else {
        // Synapse's `InvalidClientTokenError`: the AS token is not one.
        return Err(ApiError::unknown_token(false));
    };
    if !repo::appservice::is_interested_in_user_str(&service, &user_id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Exclusive,
            "Invalid user localpart for this application service.",
        ));
    }

    // Synapse `appservice_register` (register.py:670): the *registering*
    // service may claim its own namespace, but no other service's.
    check_user_id_not_appservice_exclusive(ctx, &user_id, Some(&service.id)).await?;

    // Only an exclusive namespace claim records the owning appservice on the
    // account (Synapse `service.id if service.is_exclusive_user(user) else None`).
    let appservice_id =
        repo::appservice::is_exclusive_user_str(&service, &user_id).then(|| service.id.clone());

    // Synapse `register_with_store` writes users + profiles in one
    // transaction.
    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    repo::accounts::register_user(
        &txn,
        &user_id,
        None,
        true,
        false,
        None,
        appservice_id.as_deref(),
        false,
    )
    .await?;
    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    ctx.place_user(&user_id).await?;

    let owned = user_id
        .parse::<ruma::OwnedUserId>()
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let mut response = register::v3::Response::new(owned);
    if !request.inhibit_login {
        let user_id = response.user_id.clone();
        let issued = credentials::issue_session(
            ctx,
            &user_id,
            request.device_id.as_deref(),
            request.initial_device_display_name.as_deref(),
            false,
            request.refresh_token,
        )
        .await?;
        response.access_token = Some(issued.access_token);
        response.device_id = Some(issued.device_id);
        response.refresh_token = issued.refresh_token;
    } else if let Some(device_id) = request.device_id.as_deref() {
        credentials::validate_device_id_for_user(ctx, &response.user_id, device_id).await?;
    }
    respond(response)
}

// ---------------------------------------------------------------------------
// requestTokenToRegisterEmail / requestTokenToRegisterMSISDN
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/register/email/requestToken` — requestTokenToRegisterEmail
///
/// Synapse: synapse/rest/client/register.py:EmailRegisterRequestTokenRestServlet.
/// The mail gateway is an explicit seam (`docs/design/RESOLVED.md`,
/// "network-seams"): with no gateway configured the request is refused with
/// the pinned error and no session row is written.
pub async fn request_token_to_register_email(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let request = parse::<request_registration_token_via_email::v3::Request>(request, &[])?;
    if !threepid::medium_available(ctx, "email") {
        return Err(bad_request("No email server is configured"));
    }
    let email = threepid::validate_email(&request.email)?;
    threepid::ensure_allowed(ctx, "email", &email)?;
    if let Some(next_link) = request.next_link.as_deref() {
        threepid::assert_valid_next_link(next_link)?;
    }
    if repo::accounts::get_user_id_by_threepid(&ctx.database, "email", &email)
        .await?
        .is_some()
    {
        return Err(threepid::threepid_in_use("Email"));
    }
    let sid = threepid::send_validation(
        ctx,
        &ValidationRequest {
            medium: "email",
            address: &email,
            client_secret: request.client_secret.as_str(),
            send_attempt: request.send_attempt.into(),
            next_link: request.next_link.as_deref(),
            session_id: None,
            purpose: Purpose::Register,
        },
    )
    .await?;
    let sid = ruma::OwnedSessionId::try_from(sid)
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    respond(request_registration_token_via_email::v3::Response::new(sid))
}

/// `POST /_matrix/client/v3/register/msisdn/requestToken` — requestTokenToRegisterMSISDN
///
/// Synapse: synapse/rest/client/register.py:MsisdnRegisterRequestTokenRestServlet.
/// SMS seam as above (Synapse's own message when no
/// `account_threepid_delegate_msisdn` is configured).
pub async fn request_token_to_register_msisdn(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let request = parse::<request_registration_token_via_msisdn::v3::Request>(request, &[])?;
    if !threepid::medium_available(ctx, "msisdn") {
        return Err(bad_request(
            "Registration by phone number is not supported on this homeserver",
        ));
    }
    let msisdn = threepid::canonicalise_msisdn(&request.country, &request.phone_number)?;
    threepid::ensure_allowed(ctx, "msisdn", &msisdn)?;
    if let Some(next_link) = request.next_link.as_deref() {
        threepid::assert_valid_next_link(next_link)?;
    }
    if repo::accounts::get_user_id_by_threepid(&ctx.database, "msisdn", &msisdn)
        .await?
        .is_some()
    {
        return Err(threepid::threepid_in_use("MSISDN"));
    }
    let sid = threepid::send_validation(
        ctx,
        &ValidationRequest {
            medium: "msisdn",
            address: &msisdn,
            client_secret: request.client_secret.as_str(),
            send_attempt: request.send_attempt.into(),
            next_link: request.next_link.as_deref(),
            session_id: None,
            purpose: Purpose::Register,
        },
    )
    .await?;
    let sid = ruma::OwnedSessionId::try_from(sid)
        .map_err(|error: ruma::IdParseError| ApiError::internal_error(error.to_string()))?;
    respond(request_registration_token_via_msisdn::v3::Response::new(
        sid,
    ))
}

// ---------------------------------------------------------------------------
// requestOpenIdToken
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/user/{userId}/openid/request_token` — requestOpenIdToken
///
/// Synapse: synapse/rest/client/openid.py:IdTokenServlet. A user may only mint
/// an OpenID token for themselves; the token is an `open_id_tokens` row that
/// logout never revokes (Synapse behaviour — expiry only).
pub async fn request_openid_token(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let user_id = path_arg(request.uri().path(), "/user/")?;
    let raw = request.clone();
    let request = parse::<request_openid_token::v3::Request>(request, &[&user_id])?;
    // Synapse `IdTokenServlet.on_POST` calls `get_user_by_req` with its
    // defaults: no guest, no expired, no locked account mints an OpenID token.
    let session =
        credentials::authenticate_with(ctx, &raw, credentials::AuthOptions::no_guests()).await?;
    if request.user_id != session.user_id {
        return Err(ApiError::forbidden(
            "Cannot request tokens for other users.",
        ));
    }

    // Synapse `random_string(24)`; an opaque token, expiring only.
    let token = credentials::random_token(&ctx.database, 24)
        .await
        .map_err(credentials::db_err)?;
    let expires_ms = OPEN_ID_TOKEN_EXPIRES.as_millis() as i64;
    repo::auth::insert_open_id_token(
        &ctx.database,
        &token,
        credentials::now_ms() + expires_ms,
        session.user_id.as_str(),
    )
    .await
    .map_err(credentials::db_err)?;

    respond(request_openid_token::v3::Response::new(
        token,
        TokenType::Bearer,
        ctx.config.server_name.clone(),
        OPEN_ID_TOKEN_EXPIRES,
    ))
}

// ---------------------------------------------------------------------------
// Shared registration checks
// ---------------------------------------------------------------------------

/// Synapse `RegistrationHandler.check_username`
/// (handlers/register.py:159-226).
///
/// `assigned_user_id` is the user this UIAA session already registered: the
/// name must agree with it rather than with the database. `guest_access_token`
/// is the guest-to-user upgrade credential: with it, the guest's own numeric
/// localpart and its existing row are the thing being claimed.
async fn check_username(
    ctx: &Ctx,
    localpart: &str,
    guest_access_token: Option<&str>,
    assigned_user_id: Option<&str>,
) -> Result<()> {
    if contains_invalid_mxid_characters(localpart) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::InvalidUsername,
            "User ID can only contain characters a-z, 0-9, or '=_-./+'",
        ));
    }
    if localpart.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::InvalidUsername,
            "User ID cannot be empty",
        ));
    }
    if localpart.starts_with('_') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::InvalidUsername,
            "User ID may not begin with _",
        ));
    }

    let user_id = format!("@{localpart}:{}", ctx.config.server_name);
    if let Some(assigned_user_id) = assigned_user_id {
        if user_id == assigned_user_id {
            return Ok(());
        }
        return Err(bad_request(
            "A different user ID has already been registered for this session",
        ));
    }

    // Synapse check_username:196 — an appservice's exclusive namespace is
    // reserved before anything else looks at the table.
    check_user_id_not_appservice_exclusive(ctx, &user_id, None).await?;

    if user_id.len() > MAX_USERID_LENGTH {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::InvalidUsername,
            format!("User ID may not be longer than {MAX_USERID_LENGTH} characters"),
        ));
    }

    let users = repo::accounts::get_users_by_id_case_insensitive(&ctx.database, &user_id).await?;
    if !users.is_empty() {
        if guest_access_token.is_none() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::UserInUse,
                "User ID already taken.",
            ));
        }
        // Synapse check_username:211-219: a taken name is claimable only by
        // the guest who already owns it.
        verify_guest_upgrade(&ctx.database, &user_id, guest_access_token).await?;
    }

    // Numeric localparts are the guest namespace (Synapse
    // `GUEST_USER_ID_PATTERN`) unless this *is* a guest upgrade.
    if guest_access_token.is_none()
        && !localpart.is_empty()
        && localpart.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::InvalidUsername,
            "Numeric user IDs are reserved for guest users.",
        ));
    }
    Ok(())
}

/// Synapse `RegistrationHandler.check_user_id_not_appservice_exclusive`
/// (handlers/register.py:680-706): a user id inside another application
/// service's exclusive namespace — or the server-notices MXID — is reserved.
/// `allowed_appservice` is the service doing `appservice_register`, which may
/// claim its own namespace.
///
/// The server-notices MXID half is a seam: this build's `Config` has no
/// `server_notices` section, so there is no reserved MXID to reject (see the
/// report's gap list).
async fn check_user_id_not_appservice_exclusive(
    ctx: &Ctx,
    user_id: &str,
    allowed_appservice: Option<&str>,
) -> Result<()> {
    let services = repo::appservice::list_app_services(&ctx.database)
        .await
        .map_err(credentials::db_err)?;
    for service in &services {
        if allowed_appservice == Some(service.id.as_str()) {
            continue;
        }
        if repo::appservice::is_interested_in_user_str(service, user_id)
            && repo::appservice::is_exclusive_user_str(service, user_id)
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Exclusive,
                "This user ID is reserved by an application service.",
            ));
        }
    }
    Ok(())
}

/// Synapse check_username:211-219: a `guest_access_token` may claim only the
/// guest account it already names — a real guest row at exactly `user_id`.
async fn verify_guest_upgrade(
    db: &impl shitpost_data::sea_orm::ConnectionTrait,
    user_id: &str,
    guest_access_token: Option<&str>,
) -> Result<()> {
    let no_credentials = || {
        ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::Forbidden,
            "Cannot register taken user ID without valid guest credentials for that user.",
        )
    };
    let Some(token) = guest_access_token else {
        return Err(no_credentials());
    };
    let Some(lookup) = repo::auth::get_user_by_access_token(db, token)
        .await
        .map_err(credentials::db_err)?
    else {
        return Err(no_credentials());
    };
    if !lookup.is_guest || lookup.user_id != user_id {
        return Err(no_credentials());
    }
    Ok(())
}

/// The single-transaction half of Synapse's `_register_user`
/// (storage registration.py:284): the users row, the profile row, and the
/// default display name all land inside `txn`. Returns the user id written.
async fn create_account_row(
    txn: &shitpost_data::sea_orm::DatabaseTransaction,
    server_name: &ruma::ServerName,
    localpart: &str,
    password_hash: Option<&str>,
    guest_access_token: Option<&str>,
    was_guest: bool,
) -> Result<String> {
    let user_id = if localpart.is_empty() {
        let generated = repo::accounts::generate_user_id(txn).await?;
        format!("@{generated}:{server_name}")
    } else {
        format!("@{localpart}:{server_name}")
    };
    if was_guest {
        // The guest's own row is the one being upgraded.
        verify_guest_upgrade(txn, &user_id, guest_access_token).await?;
    }
    repo::accounts::register_user(
        txn,
        &user_id,
        password_hash,
        !was_guest, // a guest upgrade keeps the profile it already has
        false,
        None,
        None,
        was_guest,
    )
    .await?;
    // Synapse defaults the display name to the localpart; a guest upgrade
    // leaves the profile alone.
    if !was_guest && !localpart.is_empty() {
        repo::accounts::set_profile_displayname(txn, &user_id, Some(localpart)).await?;
    }
    Ok(user_id)
}

/// True when `error` is the repo's `400 M_USER_IN_USE` — the only collision
/// Synapse's generated-localpart retry loop swallows.
fn is_user_in_use(error: &ApiError) -> bool {
    error.errcode().as_str() == "M_USER_IN_USE"
}

/// Synapse `types.contains_invalid_mxid_characters`: a-z, 0-9 and '=_-./+'.
fn contains_invalid_mxid_characters(localpart: &str) -> bool {
    !localpart.bytes().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'=' | b'_' | b'-' | b'.' | b'/' | b'+')
    })
}

/// Synapse `_complete_login`'s deactivated/locked checks.
///
/// `UserDeactivatedError` is `403 M_USER_DEACTIVATED`; `UserLockedError`
/// (`api/errors.py:323`) is `401 M_USER_LOCKED` with `soft_logout: true` in
/// the body — clients branch on `soft_logout` to distinguish "re-login" from
/// a hard failure, and the flag is not part of ruma's `ErrorKind::UserLocked`.
async fn reject_unusable_account(ctx: &Ctx, user_id: &str) -> Result<()> {
    if repo::accounts::get_user_deactivated_status(&ctx.database, user_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::UserDeactivated,
            "This account has been deactivated",
        ));
    }
    if repo::accounts::get_user_locked_status(&ctx.database, user_id).await? {
        return Err(credentials::user_locked_error());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    //! Each operation against SQLite in-memory, through the handler: request
    //! shape, response shape, and the error codes in one place.

    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;

    use serde_json::json;
    use shitpost_cluster::{Cluster, Directory, MemoryDirectory};
    use shitpost_core::config::{
        ClusterConfig, EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig,
        TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::*;

    /// Split a migration file the way `shitpost-data`'s own tests do: strip
    /// `--` line comments, then cut on `;`.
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

    /// In-memory SQLite with every migration applied. `max_connections(1)`: a
    /// `:memory:` database is per-connection, so the pool must not hand out a
    /// second one.
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../shitpost-data/src/migrations");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("migrations dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        assert!(
            !files.is_empty(),
            "no migration files under {}",
            dir.display()
        );
        for file in files {
            let sql = std::fs::read_to_string(&file).expect("read migration");
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("migration {} failed: {error}", file.display()));
            }
        }
        db
    }

    async fn test_ctx() -> Ctx {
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
            media: MediaConfig::default(),
            registration: RegistrationConfig {
                enable_registration: true,
                // The simple flow: `m.login.dummy` only. The token-requiring
                // flow is covered in `register_can_require_a_registration_token`.
                enable_registration_without_verification: true,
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
        Ctx::new(config, test_db().await).await.unwrap()
    }

    /// A travelling client mints at whichever edge it reaches. The prefix is
    /// the user's home, not the edge, so another edge routes the token back.
    #[tokio::test]
    async fn tokens_are_prefixed_by_the_users_home_region() {
        let mut ctx = test_ctx().await;
        let directory = Arc::new(MemoryDirectory::default());
        directory
            .create_user("@alice:example.org", "iad1")
            .await
            .unwrap();
        ctx.cluster = Some(Cluster::from_directory(
            ClusterConfig {
                region: Some("fra1".into()),
                node_id: Some("n1".into()),
                region_urls: BTreeMap::from([
                    ("fra1".into(), "http://fra1.invalid".into()),
                    ("iad1".into(), "http://iad1.invalid".into()),
                ]),
                ..Default::default()
            },
            directory.clone(),
        ));

        let (token, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        assert_eq!(user_id, "@alice:example.org");
        assert!(token.starts_with("syt_iad1_"), "{token}");
        assert_eq!(
            directory
                .token_region(&shitpost_cluster::token::hash(&token))
                .await
                .unwrap()
                .as_deref(),
            Some("iad1")
        );
    }

    fn post(path: &str, body: &JsonValue) -> HttpRequest<Bytes> {
        HttpRequest::builder()
            .method(http::Method::POST)
            .uri(path)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(body.to_string()))
            .unwrap()
    }

    fn get(path: &str) -> HttpRequest<Bytes> {
        HttpRequest::builder()
            .method(http::Method::GET)
            .uri(path)
            .body(Bytes::new())
            .unwrap()
    }

    fn authorized(request: HttpRequest<Bytes>, token: &str) -> HttpRequest<Bytes> {
        let (mut parts, body) = request.into_parts();
        parts.headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        http::Request::from_parts(parts, body)
    }

    /// `(status, body)` of a handler's response.
    async fn outcome(response: Response) -> (StatusCode, JsonValue) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = if body.is_empty() {
            JsonValue::Null
        } else {
            serde_json::from_slice(&body).unwrap_or(JsonValue::Null)
        };
        (status, json)
    }

    async fn ok_json(response: Response) -> JsonValue {
        let (status, json) = outcome(response).await;
        assert_eq!(status, StatusCode::OK, "body: {json}");
        json
    }

    /// The `error` field of a standard Matrix error body.
    fn message(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Standard(standard) => standard.message.clone(),
            ruma::api::error::ErrorBody::Json(_) | ruma::api::error::ErrorBody::NotJson { .. } => {
                panic!("expected a standard error body")
            }
        }
    }

    /// A UIAA failure's body is the bare `UiaaInfo` JSON.
    fn uiaa_json(error: &ApiError) -> JsonValue {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => value.clone(),
            _ => panic!("expected a UiaaInfo JSON body"),
        }
    }

    /// Register a user through the operation and return `(access_token, user_id)`.
    async fn register_user(ctx: &Ctx, localpart: &str, password: &str) -> (String, String) {
        let body = json!({
            "username": localpart,
            "password": password,
            "auth": { "type": "m.login.dummy" },
        });
        let json = ok_json(
            register(ctx, post("/_matrix/client/v3/register", &body))
                .await
                .unwrap(),
        )
        .await;
        (
            json["access_token"]
                .as_str()
                .expect("access token")
                .to_owned(),
            json["user_id"].as_str().expect("user id").to_owned(),
        )
    }

    // -- getAuthMetadata ----------------------------------------------------

    #[tokio::test]
    async fn get_auth_metadata_is_the_no_issuer_seam() {
        let error = get_auth_metadata(&test_ctx().await, get("/_matrix/client/v1/auth_metadata"))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error.errcode().as_str(), "M_UNRECOGNIZED");
        assert_eq!(
            message(&error),
            "Legacy authentication is in use on this homeserver."
        );
    }

    // -- registrationTokenValidity -----------------------------------------

    #[tokio::test]
    async fn registration_token_validity_reads_the_table() {
        let ctx = test_ctx().await;
        let json = ok_json(
            registration_token_validity(
                &ctx,
                get("/_matrix/client/v1/register/m.login.registration_token/validity?token=nope"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json, json!({ "valid": false }));

        repo::accounts::create_registration_token(&ctx.database, "tok", 8, None, None)
            .await
            .unwrap();
        let json = ok_json(
            registration_token_validity(
                &ctx,
                get("/_matrix/client/v1/register/m.login.registration_token/validity?token=tok"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json, json!({ "valid": true }));
    }

    #[tokio::test]
    async fn registration_token_validity_is_closed_when_registration_is() {
        let mut ctx = test_ctx().await;
        ctx.config.registration.enable_registration = false;
        let error = registration_token_validity(
            &ctx,
            get("/_matrix/client/v1/register/m.login.registration_token/validity?token=tok"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    // -- getLoginFlows -----------------------------------------------------

    #[tokio::test]
    async fn get_login_flows_advertises_password_token_and_appservice() {
        let json = ok_json(
            get_login_flows(&test_ctx().await, get("/_matrix/client/v3/login"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(json["flows"][0]["type"], "m.login.token");
        assert_eq!(json["flows"][0]["get_login_token"], true);
        assert_eq!(json["flows"][1]["type"], "m.login.password");
        assert_eq!(json["flows"][2]["type"], "m.login.application_service");
    }

    #[tokio::test]
    async fn get_login_flows_advertises_recaptcha_only_when_configured() {
        let mut ctx = test_ctx().await;
        ctx.config.recaptcha.site_key = Some("site".to_owned());
        ctx.config.recaptcha.secret = Some("secret".to_owned());
        let json = ok_json(
            get_login_flows(&ctx, get("/_matrix/client/v3/login"))
                .await
                .unwrap(),
        )
        .await;
        let flows = json["flows"].as_array().unwrap();
        let recaptcha = flows
            .iter()
            .position(|flow| flow["type"] == "m.login.recaptcha")
            .expect("recaptcha advertised");
        assert_eq!(flows[recaptcha]["public_key"], "site");
        assert_eq!(flows[recaptcha + 1]["type"], "m.login.application_service");
    }

    #[tokio::test]
    async fn login_with_recaptcha_requires_the_stage_and_verifies_it() {
        let mut ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        async fn verify(body: String) -> String {
            if body.contains("response=good") && body.contains("secret=sekret") {
                "{\"success\":true}".to_owned()
            } else {
                "{\"success\":false}".to_owned()
            }
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let app = axum::Router::new().route("/siteverify", axum::routing::post(verify));
            axum::serve(listener, app).await.unwrap()
        });
        ctx.config.recaptcha.site_key = Some("site".to_owned());
        ctx.config.recaptcha.secret = Some("sekret".to_owned());
        ctx.config.recaptcha.verify_url = format!("http://{addr}/siteverify");

        let body = json!({
            "type": "m.login.password",
            "identifier": { "type": "m.id.user", "user": "alice" },
            "password": "s3cret!",
        });
        let error = login(&ctx, post("/_matrix/client/v3/login", &body))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        let uiaa = uiaa_json(&error);
        let session = uiaa["session"].as_str().expect("session").to_owned();
        assert_eq!(uiaa["params"]["m.login.recaptcha"]["public_key"], "site");
        assert_eq!(uiaa["flows"], json!([{ "stages": ["m.login.recaptcha"] }]));

        let mut bad = body.clone();
        bad["auth"] = json!({
            "type": "m.login.recaptcha",
            "response": "bad",
            "session": session,
        });
        let error = login(&ctx, post("/_matrix/client/v3/login", &bad))
            .await
            .unwrap_err();
        let failed = uiaa_json(&error);
        assert_eq!(failed["errcode"], "M_CAPTCHA_INVALID");
        let mut good = body.clone();
        good["auth"] = json!({
            "type": "m.login.recaptcha",
            "response": "good",
            "session": session,
        });
        let json = ok_json(
            login(&ctx, post("/_matrix/client/v3/login", &good))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], "@alice:example.org");
    }

    #[tokio::test]
    async fn get_login_flows_honours_the_login_switches() {
        let mut ctx = test_ctx().await;
        ctx.config.auth.login_via_existing_enabled = false;
        let json = ok_json(
            get_login_flows(&ctx, get("/_matrix/client/v3/login"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(json["flows"][0]["type"], "m.login.password");
        assert!(
            json["flows"]
                .as_array()
                .unwrap()
                .iter()
                .all(|flow| flow["type"] != "m.login.token")
        );

        ctx.config.auth.password_enabled_for_login = false;
        let json = ok_json(
            get_login_flows(&ctx, get("/_matrix/client/v3/login"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(json["flows"][0]["type"], "m.login.application_service");
        assert_eq!(json["flows"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn generate_login_token_and_password_login_follow_their_switches() {
        let mut ctx = test_ctx().await;
        let user = register_user(&ctx, "alice", "s3cret!").await;
        ctx.config.auth.login_via_existing_enabled = false;
        let error = generate_login_token(
            &ctx,
            authorized(
                post("/_matrix/client/v1/login/get_token", &json!({})),
                &user.0,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(
            message(&error),
            "Logging in with login tokens is disabled on this server"
        );

        ctx.config.auth.password_enabled_for_login = false;
        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({
                    "type": "m.login.password",
                    "identifier": { "type": "m.id.user", "user": "alice" },
                    "password": "s3cret!",
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(message(&error), "Password login has been disabled");

        // SSO-style token login still works with the password switch off.
        let token = credentials::create_login_token_for_user_id(
            &ctx,
            &user.1,
            Duration::from_secs(60),
            None,
            None,
        )
        .await
        .unwrap();
        ctx.config.auth.login_via_existing_enabled = true;
        let response = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({ "type": "m.login.token", "token": token }),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn sso_session_marker_round_trips_and_keeps_client_params() {
        let marked = with_uia_session("https://client.example/app?a=1#frag", "sess");
        assert_eq!(
            marked,
            "https://client.example/app?a=1&org.shitpost.uia_session=sess#frag"
        );
        let (stripped, session) = take_uia_session(
            "https://client.example/app?a=1&org.shitpost.uia_session=sess&loginToken=t#frag",
        );
        assert_eq!(session.as_deref(), Some("sess"));
        assert_eq!(stripped, "https://client.example/app?a=1&loginToken=t#frag");
        assert_eq!(
            query_value("a=1&session=s2", "session").as_deref(),
            Some("s2")
        );
    }

    // -- redirectToSSO / redirectToIdP -------------------------------------

    #[tokio::test]
    async fn sso_redirects_are_the_no_provider_seam() {
        let ctx = test_ctx().await;
        let error = redirect_to_sso(
            &ctx,
            get("/_matrix/client/v3/login/sso/redirect?redirectUrl=x"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(message(&error), "No SSO provider configured");

        let error = redirect_to_id_p(
            &ctx,
            get("/_matrix/client/v3/login/sso/redirect/oidc?redirectUrl=x"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(message(&error), "No SSO provider configured");
    }

    const SIGNING_KEY: &str = include_str!("../tests/fixtures/idp-signing.pem");
    const SIGNING_N: &str = "oJPq1fRY96qY77xUnJD9fF73CZJ0t0jD3Kq6zs1UGfM9aM4dcHmTr4hngw5lOFSN_EuGTOaQURgT5bA1dTitrbWLR0DDKtCqtkW9hbjhXGIhtGfnW6-sfV_8bTG8F3TIBFOxK30T7VCUcxliCgnaQ-6k7cRr5hhRQj5_hxFNIx0ZjLV2-GC1tidRsT5BzcRHUCFqfAsWQQw7siMLOsOjt4ODhOMpmliSYvv7M0H-M07-f6A2skedwEBQymm73BJu-Nqc_rXRtTvdxmIL_REVkGZKSlJ_vHuaInwMoKe9i2M43Kxp4Y0x3p_tbNwiEZajy4v-NBXU4hS_a5PLD7KgJw";
    const E: &str = "AQAB";
    const OP_CLIENT_ID: &str = "matrix-client";

    #[derive(Clone)]
    struct Op {
        issuer: String,
        /// The nonce each issued authorization code must come back with.
        codes: Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
    }

    async fn op_discovery(
        axum::extract::State(op): axum::extract::State<Op>,
    ) -> axum::Json<JsonValue> {
        axum::Json(json!({
            "issuer": op.issuer,
            "authorization_endpoint": format!("{}/authorize", op.issuer),
            "token_endpoint": format!("{}/token", op.issuer),
            "jwks_uri": format!("{}/jwks", op.issuer),
        }))
    }

    async fn op_jwks() -> axum::Json<JsonValue> {
        axum::Json(json!({ "keys": [{
            "kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256",
            "n": SIGNING_N, "e": E,
        }] }))
    }

    async fn op_token(
        axum::extract::State(op): axum::extract::State<Op>,
        axum::extract::Form(form): axum::extract::Form<std::collections::HashMap<String, String>>,
    ) -> axum::Json<JsonValue> {
        let code = form.get("code").cloned().unwrap_or_default();
        let nonce = op.codes.lock().unwrap().remove(&code).unwrap_or_default();
        let now = credentials::now_ms() / 1000;
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("test".to_owned());
        let payload = json!({
            "iss": op.issuer,
            "aud": OP_CLIENT_ID,
            "sub": "subject-1",
            "nonce": nonce,
            "exp": now + 300,
            "iat": now,
            "preferred_username": "alice",
        });
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(SIGNING_KEY.as_bytes()).unwrap();
        let id_token = jsonwebtoken::encode(&header, &payload, &key).unwrap();
        axum::Json(json!({ "id_token": id_token, "token_type": "Bearer" }))
    }

    /// A local OP: discovery, JWKS, and a token endpoint that signs with a real
    /// RS256 key, so the callback path runs for real.
    async fn start_op() -> Op {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let op = Op {
            issuer: format!("http://{}", address),
            codes: Arc::default(),
        };
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(op_discovery),
            )
            .route("/jwks", axum::routing::get(op_jwks))
            .route("/token", axum::routing::post(op_token))
            .with_state(op.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        op
    }

    #[tokio::test]
    async fn sso_redirect_preserves_the_action_for_the_callback() {
        let mut ctx = test_ctx().await;
        let op = start_op().await;
        ctx.config.idp.oidc_issuer = Some(op.issuer.clone());
        ctx.config.idp.client_id = OP_CLIENT_ID.to_owned();
        ctx.config.idp.auto_provision = true;
        ctx.config.idp.redirect_base = "https://client.example".to_owned();
        let client = "https://client.example/app?x=1";
        let redirect_url = crate::idp::url_encode(client);

        // Default, both actions: the IdP leg carries the state, and the
        // callback hands the client back its URL with the action preserved.
        for (index, (query, expected)) in [
            ("", client.to_owned()),
            ("&action=login", format!("{client}&action=login")),
            ("&action=register", format!("{client}&action=register")),
        ]
        .into_iter()
        .enumerate()
        {
            let response = redirect_to_sso(
                &ctx,
                get(&format!(
                    "/_matrix/client/v3/login/sso/redirect?redirectUrl={redirect_url}{query}"
                )),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::FOUND, "{query}");
            let location = response.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .to_owned();
            assert!(
                location.starts_with(&format!("{}/authorize?", op.issuer)),
                "{location}"
            );

            let params = location.split_once('?').unwrap().1;
            let state = query_value(params, "state").unwrap();
            let nonce = query_value(params, "nonce").unwrap();
            let code = format!("code-{index}");
            op.codes.lock().unwrap().insert(code.clone(), nonce);

            let response = sso_callback(
                &ctx,
                get(&format!(
                    "/_matrix/client/v3/login/sso/callback/oidc?code={code}&state={state}"
                )),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::FOUND, "{query}");
            let returned = response.headers()[header::LOCATION].to_str().unwrap();
            let expected = format!("{expected}&loginToken=");
            assert!(returned.starts_with(&expected), "{query}: {returned}");
        }

        // The per-provider endpoint takes the same path.
        let response = redirect_to_id_p(
            &ctx,
            get(&format!(
                "/_matrix/client/v3/login/sso/redirect/oidc?redirectUrl={redirect_url}&action=register"
            )),
        )
        .await
        .unwrap();
        let location = response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let params = location.split_once('?').unwrap().1;
        let state = query_value(params, "state").unwrap();
        let nonce = query_value(params, "nonce").unwrap();
        op.codes
            .lock()
            .unwrap()
            .insert("code-idp".to_owned(), nonce);

        let response = sso_callback(
            &ctx,
            get(&format!(
                "/_matrix/client/v3/login/sso/callback/oidc?code=code-idp&state={state}"
            )),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        let returned = response.headers()[header::LOCATION].to_str().unwrap();
        let expected = format!("{client}&action=register&loginToken=");
        assert!(returned.starts_with(&expected), "{returned}");
    }

    #[tokio::test]
    async fn sso_redirect_accepts_a_client_on_another_origin() {
        let mut ctx = test_ctx().await;
        let op = start_op().await;
        ctx.config.idp.oidc_issuer = Some(op.issuer.clone());
        ctx.config.idp.client_id = OP_CLIENT_ID.to_owned();
        ctx.config.idp.auto_provision = true;
        ctx.config.idp.redirect_base = "https://client.example".to_owned();
        // Not the configured origin: the client's own URL still wins.
        let client = "https://other.example/app?x=1";

        let response = redirect_to_sso(
            &ctx,
            get(&format!(
                "/_matrix/client/v3/login/sso/redirect?redirectUrl={}&action=login",
                crate::idp::url_encode(client)
            )),
        )
        .await
        .unwrap();
        let location = response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let params = location.split_once('?').unwrap().1;
        let state = query_value(params, "state").unwrap();
        let nonce = query_value(params, "nonce").unwrap();
        op.codes
            .lock()
            .unwrap()
            .insert("code-foreign".to_owned(), nonce);

        let response = sso_callback(
            &ctx,
            get(&format!(
                "/_matrix/client/v3/login/sso/callback/oidc?code=code-foreign&state={state}"
            )),
        )
        .await
        .unwrap();
        let returned = response.headers()[header::LOCATION].to_str().unwrap();
        let expected = format!("{client}&action=login&loginToken=");
        assert!(returned.starts_with(&expected), "{returned}");
    }

    #[tokio::test]
    async fn sso_redirect_rejects_an_unknown_action() {
        let mut ctx = test_ctx().await;
        ctx.config.idp.oidc_issuer = Some("https://op.example".to_owned());
        ctx.config.idp.client_id = OP_CLIENT_ID.to_owned();

        for path in [
            "/_matrix/client/v3/login/sso/redirect",
            "/_matrix/client/v3/login/sso/redirect/oidc",
        ] {
            let error = redirect_to_sso(&ctx, get(&format!("{path}?redirectUrl=x&action=bogus")))
                .await
                .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
            assert_eq!(message(&error), "Unknown action bogus");
        }

        // A relative or non-http redirect URL falls back to `redirect_base`.
        ctx.config.idp.redirect_base = "https://client.example".to_owned();
        assert_eq!(
            crate::idp::resolve_redirect(&ctx, "/app"),
            "https://client.example"
        );
        assert_eq!(
            crate::idp::resolve_redirect(&ctx, "javascript:alert(1)"),
            "https://client.example"
        );
        // `://` alone would let a javascript scheme through to the browser.
        assert_eq!(
            crate::idp::resolve_redirect(&ctx, "javascript://example.org/%0Aalert(1)"),
            "https://client.example"
        );
        assert_eq!(
            crate::idp::resolve_redirect(&ctx, "https://other.example/app"),
            "https://other.example/app"
        );
    }

    // -- checkUsernameAvailability -----------------------------------------

    #[tokio::test]
    async fn username_availability_reports_taken_names() {
        let ctx = test_ctx().await;
        let json = ok_json(
            check_username_availability(
                &ctx,
                get("/_matrix/client/v3/register/available?username=alice"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json, json!({ "available": true }));

        register_user(&ctx, "alice", "s3cret!").await;
        let error = check_username_availability(
            &ctx,
            get("/_matrix/client/v3/register/available?username=alice"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_USER_IN_USE");

        // Invalid characters are M_INVALID_USERNAME, not "taken".
        let error = check_username_availability(
            &ctx,
            get("/_matrix/client/v3/register/available?username=BAD"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_USERNAME");
    }

    // -- login -------------------------------------------------------------

    #[tokio::test]
    async fn password_login_mints_a_token_and_a_device() {
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;

        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                        "initial_device_display_name": "test",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], "@alice:example.org");
        assert!(json["access_token"].as_str().unwrap().len() >= 24);
        assert!(json["device_id"].as_str().is_some());
        assert_eq!(json["home_server"], "example.org");
        // No refresh token was asked for.
        assert!(json.get("refresh_token").is_none());
    }

    #[tokio::test]
    async fn login_carries_the_configured_well_known() {
        let mut ctx = test_ctx().await;
        ctx.config.public_base_url = Some("https://matrix.example.org".to_owned());
        ctx.config.well_known.identity_server = Some("https://id.example.org".to_owned());
        register_user(&ctx, "alice", "s3cret!").await;

        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(
            json["well_known"]["m.homeserver"]["base_url"],
            "https://matrix.example.org"
        );
        assert_eq!(
            json["well_known"]["m.identity_server"]["base_url"],
            "https://id.example.org"
        );
    }

    #[tokio::test]
    async fn login_without_a_type_is_missing_param() {
        // MSC3757: no fallback to password any more.
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({
                    "identifier": { "type": "m.id.user", "user": "alice" },
                    "password": "s3cret!",
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_MISSING_PARAM");
        assert_eq!(message(&error), "Missing 'type' key");
    }

    #[tokio::test]
    async fn wrong_password_is_403_invalid_username_or_password() {
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({
                    "type": "m.login.password",
                    "identifier": { "type": "m.id.user", "user": "alice" },
                    "password": "wrong",
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
        assert_eq!(message(&error), credentials::INVALID_CREDENTIALS);
    }

    #[tokio::test]
    async fn login_can_ask_for_a_refresh_token() {
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "ALICE" },
                        "password": "s3cret!",
                        "refresh_token": true,
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(json["refresh_token"].as_str().is_some());
    }

    // -- generateLoginToken + m.login.token --------------------------------

    #[tokio::test]
    async fn generate_login_token_is_uiaa_then_a_one_shot_token() {
        let ctx = test_ctx().await;
        let (token, user_id) = register_user(&ctx, "alice", "s3cret!").await;

        // First attempt is UIAA: the body is a bare UiaaInfo naming the session.
        let error = generate_login_token(
            &ctx,
            authorized(
                post("/_matrix/client/v1/login/get_token", &json!({})),
                &token,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        let body = uiaa_json(&error);
        assert_eq!(body["flows"][0]["stages"][0], "m.login.password");
        let session = body["session"].as_str().expect("session").to_owned();

        // Present the password stage; the operation completes.
        let json = ok_json(
            generate_login_token(
                &ctx,
                authorized(
                    post(
                        "/_matrix/client/v1/login/get_token",
                        &json!({
                            "auth": {
                                "type": "m.login.password",
                                "session": session,
                                "identifier": { "type": "m.id.user", "user": "alice" },
                                "password": "s3cret!",
                            }
                        }),
                    ),
                    &token,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["expires_in_ms"], 5 * 60 * 1000);
        let login_token = json["login_token"]
            .as_str()
            .expect("login token")
            .to_owned();

        // And it logs in exactly once.
        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({ "type": "m.login.token", "token": login_token }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], user_id);
    }

    #[tokio::test]
    async fn generate_login_token_needs_a_token() {
        let error = generate_login_token(
            &test_ctx().await,
            post("/_matrix/client/v1/login/get_token", &json!({})),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
    }

    #[tokio::test]
    async fn a_login_token_can_only_be_spent_once() {
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let login_token = credentials::create_login_token_for_user_id(
            &ctx,
            "@alice:example.org",
            Duration::from_secs(60),
            None,
            None,
        )
        .await
        .unwrap();

        let body = json!({ "type": "m.login.token", "token": login_token });
        ok_json(
            login(&ctx, post("/_matrix/client/v3/login", &body))
                .await
                .unwrap(),
        )
        .await;
        let error = login(&ctx, post("/_matrix/client/v3/login", &body))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        let ruma::api::error::ErrorBody::Json(body) = &error.0.body else {
            panic!("expected the M_LOGIN_TOKEN_ALREADY_USED body");
        };
        assert_eq!(body["errcode"], "M_LOGIN_TOKEN_ALREADY_USED");
        assert_eq!(body["error"], "Login token has already been used");
    }

    #[tokio::test]
    async fn an_expired_login_token_is_401_login_token_expired() {
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let login_token = credentials::create_login_token_for_user_id(
            &ctx,
            "@alice:example.org",
            Duration::ZERO,
            None,
            None,
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;

        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({ "type": "m.login.token", "token": login_token }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        let ruma::api::error::ErrorBody::Json(body) = &error.0.body else {
            panic!("expected the M_LOGIN_TOKEN_EXPIRED body");
        };
        assert_eq!(body["errcode"], "M_LOGIN_TOKEN_EXPIRED");
        assert_eq!(body["error"], "Login token has expired");
    }

    // -- logout / logout_all -----------------------------------------------

    #[tokio::test]
    async fn logout_revokes_the_device_token() {
        let ctx = test_ctx().await;
        let (token, _) = register_user(&ctx, "alice", "s3cret!").await;
        ok_json(
            logout(
                &ctx,
                authorized(post("/_matrix/client/v3/logout", &json!({})), &token),
            )
            .await
            .unwrap(),
        )
        .await;
        // The token is gone: anything requiring it is M_UNKNOWN_TOKEN.
        let error = logout(
            &ctx,
            authorized(post("/_matrix/client/v3/logout", &json!({})), &token),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
    }

    #[tokio::test]
    async fn logout_all_clears_every_device() {
        let ctx = test_ctx().await;
        let (token, _) = register_user(&ctx, "alice", "s3cret!").await;
        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        let second = json["access_token"].as_str().unwrap().to_owned();

        ok_json(
            logout_all(
                &ctx,
                authorized(post("/_matrix/client/v3/logout/all", &json!({})), &token),
            )
            .await
            .unwrap(),
        )
        .await;
        for dead in [&token, &second] {
            let error = logout(
                &ctx,
                authorized(post("/_matrix/client/v3/logout", &json!({})), dead),
            )
            .await
            .unwrap_err();
            assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        }
    }

    #[tokio::test]
    async fn logout_runs_the_full_device_cascade() {
        let ctx = test_ctx().await;
        let (token, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        let user = ruma::OwnedUserId::try_from(user_id.as_str()).unwrap();
        let device = repo::auth::get_user_by_access_token(&ctx.database, &token)
            .await
            .unwrap()
            .expect("token")
            .device_id
            .expect("device");
        let typed_device = ruma::OwnedDeviceId::from(device.as_str());

        // Per-device state the cascade owns: e2e keys, a queued to-device
        // message, and a pusher bound to the device.
        let dict = |value: JsonValue| value.as_object().cloned().unwrap();
        repo::keys::set_e2e_device_keys(
            &ctx.database,
            &user_id,
            &device,
            1,
            &dict(json!({"algorithms": []})),
        )
        .await
        .unwrap();
        let mut by_user = BTreeMap::new();
        let mut by_device = BTreeMap::new();
        by_device.insert(typed_device.clone(), dict(json!({"type": "m.room_key"})));
        by_user.insert(user.clone(), by_device);
        let txn = ctx.database.begin().await.unwrap();
        repo::to_device::add_local_messages_from_client_to_device_inbox(&txn, &by_user, "master")
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let txn = ctx.database.begin().await.unwrap();
        repo::push::add_pusher(
            &txn,
            &user_id,
            "http",
            "app",
            "App",
            "Device",
            "key",
            1,
            None,
            None,
            0,
            "",
            true,
            Some(&device),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        ok_json(
            logout(
                &ctx,
                authorized(post("/_matrix/client/v3/logout", &json!({})), &token),
            )
            .await
            .unwrap(),
        )
        .await;

        assert!(
            repo::devices::get_devices_by_user(&ctx.database, &user)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            repo::keys::get_e2e_device_keys_for_cs_api(
                &ctx.database,
                [(user_id.clone(), Some(device.clone()))],
            )
            .await
            .unwrap()
            .is_empty()
        );
        let (messages, _) = repo::to_device::get_messages_for_device(
            &ctx.database,
            &user,
            &typed_device,
            0,
            i64::MAX,
            100,
        )
        .await
        .unwrap();
        assert!(messages.is_empty());
        assert!(
            repo::push::get_pushers_by_user_id(&ctx.database, &user_id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn logout_all_runs_the_cascade_for_every_device() {
        let ctx = test_ctx().await;
        let (token, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        let user = ruma::OwnedUserId::try_from(user_id.as_str()).unwrap();
        let device = repo::auth::get_user_by_access_token(&ctx.database, &token)
            .await
            .unwrap()
            .expect("token")
            .device_id
            .expect("device");
        let dict = |value: JsonValue| value.as_object().cloned().unwrap();
        repo::keys::set_e2e_device_keys(
            &ctx.database,
            &user_id,
            &device,
            1,
            &dict(json!({"algorithms": []})),
        )
        .await
        .unwrap();

        ok_json(
            logout_all(
                &ctx,
                authorized(post("/_matrix/client/v3/logout/all", &json!({})), &token),
            )
            .await
            .unwrap(),
        )
        .await;

        assert!(
            repo::devices::get_devices_by_user(&ctx.database, &user)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            repo::keys::get_e2e_device_keys_for_cs_api(&ctx.database, [(user_id, Some(device))])
                .await
                .unwrap()
                .is_empty()
        );
    }

    // -- refresh -----------------------------------------------------------

    #[tokio::test]
    async fn refresh_rotates_and_revokes_on_reuse() {
        let ctx = test_ctx().await;
        let (_, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                        "refresh_token": true,
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        let old_refresh = json["refresh_token"].as_str().unwrap().to_owned();

        let json = ok_json(
            refresh(
                &ctx,
                post(
                    "/_matrix/client/v3/refresh",
                    &json!({ "refresh_token": old_refresh }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        let new_access = json["access_token"].as_str().unwrap().to_owned();
        let new_refresh = json["refresh_token"].as_str().unwrap().to_owned();

        // MSC2918: the old refresh token stays good until the NEW access token
        // (or the new refresh token) is used. Presenting the new access token
        // is what revokes it.
        ok_json(
            request_openid_token(
                &ctx,
                authorized(
                    post(
                        &format!("/_matrix/client/v3/user/{user_id}/openid/request_token"),
                        &json!({}),
                    ),
                    &new_access,
                ),
            )
            .await
            .unwrap(),
        )
        .await;

        let error = refresh(
            &ctx,
            post(
                "/_matrix/client/v3/refresh",
                &json!({ "refresh_token": old_refresh }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        assert!(unknown_token_soft_logout(&error));

        // The live refresh token keeps working.
        let json = ok_json(
            refresh(
                &ctx,
                post(
                    "/_matrix/client/v3/refresh",
                    &json!({ "refresh_token": new_refresh }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(json["access_token"].as_str().is_some());
    }

    /// The `soft_logout` flag of an `M_UNKNOWN_TOKEN` body.
    fn unknown_token_soft_logout(error: &ApiError) -> bool {
        match &error.0.body {
            ruma::api::error::ErrorBody::Standard(standard) => match &standard.kind {
                ErrorKind::UnknownToken(data) => data.soft_logout,
                other => panic!("expected an unknown-token error, got {other:?}"),
            },
            _ => panic!("expected a standard error body"),
        }
    }

    #[tokio::test]
    async fn refresh_with_an_unknown_token_is_401_soft_logout() {
        let error = refresh(
            &test_ctx().await,
            post(
                "/_matrix/client/v3/refresh",
                &json!({ "refresh_token": "nope" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        assert!(unknown_token_soft_logout(&error));
    }

    #[tokio::test]
    async fn refresh_with_an_expired_token_is_401_soft_logout() {
        let ctx = test_ctx().await;
        let (_, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                        "refresh_token": true,
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        let refresh_token = json["refresh_token"].as_str().unwrap().to_owned();
        ctx.database
            .execute_unprepared(&format!(
                "UPDATE refresh_tokens SET expiry_ts = 1 WHERE user_id = '{user_id}'"
            ))
            .await
            .unwrap();

        let error = refresh(
            &ctx,
            post(
                "/_matrix/client/v3/refresh",
                &json!({ "refresh_token": &refresh_token }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        assert!(unknown_token_soft_logout(&error));
    }

    /// A `Ctx` whose rate-limit store is reachable, or `None` when no Redis is
    /// configured for the test run (the limit is hardening, and is skipped
    /// without one).
    async fn redis_ctx() -> Option<Ctx> {
        let url = std::env::var("SHITPOST_TEST_REDIS_URL")
            .unwrap_or_else(|_| "redis://127.0.0.1:6379".to_owned());
        let mut ctx = test_ctx().await;
        ctx.temp = shitpost_ephemeral::Temp::connect(Some(&url)).await.ok()?;
        // A fresh namespace per run: the bucket is keyed on user + device and
        // the database (and so the device id) is new, but the token prefix
        // makes collisions with leftovers impossible.
        Some(ctx)
    }

    #[tokio::test]
    async fn refresh_is_rate_limited_per_device_with_retry_after() {
        let Some(ctx) = redis_ctx().await else {
            return;
        };
        register_user(&ctx, "alice", "s3cret!").await;
        let json = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                        "refresh_token": true,
                        "device_id": "RATE-LIMITED",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        let mut refresh_token = json["refresh_token"].as_str().unwrap().to_owned();

        let mut limited = None;
        // Each rotation spends one unit; the bucket leaks slowly, so allow
        // slack before the refused call.
        for _ in 0..RC_REFRESH.burst_count * 2 {
            match refresh(
                &ctx,
                post(
                    "/_matrix/client/v3/refresh",
                    &json!({ "refresh_token": &refresh_token }),
                ),
            )
            .await
            {
                Ok(response) => {
                    let json = ok_json(response).await;
                    refresh_token = json["refresh_token"].as_str().unwrap().to_owned();
                }
                Err(error) if error.0.status_code == StatusCode::TOO_MANY_REQUESTS => {
                    limited = Some(error);
                    break;
                }
                Err(error) => panic!("unexpected error: {error:?}"),
            }
        }
        let error = limited.expect("the bucket runs out");
        assert_eq!(error.errcode().as_str(), "M_LIMIT_EXCEEDED");
        let response = error.0.try_into_http_response::<Vec<u8>>().unwrap();
        assert!(response.headers().contains_key(http::header::RETRY_AFTER));

        // Another device's bucket is independent.
        let other = ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                        "refresh_token": true,
                        "device_id": "OTHER",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        let other_refresh = other["refresh_token"].as_str().unwrap().to_owned();
        ok_json(
            refresh(
                &ctx,
                post(
                    "/_matrix/client/v3/refresh",
                    &json!({ "refresh_token": other_refresh }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
    }

    // -- device id ---------------------------------------------------------

    #[tokio::test]
    async fn login_rejects_a_device_id_over_512_characters() {
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({
                    "type": "m.login.password",
                    "identifier": { "type": "m.id.user", "user": "alice" },
                    "password": "s3cret!",
                    "device_id": "d".repeat(513),
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn login_rejects_a_device_id_shadowing_a_cross_signing_key() {
        let ctx = test_ctx().await;
        let (_, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        for (index, key_type) in ["master", "self_signing"].into_iter().enumerate() {
            let key = json!({
                "user_id": user_id,
                "usage": [key_type],
                "keys": { "ed25519:SIGNING": "OrN0u4n8n0aA4lIduFQd7TUQz0dQeP0l+" },
            });
            repo::keys::set_e2e_cross_signing_key(
                &ctx.database,
                &user_id,
                key_type,
                key.as_object().unwrap(),
                index as i64 + 1,
            )
            .await
            .unwrap();

            let error = login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                        "device_id": "SIGNING",
                    }),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST, "{key_type}");
            assert_eq!(message(&error), "Device ID SIGNING is already in use");
        }

        // A device id that only shares the key's algorithm part is fine.
        ok_json(
            login(
                &ctx,
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.password",
                        "identifier": { "type": "m.id.user", "user": "alice" },
                        "password": "s3cret!",
                        "device_id": "ed25519",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
    }

    #[tokio::test]
    async fn registration_rejects_an_over_long_device_id() {
        // Registration and login share `issue_session`; this pins the
        // registration leg of the device-id validation too. (A brand-new
        // account has no cross-signing keys yet, so the length half is the
        // observable one here.)
        let ctx = test_ctx().await;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "bob",
                    "password": "s3cret!",
                    "auth": { "type": "m.login.dummy" },
                    "device_id": "d".repeat(513),
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(
            message(&error),
            "device_id cannot be longer than 512 characters."
        );
    }

    #[tokio::test]
    async fn a_requested_device_id_is_validated_even_with_inhibit_login() {
        // No login mints no device, but a bad id must still be reported
        // (Synapse `check_device_id` runs before the branch).
        let ctx = test_ctx().await;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "bob",
                    "password": "s3cret!",
                    "auth": { "type": "m.login.dummy" },
                    "device_id": "d".repeat(513),
                    "inhibit_login": true,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(
            message(&error),
            "device_id cannot be longer than 512 characters."
        );

        // The application-service registration leg does the same.
        seed_appservice(
            &ctx,
            "bridge",
            "as-token",
            "@bridge:example.org",
            r#"{"users": [{"regex": "@bridge.*:example.org", "exclusive": true}]}"#,
        )
        .await;
        let error = register(
            &ctx,
            authorized(
                post(
                    "/_matrix/client/v3/register",
                    &json!({
                        "type": "m.login.application_service",
                        "username": "bridge_bot",
                        "device_id": "d".repeat(513),
                        "inhibit_login": true,
                    }),
                ),
                "as-token",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn device_display_names_are_capped_at_every_session_minter() {
        let too_long = "d".repeat(credentials::MAX_DEVICE_DISPLAY_NAME_LEN + 1);
        let too_long_message = format!(
            "Device display name is too long (max {})",
            credentials::MAX_DEVICE_DISPLAY_NAME_LEN
        );

        // login
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({
                    "type": "m.login.password",
                    "identifier": { "type": "m.id.user", "user": "alice" },
                    "password": "s3cret!",
                    "initial_device_display_name": too_long,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_TOO_LARGE");
        assert_eq!(message(&error), too_long_message);

        // registration
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "bob",
                    "password": "s3cret!",
                    "auth": { "type": "m.login.dummy" },
                    "initial_device_display_name": too_long,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(message(&error), too_long_message);

        // guest registration
        let mut guest_ctx = test_ctx().await;
        guest_ctx.config.guest.allow_guest_access = true;
        let error = register(
            &guest_ctx,
            post(
                "/_matrix/client/v3/register?kind=guest",
                &json!({ "initial_device_display_name": too_long }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(message(&error), too_long_message);

        // application-service registration
        seed_appservice(
            &ctx,
            "bridge",
            "as-token",
            "@bridge:example.org",
            r#"{"users": [{"regex": "@bridge.*:example.org", "exclusive": true}]}"#,
        )
        .await;
        let error = register(
            &ctx,
            authorized(
                post(
                    "/_matrix/client/v3/register",
                    &json!({
                        "type": "m.login.application_service",
                        "username": "bridge_bot",
                        "initial_device_display_name": too_long,
                    }),
                ),
                "as-token",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(message(&error), too_long_message);
    }

    // -- register ----------------------------------------------------------

    #[tokio::test]
    async fn register_returns_the_account_and_a_session() {
        let ctx = test_ctx().await;
        let json = ok_json(
            register(
                &ctx,
                post(
                    "/_matrix/client/v3/register",
                    &json!({
                        "username": "Alice",
                        "password": "s3cret!",
                        "auth": { "type": "m.login.dummy" },
                        "initial_device_display_name": "test",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        // Usernames are case-insensitive and stored lowercased.
        assert_eq!(json["user_id"], "@alice:example.org");
        assert!(json["access_token"].as_str().is_some());
        assert!(json["device_id"].as_str().is_some());
    }

    #[tokio::test]
    async fn register_without_auth_is_the_uiaa_dance() {
        let ctx = test_ctx().await;
        let request = post(
            "/_matrix/client/v3/register",
            &json!({ "username": "alice", "password": "s3cret!" }),
        );
        let error = register(&ctx, request).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        let body = uiaa_json(&error);
        assert_eq!(body["flows"], json!([{ "stages": ["m.login.dummy"] }]));
        let session = body["session"].as_str().unwrap().to_owned();

        // Completing the stage finishes the registration — and the password
        // from the first attempt is remembered in the session.
        let json = ok_json(
            register(
                &ctx,
                post(
                    "/_matrix/client/v3/register",
                    &json!({
                        "auth": { "type": "m.login.dummy", "session": session },
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], "@alice:example.org");
    }

    #[tokio::test]
    async fn register_can_require_a_registration_token() {
        let mut ctx = test_ctx().await;
        ctx.config
            .registration
            .enable_registration_without_verification = false;
        repo::accounts::create_registration_token(&ctx.database, "tok", 8, None, None)
            .await
            .unwrap();

        // The flow demands the token stage first.
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({ "username": "alice", "password": "s3cret!" }),
            ),
        )
        .await
        .unwrap_err();
        let body = uiaa_json(&error);
        assert_eq!(
            body["flows"],
            json!([{ "stages": ["m.login.registration_token", "m.login.dummy"] }])
        );
        let session = body["session"].as_str().unwrap().to_owned();

        // Wrong token: the stage failure merges M_UNAUTHORIZED into the 401.
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "auth": {
                        "type": "m.login.registration_token",
                        "session": session,
                        "token": "wrong",
                    }
                }),
            ),
        )
        .await
        .unwrap_err();
        let body = uiaa_json(&error);
        assert_eq!(body["errcode"], "M_UNAUTHORIZED");
        assert_eq!(body["error"], "Invalid registration token");

        // The real token, then the dummy stage, completes the flow.
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "auth": {
                        "type": "m.login.registration_token",
                        "session": session,
                        "token": "tok",
                    }
                }),
            ),
        )
        .await
        .unwrap_err();
        let body = uiaa_json(&error);
        assert_eq!(body["completed"], json!(["m.login.registration_token"]));
        let json = ok_json(
            register(
                &ctx,
                post(
                    "/_matrix/client/v3/register",
                    &json!({
                        "auth": { "type": "m.login.dummy", "session": session },
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], "@alice:example.org");
    }

    #[tokio::test]
    async fn register_refuses_taken_and_invalid_names() {
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "alice",
                    "password": "s3cret!",
                    "auth": { "type": "m.login.dummy" },
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_USER_IN_USE");

        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "12345",
                    "password": "s3cret!",
                    "auth": { "type": "m.login.dummy" },
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_INVALID_USERNAME");
    }

    #[tokio::test]
    async fn guest_registration_is_refused_when_guest_access_is_disabled() {
        // Synapse `registration.allow_guest_access` defaults to `False`
        // (config/registration.py:93), and `_do_guest_registration` then
        // raises `403 "Guest access is disabled"` (register.py:871-872) before
        // any account is made.
        let ctx = test_ctx().await;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register?kind=guest",
                &json!({ "initial_device_display_name": "guest" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
        assert_eq!(message(&error), "Guest access is disabled");
    }

    #[tokio::test]
    async fn guest_registration_succeeds_when_enabled() {
        let mut ctx = test_ctx().await;
        ctx.config.guest.allow_guest_access = true;
        let response = register(
            &ctx,
            post(
                "/_matrix/client/v3/register?kind=guest",
                &json!({ "initial_device_display_name": "guest" }),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: JsonValue = serde_json::from_slice(&body).unwrap();
        assert!(body["user_id"].as_str().unwrap().starts_with('@'));
        assert!(body["device_id"].is_string());
        assert!(body["access_token"].is_string());
    }

    #[tokio::test]
    async fn guest_auto_join_of_an_unknown_room_is_not_fatal() {
        let mut ctx = test_ctx().await;
        ctx.config.guest.allow_guest_access = true;
        ctx.config.guest.auto_join_rooms_for_guests = true;
        ctx.config.guest.auto_join_rooms = vec!["!missing:example.org".try_into().unwrap()];
        let response = register(
            &ctx,
            post("/_matrix/client/v3/register?kind=guest", &json!({})),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn register_is_closed_when_registration_is() {
        let mut ctx = test_ctx().await;
        ctx.config.registration.enable_registration = false;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "alice",
                    "password": "s3cret!",
                    "auth": { "type": "m.login.dummy" },
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    // -- requestTokenToRegisterEmail / MSISDN ------------------------------

    #[tokio::test]
    async fn registration_request_tokens_are_gateway_seams() {
        let ctx = test_ctx().await;
        let error = request_token_to_register_email(
            &ctx,
            post(
                "/_matrix/client/v3/register/email/requestToken",
                &json!({
                    "client_secret": "asecret",
                    "email": "a@example.org",
                    "send_attempt": 1,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(message(&error), "No email server is configured");

        let error = request_token_to_register_msisdn(
            &ctx,
            post(
                "/_matrix/client/v3/register/msisdn/requestToken",
                &json!({
                    "client_secret": "asecret",
                    "country": "44",
                    "phone_number": "7700900123",
                    "send_attempt": 1,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(
            message(&error),
            "Registration by phone number is not supported on this homeserver"
        );
    }

    #[tokio::test]
    async fn registration_email_honours_the_allowed_3pid_policy() {
        let mut ctx = test_ctx().await;
        ctx.config.threepid.email_gateway_url = Some("http://127.0.0.1:1".to_owned());
        ctx.config.threepid.allowed_local_3pids = vec![shitpost_core::config::AllowedThreepid {
            medium: "email".to_owned(),
            pattern: "allowed.org".to_owned(),
        }];
        let error = request_token_to_register_email(
            &ctx,
            post(
                "/_matrix/client/v3/register/email/requestToken",
                &json!({
                    "client_secret": "asecret",
                    "email": "a@denied.org",
                    "send_attempt": 1,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_THREEPID_DENIED");
    }

    // -- requestOpenIdToken ------------------------------------------------

    #[tokio::test]
    async fn openid_tokens_are_self_only_and_expiring() {
        let ctx = test_ctx().await;
        let (token, user_id) = register_user(&ctx, "alice", "s3cret!").await;

        let error = request_openid_token(
            &ctx,
            authorized(
                post(
                    "/_matrix/client/v3/user/@bob:example.org/openid/request_token",
                    &json!({}),
                ),
                &token,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);

        let json = ok_json(
            request_openid_token(
                &ctx,
                authorized(
                    post(
                        &format!("/_matrix/client/v3/user/{user_id}/openid/request_token"),
                        &json!({}),
                    ),
                    &token,
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["token_type"], "Bearer");
        assert_eq!(json["matrix_server_name"], "example.org");
        assert_eq!(json["expires_in"], 3600);
        assert!(json["access_token"].as_str().is_some());
    }

    #[tokio::test]
    async fn openid_request_needs_a_token() {
        let error = request_openid_token(
            &test_ctx().await,
            post(
                "/_matrix/client/v3/user/@alice:example.org/openid/request_token",
                &json!({}),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
    }

    // -- adversarial-review regressions -----------------------------------

    /// A JSON error body, for the errors assembled as raw JSON
    /// (`soft_logout` rides there).
    fn json_error_body(error: &ApiError) -> JsonValue {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => value.clone(),
            _ => panic!("expected a JSON error body"),
        }
    }

    #[tokio::test]
    async fn locked_account_login_is_401_user_locked_with_soft_logout() {
        // Synapse `UserLockedError` (api/errors.py:323): 401 M_USER_LOCKED,
        // msg "User account has been locked", `soft_logout: true`.
        let ctx = test_ctx().await;
        register_user(&ctx, "alice", "s3cret!").await;
        repo::accounts::set_user_locked_status(&ctx.database, "@alice:example.org", true)
            .await
            .unwrap();
        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({
                    "type": "m.login.password",
                    "identifier": { "type": "m.id.user", "user": "alice" },
                    "password": "s3cret!",
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        let body = json_error_body(&error);
        assert_eq!(body["errcode"], "M_USER_LOCKED");
        assert_eq!(body["error"], "User account has been locked");
        assert_eq!(body["soft_logout"], true);
    }

    #[tokio::test]
    async fn locked_account_cannot_mint_login_tokens_or_openid_tokens() {
        // Synapse `get_user_by_req` raises `UserLockedError` on
        // login_token_request / openid too.
        let ctx = test_ctx().await;
        let (token, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        repo::accounts::set_user_locked_status(&ctx.database, &user_id, true)
            .await
            .unwrap();
        let error = generate_login_token(
            &ctx,
            authorized(
                post("/_matrix/client/v1/login/get_token", &json!({})),
                &token,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(json_error_body(&error)["errcode"], "M_USER_LOCKED");

        let error = request_openid_token(
            &ctx,
            authorized(
                post(
                    &format!("/_matrix/client/v3/user/{user_id}/openid/request_token"),
                    &json!({}),
                ),
                &token,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(json_error_body(&error)["errcode"], "M_USER_LOCKED");
    }

    #[tokio::test]
    async fn logout_all_works_for_a_locked_account() {
        // Synapse `LogoutAllRestServlet`: `allow_locked=True, allow_expired=True`.
        let ctx = test_ctx().await;
        let (token, user_id) = register_user(&ctx, "alice", "s3cret!").await;
        repo::accounts::set_user_locked_status(&ctx.database, &user_id, true)
            .await
            .unwrap();
        let response = logout_all(
            &ctx,
            authorized(post("/_matrix/client/v3/logout/all", &json!({})), &token),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn register_keeps_the_username_when_display_name_follows_alone() {
        // The client bug Synapse register.py:569-575 works around: the
        // finishing request carries `initial_device_display_name` and no
        // password, which must NOT wipe the session's remembered username.
        let ctx = test_ctx().await;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "alice",
                    "password": "s3cret!",
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        let info = uiaa_json(&error);
        let session = info["session"].as_str().expect("session id").to_owned();

        let json = ok_json(
            register(
                &ctx,
                post(
                    "/_matrix/client/v3/register",
                    &json!({
                        "initial_device_display_name": "My Phone",
                        "auth": { "session": session, "type": "m.login.dummy" },
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        // The account is the requested one, not a generated localpart.
        assert_eq!(json["user_id"], "@alice:example.org");
    }

    #[tokio::test]
    async fn guest_access_token_upgrades_the_guest_in_place() {
        // Synapse handlers/register.py:207-232 + storage _register_user:303:
        // the guest's own numeric localpart is claimable with its token, and
        // the row is rewritten (upgrade_ts, is_guest=0) without a new profile.
        let ctx = test_ctx().await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO users (name, is_guest, creation_ts) \
                 VALUES ('@12345:example.org', 1, 1)",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO profiles (user_id, displayname) VALUES ('@12345:example.org', 'Guesty')",
            )
            .await
            .unwrap();
        shitpost_data::repo::auth::add_access_token_to_user(
            &ctx.database,
            "@12345:example.org",
            "guest-token",
            Some("GUEST"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let json = ok_json(
            register(
                &ctx,
                post(
                    "/_matrix/client/v3/register",
                    &json!({
                        "username": "12345",
                        "password": "s3cret!",
                        "guest_access_token": "guest-token",
                        "auth": { "type": "m.login.dummy" },
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], "@12345:example.org");
        let info = repo::accounts::get_user_by_id(&ctx.database, "@12345:example.org")
            .await
            .unwrap()
            .expect("user row");
        assert!(!info.is_guest, "the guest was upgraded");
        // The guest's profile was kept, not reset to the localpart.
        let display = repo::accounts::get_profile_displayname(&ctx.database, "@12345:example.org")
            .await
            .unwrap();
        assert_eq!(display.as_deref(), Some("Guesty"));
    }

    #[tokio::test]
    async fn guest_upgrade_refuses_a_token_that_names_another_guest() {
        let ctx = test_ctx().await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO users (name, is_guest, creation_ts) \
                 VALUES ('@12345:example.org', 1, 1)",
            )
            .await
            .unwrap();
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "12345",
                    "password": "s3cret!",
                    "guest_access_token": "not-a-guest-token",
                    "auth": { "type": "m.login.dummy" },
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(
            message(&error),
            "Cannot register taken user ID without valid guest credentials for that user."
        );
    }

    #[tokio::test]
    async fn appservice_login_mints_a_session_for_a_namespaced_user() {
        // Synapse `LoginRestServlet._do_appservice_login` (login.py:281).
        let ctx = test_ctx().await;
        seed_appservice(
            &ctx,
            "irc",
            "as-token",
            "@irc:example.org",
            r#"{"users": [{"regex": "@_irc_.*:example.org", "exclusive": true}]}"#,
        )
        .await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO users (name, password_hash) VALUES ('@_irc_bot:example.org', '')",
            )
            .await
            .unwrap();

        let json = ok_json(
            login(
                &ctx,
                authorized(
                    post(
                        "/_matrix/client/v3/login",
                        &json!({
                            "type": "m.login.application_service",
                            "identifier": {
                                "type": "m.id.user",
                                "user": "@_irc_bot:example.org",
                            },
                        }),
                    ),
                    "as-token",
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], "@_irc_bot:example.org");
        assert!(json["access_token"].as_str().is_some());
    }

    #[tokio::test]
    async fn appservice_login_without_an_as_token_is_401_unknown_token() {
        // Synapse raises `InvalidClientTokenError("This login method is only
        // valid for application services")` = 401 M_UNKNOWN_TOKEN for a
        // caller who is not an application service — not
        // M_APPSERVICE_LOGIN_UNSUPPORTED (that is MSC4190-only).
        let ctx = test_ctx().await;
        let (user_token, _) = register_user(&ctx, "alice", "s3cret!").await;
        let error = login(
            &ctx,
            authorized(
                post(
                    "/_matrix/client/v3/login",
                    &json!({
                        "type": "m.login.application_service",
                        "identifier": {
                            "type": "m.id.user",
                            "user": "@bridge_bot:example.org",
                        },
                    }),
                ),
                &user_token,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        assert_eq!(
            message(&error),
            "This login method is only valid for application services"
        );

        // A request with no token at all is `get_user_by_req`'s
        // `MissingClientTokenError` (401 M_MISSING_TOKEN).
        let error = login(
            &ctx,
            post(
                "/_matrix/client/v3/login",
                &json!({
                    "type": "m.login.application_service",
                    "identifier": {
                        "type": "m.id.user",
                        "user": "@bridge_bot:example.org",
                    },
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
    }

    #[tokio::test]
    async fn registration_cannot_squat_an_appservice_exclusive_namespace() {
        // Synapse `check_user_id_not_appservice_exclusive` (register.py:680).
        let ctx = test_ctx().await;
        seed_appservice(
            &ctx,
            "bridge",
            "as-token",
            "@bridge:example.org",
            r#"{"users": [{"regex": "@bridge.*:example.org", "exclusive": true}]}"#,
        )
        .await;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "bridge_bot",
                    "password": "s3cret!",
                    "auth": { "type": "m.login.dummy" },
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_EXCLUSIVE");
        assert_eq!(
            message(&error),
            "This user ID is reserved by an application service."
        );

        // The availability endpoint reports the same reservation.
        let error = check_username_availability(
            &ctx,
            get("/_matrix/client/v3/register/available?username=bridge_bot"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_EXCLUSIVE");
    }

    /// Insert an application service row the way the appservice binary's
    /// config import would.
    async fn seed_appservice(ctx: &Ctx, id: &str, token: &str, sender: &str, namespaces: &str) {
        let sql = format!(
            "INSERT INTO application_services (id, token, sender, namespaces) \
             VALUES ('{id}', '{token}', '{sender}', '{namespaces}')"
        );
        ctx.database.execute_unprepared(&sql).await.unwrap();
    }

    #[tokio::test]
    async fn expired_ui_auth_sessions_are_unknown_session_ids() {
        // Synapse SESSION_EXPIRE_MS: a session older than 48h is gone.
        let ctx = test_ctx().await;
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({ "username": "alice" }),
            ),
        )
        .await
        .unwrap_err();
        let session = uiaa_json(&error)["session"]
            .as_str()
            .expect("session id")
            .to_owned();
        ctx.database
            .execute_unprepared(&format!(
                "UPDATE ui_auth_sessions SET creation_time = 1 WHERE session_id = '{session}'"
            ))
            .await
            .unwrap();
        let error = register(
            &ctx,
            post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "alice",
                    "password": "s3cret!",
                    "auth": { "session": session, "type": "m.login.dummy" },
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert!(
            message(&error).starts_with("Unknown session ID:"),
            "got {}",
            message(&error)
        );
    }

    #[tokio::test]
    async fn the_failed_login_bucket_is_keyed_on_the_canonical_account() {
        // "alice" and "@alice:example.org" must share one bucket, and a 3pid
        // submission must have a bucket of its own — Synapse
        // handlers/auth.py:1215-1255.
        let server: &ruma::ServerName = "example.org".try_into().unwrap();
        let bare = login_failure_key(
            &json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": "alice" },
            }),
            server,
        );
        let qualified = login_failure_key(
            &json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": "@alice:example.org" },
            }),
            server,
        );
        assert_eq!(bare, qualified);
        assert_eq!(bare.as_deref(), Some("login_failed:@alice:example.org"));

        let threepid = login_failure_key(
            &json!({
                "type": "m.login.password",
                "identifier": {
                    "type": "m.id.email",
                    "medium": "email",
                    "address": "Alice@Example.org",
                },
            }),
            server,
        );
        assert_eq!(
            threepid.as_deref(),
            Some("login_failed:email:alice@example.org")
        );
    }
}
