//! Outbound threepid validation (email / SMS gateway) and identity-server
//! binding.
//!
//! Synapse cuts ported here:
//!
//! * `util/threepids.py:validate_email` / `canonicalise_email` — canonicalised
//!   email and the 3..=500 byte bound.
//! * `util/msisdn.py:phone_number_to_msisdn` — E.164 without the leading `+`.
//! * `handlers/identity.py:send_threepid_validation` — the session /
//!   `send_attempt` / `next_link` rules, the 6-digit token, and the
//!   "commit only after the gateway accepted it" ordering.
//! * `rest/client/account.py:assert_valid_next_link` — http(s) only.
//! * `handlers/identity.py:{bind_threepid,try_unbind_threepid}` — the v2
//!   `3pid/bind` / `3pid/unbind` calls and their `{sid, client_secret, mxid}`
//!   bodies.
//!
//! The JSON gateway is the Synapse "delegate": a medium is disabled while
//! neither its gateway URL nor (for email) an SMTP relay is configured, and the
//! requestToken handlers keep their old refusal messages. Email prefers the
//! configured SMTP relay and falls back to the gateway; a failure is
//! `M_THREEPID_SEND_FAILURE` and leaves no session row.

use std::time::Duration;

use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::error::ErrorKind;
use serde_json::{Value, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::entity::threepid_validation_token;
use shitpost_data::repo::accounts;
use shitpost_data::sea_orm::{ColumnTrait, DbErr, EntityTrait, QueryFilter, QueryOrder};

use crate::Ctx;

/// Synapse `util/threepids.py:MAX_EMAIL_ADDRESS_LENGTH`.
const MAX_EMAIL_ADDRESS_LENGTH: usize = 500;

/// Synapse `email_validation_token_lifetime` is a clock budget; the gateway
/// hop gets a short ceiling of its own.
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(10);

/// Which mail/SMS body a validation session is opened for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Register,
    ResetPassword,
    AddThreepid,
}

impl Purpose {
    /// `register` / `reset` / `add` — the Synapse template class and its path
    /// stem (`rest/client/register.py` vs `rest/client/account.py`).
    const fn stem(self) -> &'static str {
        match self {
            Self::Register => "registration",
            Self::ResetPassword => "password",
            Self::AddThreepid => "3pid",
        }
    }

    const fn subject(self) -> &'static str {
        match self {
            Self::Register => "Your Matrix account",
            Self::ResetPassword => "Password Reset",
            Self::AddThreepid => "Verify your email address",
        }
    }

    const fn intro(self) -> &'static str {
        match self {
            Self::Register => "A new Matrix account was registered with this email address.",
            Self::ResetPassword => "A password reset was requested for your Matrix account.",
            Self::AddThreepid => "An email address was added to your Matrix account.",
        }
    }
}

/// One requestToken call, as the delivery layer needs it.
pub struct ValidationRequest<'a> {
    /// `email` or `msisdn`.
    pub medium: &'a str,
    /// Already canonicalised address.
    pub address: &'a str,
    pub client_secret: &'a str,
    pub send_attempt: u64,
    pub next_link: Option<&'a str>,
    /// Set when the client re-sends for a session it already holds.
    pub session_id: Option<&'a str>,
    pub purpose: Purpose,
}

/// Unix milliseconds — the unit the validation tables use.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn db_err(error: DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// Synapse `400 M_THREEPID_IN_USE` for an address already bound to an account.
pub fn threepid_in_use(what: &str) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorKind::ThreepidInUse,
        format!("{what} is already in use"),
    )
}

/// Synapse `util/threepids.py:check_3pid_allowed`: the configured
/// `allowed_local_3pids` policy, as a 403 `M_THREEPID_DENIED`.
pub fn ensure_allowed(ctx: &crate::Ctx, medium: &str, address: &str) -> Result<()> {
    if ctx.config.threepid.allows_threepid(medium, address) {
        return Ok(());
    }
    let message = match medium {
        "email" => "Your email domain is not authorized on this server",
        _ => "Account phone numbers are not authorized on this server",
    };
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        ErrorKind::ThreepidDenied,
        message,
    ))
}

/// ruma has no `ThreepidSendFailure` kind; deserialising the code yields the
/// `_Custom` variant, so `errcode()` and the wire body both keep it.
fn custom_kind(errcode: &str) -> ErrorKind {
    serde_json::from_value(json!({ "errcode": errcode })).unwrap_or(ErrorKind::Unknown)
}

fn send_failure(medium: &str) -> ApiError {
    let what = if medium == "email" { "email" } else { "SMS" };
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        custom_kind("M_THREEPID_SEND_FAILURE"),
        format!("An error was encountered when sending the {what}"),
    )
}

/// Synapse `util/threepids.py:canonicalise_email`: trim, exactly one `@`, fold
/// both halves to lower case.
pub fn canonicalise_email(address: &str) -> Result<String> {
    let address = address.trim();
    let mut parts = address.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ApiError::bad_json("Unable to parse email address"));
    };
    if local.is_empty() || domain.is_empty() {
        return Err(ApiError::bad_json("Unable to parse email address"));
    }
    Ok(format!(
        "{}@{}",
        local.to_lowercase(),
        domain.to_lowercase()
    ))
}

/// Synapse `util/threepids.py:validate_email`: canonicalise, then the minimum
/// and maximum length bounds.
pub fn validate_email(address: &str) -> Result<String> {
    let address = canonicalise_email(address)?;
    if address.len() < 3 || address.len() > MAX_EMAIL_ADDRESS_LENGTH {
        return Err(ApiError::bad_json("Unable to parse email address"));
    }
    Ok(address)
}

/// Synapse `util/msisdn.py:phone_number_to_msisdn`: strip separators, apply
/// the country code when the number is national, drop the `+` of E.164.
pub fn canonicalise_msisdn(country: &str, phone_number: &str) -> Result<String> {
    fn digits(value: &str) -> String {
        value.chars().filter(char::is_ascii_digit).collect()
    }
    let invalid = || ApiError::invalid_param("Unable to parse phone number");

    let country_code = digits(country);
    if country_code.is_empty() || country_code.len() > 4 {
        return Err(invalid());
    }

    let trimmed = phone_number.trim();
    let mut number = digits(trimmed);
    if number.is_empty() {
        return Err(invalid());
    }
    if trimmed.starts_with('+') || number.starts_with("00") {
        // International form; `00` is the E.164 trunk prefix.
        if !trimmed.starts_with('+') {
            number = number.trim_start_matches('0').to_owned();
        }
    } else {
        // National form: the trunk `0` is not part of E.164.
        let national = number.trim_start_matches('0');
        number = format!("{country_code}{national}");
    }

    if number.len() < 7 || number.len() > 15 {
        return Err(invalid());
    }
    Ok(number)
}

/// Synapse `rest/client/account.py:assert_valid_next_link`: the scheme must be
/// http(s), `file` and friends are refused as `M_INVALID_PARAM`.
pub fn assert_valid_next_link(next_link: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(next_link).map_err(|_| {
        ApiError::invalid_param("'next_link' domain not included in whitelist, or not http(s)")
    })?;
    if matches!(parsed.scheme(), "http" | "https") && parsed.host().is_some() {
        Ok(())
    } else {
        Err(ApiError::invalid_param(
            "'next_link' domain not included in whitelist, or not http(s)",
        ))
    }
}

/// Synapse `random_string(16)` for a session id.
fn random_sid() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Tokens are six digits (`random_string` over the digit alphabet).
fn random_token() -> Result<String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|error| ApiError::internal_error(error.to_string()))?;
    let value = u32::from_be_bytes(bytes) % 1_000_000;
    Ok(format!("{value:06}"))
}

/// Synapse's inline `next_link` manipulation: append `sid` and the
/// `client_secret` the client will submit (the caller has not seen the sid yet).
fn append_next_link(next_link: &str, sid: &str, client_secret: &str) -> String {
    let separator = if next_link.contains('?') { '&' } else { '?' };
    format!(
        "{next_link}{separator}sid={}&client_secret={}",
        sid,
        percent_encode(client_secret)
    )
}

/// RFC 3986 unreserved set left alone; everything else percent-encoded.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Number of tokens the session has already issued (the attempt cap counts
/// them).
async fn tokens_issued(ctx: &Ctx, session_id: &str) -> Result<u64, ApiError> {
    let rows = threepid_validation_token::Entity::find()
        .filter(threepid_validation_token::Column::SessionId.eq(session_id))
        .all(&ctx.database)
        .await
        .map_err(db_err)?;
    Ok(rows.len() as u64)
}

/// Expiry of the newest token of a session; `None` when it has none.
async fn newest_token_expiry(ctx: &Ctx, session_id: &str) -> Result<Option<i64>, ApiError> {
    let row = threepid_validation_token::Entity::find()
        .filter(threepid_validation_token::Column::SessionId.eq(session_id))
        .order_by_desc(threepid_validation_token::Column::Expires)
        .one(&ctx.database)
        .await
        .map_err(db_err)?;
    Ok(row.map(|token| token.expires))
}

/// Build the submit URL the mail/SMS carries, rooted at this server.
fn submit_url(
    ctx: &Ctx,
    medium: &str,
    purpose: Purpose,
    sid: &str,
    token: &str,
    client_secret: &str,
) -> String {
    let path = match (purpose, medium) {
        (Purpose::Register, "email") => "register/email".to_owned(),
        (Purpose::Register, _) => "register/msisdn".to_owned(),
        (Purpose::ResetPassword, "email") => "account/password/email".to_owned(),
        (Purpose::ResetPassword, _) => "account/password/msisdn".to_owned(),
        (Purpose::AddThreepid, _) => format!("account/{}/{medium}", purpose.stem()),
    };
    let base = ctx
        .config
        .public_base_url
        .as_deref()
        .map(|base| base.trim_end_matches('/'))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("https://{}", ctx.config.server_name));
    format!(
        "{base}/_matrix/client/v3/{path}/submitToken?client_secret={}&sid={}&token={}",
        percent_encode(client_secret),
        sid,
        token
    )
}

/// The link a client appends the token to, and the optional `next_link` tail
/// carried after the code.
fn link_and_next(
    ctx: &Ctx,
    request: &ValidationRequest<'_>,
    token: &str,
    sid: &str,
) -> (String, String) {
    let link = submit_url(
        ctx,
        request.medium,
        request.purpose,
        sid,
        token,
        request.client_secret,
    );
    let next = request.next_link.map(|next| {
        format!(
            " Next: {next}{}",
            if next.contains('?') { "&" } else { "?" }
        )
    });
    (link, next.unwrap_or_default())
}

/// One rendered email, before a transport turns it into wire bytes.
struct RenderedEmail {
    subject: &'static str,
    text: String,
    html: String,
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_email(
    ctx: &Ctx,
    request: &ValidationRequest<'_>,
    token: &str,
    sid: &str,
) -> RenderedEmail {
    let (link, next) = link_and_next(ctx, request, token, sid);
    RenderedEmail {
        subject: request.purpose.subject(),
        text: format!("{}\n\n{link}\n{next}", request.purpose.intro()),
        html: format!(
            "<p>{}</p><p><a href=\"{}\" rel=\"noopener\">{}</a></p><p>{}</p>",
            request.purpose.intro(),
            escape_html(&link),
            escape_html(&link),
            escape_html(&next),
        ),
    }
}

fn render_sms(ctx: &Ctx, request: &ValidationRequest<'_>, token: &str, sid: &str) -> String {
    let (_, next) = link_and_next(ctx, request, token, sid);
    format!("Your Matrix validation code is {token}. {next}")
}

/// The JSON body a gateway receives. Email carries the `validation_email`
/// template class; SMS carries the bare code.
fn gateway_body(ctx: &Ctx, request: &ValidationRequest<'_>, token: &str, sid: &str) -> Value {
    if request.medium == "email" {
        let mail = render_email(ctx, request, token, sid);
        json!({
            "to": request.address,
            "from": ctx.config.threepid.email_from,
            "subject": mail.subject,
            "html": mail.html,
            "text": mail.text,
        })
    } else {
        json!({
            "to": request.address,
            "from": ctx.config.threepid.sms_from,
            "message": render_sms(ctx, request, token, sid),
        })
    }
}

/// Whether `requestToken` can deliver on this medium: a configured SMTP relay
/// or email gateway for email, an SMS gateway for msisdn.
pub fn medium_available(ctx: &Ctx, medium: &str) -> bool {
    if medium == "email" {
        ctx.config.smtp.is_enabled() || ctx.config.threepid.email_gateway_url.is_some()
    } else {
        ctx.config.threepid.sms_gateway_url.is_some()
    }
}

/// POST a validation body; a transport error or non-2xx is
/// `M_THREEPID_SEND_FAILURE` (500).
async fn post_to_gateway(ctx: &Ctx, url: &str, body: &Value, medium: &str) -> Result<(), ApiError> {
    let response = ctx
        .http
        .post(url)
        .timeout(GATEWAY_TIMEOUT)
        .json(body)
        .send()
        .await
        .map_err(|_| send_failure(medium))?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(send_failure(medium))
    }
}

/// Deliver one email through the configured SMTP relay. This is the primary
/// path; [`send_validation`] falls back to the JSON gateway only when SMTP is
/// unset.
async fn send_email_smtp(
    ctx: &Ctx,
    request: &ValidationRequest<'_>,
    token: &str,
    sid: &str,
) -> Result<(), ApiError> {
    use lettre::AsyncTransport as _;
    use lettre::message::{Mailbox, Message, MultiPart};

    let url = ctx
        .config
        .smtp
        .url
        .as_deref()
        .ok_or_else(|| send_failure("email"))?;
    let mail = render_email(ctx, request, token, sid);
    let from: Mailbox = ctx
        .config
        .smtp
        .from
        .as_deref()
        .unwrap_or(&ctx.config.threepid.email_from)
        .parse()
        .map_err(|_| send_failure("email"))?;
    let to: Mailbox = request.address.parse().map_err(|_| send_failure("email"))?;
    let message = Message::builder()
        .from(from)
        .to(to)
        .subject(mail.subject)
        .multipart(MultiPart::alternative_plain_html(mail.text, mail.html))
        .map_err(|_| send_failure("email"))?;

    let mut builder = lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::from_url(url)
        .map_err(|error| {
            tracing::warn!(%error, "configured SMTP URL is not usable");
            send_failure("email")
        })?
        .timeout(Some(GATEWAY_TIMEOUT));
    if let (Some(username), Some(password)) = (
        ctx.config.smtp.username.as_deref(),
        ctx.config.smtp.password.as_deref(),
    ) {
        builder = builder.credentials(lettre::transport::smtp::authentication::Credentials::new(
            username.to_owned(),
            password.to_owned(),
        ));
    }
    builder
        .build()
        .send(message)
        .await
        .map(|_| ())
        .map_err(|error| {
            tracing::warn!(%error, "SMTP delivery failed");
            send_failure("email")
        })
}

/// Hand the rendered message to the transport for its medium.
async fn deliver(
    ctx: &Ctx,
    request: &ValidationRequest<'_>,
    token: &str,
    sid: &str,
) -> Result<(), ApiError> {
    let gateway = match request.medium {
        "email" => ctx.config.threepid.email_gateway_url.as_deref(),
        _ => ctx.config.threepid.sms_gateway_url.as_deref(),
    };
    if request.medium == "email" && ctx.config.smtp.is_enabled() {
        let smtp = send_email_smtp(ctx, request, token, sid).await;
        if smtp.is_ok() {
            return smtp;
        }
        // A broken relay must not lose the validation: the gateway is the
        // fallback, and only both failing is a send failure.
        if let Some(url) = gateway {
            let body = gateway_body(ctx, request, token, sid);
            return post_to_gateway(ctx, url, &body, request.medium).await;
        }
        return smtp;
    }
    let Some(url) = gateway else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidMediumNotSupported,
            "The validation medium is not configured",
        ));
    };
    let body = gateway_body(ctx, request, token, sid);
    post_to_gateway(ctx, url, &body, request.medium).await
}

/// `send_threepid_validation`: reuse or open a session, apply the
/// `send_attempt` and attempt-cap rules, send, then commit the token.
///
/// Ordering matches Synapse: nothing is written until the gateway accepted the
/// message. A re-send with an unchanged or lower `send_attempt` returns the
/// existing sid without contacting the gateway.
pub async fn send_validation(
    ctx: &Ctx,
    request: &ValidationRequest<'_>,
) -> Result<String, ApiError> {
    if !medium_available(ctx, request.medium) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::ThreepidMediumNotSupported,
            "The validation medium is not configured",
        ));
    }

    let now = now_ms();
    let existing = accounts::get_threepid_validation_session(
        &ctx.database,
        request.session_id,
        request.client_secret,
    )
    .await?
    .filter(|session| {
        session.medium == request.medium
            && session.address == request.address
            && session.validated_at.is_none()
    });

    let session_id = match existing {
        Some(session) => {
            if request.send_attempt <= session.last_send_attempt as u64 {
                return Ok(session.session_id);
            }
            let lifetime = ctx.config.threepid.validation_session_lifetime.as_millis() as i64;
            let expired = match newest_token_expiry(ctx, &session.session_id).await? {
                Some(expires) => expires.saturating_add(lifetime) <= now,
                None => true,
            };
            let capped = tokens_issued(ctx, &session.session_id).await?
                >= u64::from(ctx.config.threepid.validation_max_attempts);
            if expired || capped {
                random_sid()?
            } else {
                session.session_id
            }
        }
        None => random_sid()?,
    };

    let next_link = request
        .next_link
        .map(|next| append_next_link(next, &session_id, request.client_secret));
    let token = random_token()?;
    deliver(ctx, request, &token, &session_id).await?;

    let token_expires =
        now.saturating_add(ctx.config.threepid.validation_token_lifetime.as_millis() as i64);
    accounts::start_or_continue_validation_session(
        &ctx.database,
        request.medium,
        request.address,
        &session_id,
        request.client_secret,
        request.send_attempt as i64,
        next_link.as_deref(),
        &token,
        token_expires,
    )
    .await?;
    Ok(session_id)
}

/// POST to the identity server, mapping transport failures to a 500 and
/// keeping the status for the caller's 400/404 handling.
async fn identity_post(
    ctx: &Ctx,
    url: String,
    body: &Value,
    bearer: Option<&str>,
) -> Result<StatusCode, ApiError> {
    let mut request = ctx.http.post(url).timeout(GATEWAY_TIMEOUT).json(body);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .map_err(|_| ApiError::internal_error("Failed to contact the identity server"))?;
    Ok(response.status())
}

/// Identity-server base URL. A configured instance may carry a scheme (a local
/// test double is plain http); a client-supplied `id_server` is a bare host.
fn identity_url(id_server: &str, path: &str) -> String {
    if id_server.contains("://") {
        format!("{}{path}", id_server.trim_end_matches('/'))
    } else {
        format!("https://{id_server}{path}")
    }
}

/// Validate an `id_server` before building its URL. A client names a Matrix
/// server; a configured (and some client) value may carry the `http(s)://`
/// scheme a local test double needs, so both are accepted — but never a path.
pub fn validate_id_server(id_server: &str) -> Result<()> {
    let id_server = id_server.trim();
    if id_server.is_empty() {
        return Err(ApiError::missing_param("Missing id_server"));
    }
    let host = id_server
        .strip_prefix("https://")
        .or_else(|| id_server.strip_prefix("http://"))
        .map(|host| host.trim_end_matches('/'))
        .unwrap_or(id_server);
    if host.is_empty() || host.contains('/') {
        return Err(ApiError::invalid_param("Invalid id_server"));
    }
    host.parse::<ruma::OwnedServerName>()
        .map_err(|_| ApiError::invalid_param("Invalid id_server"))?;
    Ok(())
}

/// Turn an identity-server error response into the client-facing error, keeping
/// its status and `errcode` (`M_SESSION_NOT_VALIDATED`, `M_TERMS_NOT_SIGNED`,
/// …) instead of collapsing every failure to a 500.
pub fn proxy_matrix_error(status: StatusCode, body: &[u8]) -> ApiError {
    let payload: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let message = payload
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("Identity server error");
    match payload.get("errcode").and_then(Value::as_str) {
        Some(errcode) => ApiError::new(status, custom_kind(errcode), message),
        None => ApiError::new(status, ErrorKind::Unknown, message),
    }
}

/// A 2xx identity response body, or the proxied error.
async fn identity_ok(response: reqwest::Response) -> Result<Value, ApiError> {
    let status = response.status();
    let body = response
        .bytes()
        .await
        .map_err(|_| ApiError::internal_error("Failed to read the identity server response"))?;
    if !status.is_success() {
        return Err(proxy_matrix_error(status, &body));
    }
    serde_json::from_slice(&body)
        .map_err(|_| ApiError::internal_error("Identity server returned malformed JSON"))
}

/// One identity API call with the bearer token; transport failures stay 500.
async fn identity_call(
    ctx: &Ctx,
    id_server: &str,
    path: &str,
    body: &Value,
    bearer: &str,
) -> Result<Value, ApiError> {
    let url = identity_url(id_server, path);
    let response = ctx
        .http
        .post(&url)
        .timeout(GATEWAY_TIMEOUT)
        .bearer_auth(bearer)
        .json(body)
        .send()
        .await
        .map_err(|_| ApiError::internal_error("Failed to contact the identity server"))?;
    identity_ok(response).await
}

/// `bind_threepid`: ask the identity server to bind, then record the threepid
/// and the bind. Nothing is written when the IS call fails.
pub async fn bind_threepid(
    ctx: &Ctx,
    user_id: &str,
    id_server: &str,
    sid: &str,
    client_secret: &str,
    id_access_token: &str,
) -> Result<(), ApiError> {
    validate_id_server(id_server)?;
    let body = json!({ "sid": sid, "client_secret": client_secret, "mxid": user_id });
    let data = identity_call(
        ctx,
        id_server,
        "/_matrix/identity/v2/3pid/bind",
        &body,
        id_access_token,
    )
    .await?;
    let medium = data["medium"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("Identity server did not return a medium"))?;
    let address = data["address"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("Identity server did not return an address"))?;
    let now = now_ms();
    let validated_at = data["validated_at"].as_i64().unwrap_or(now);
    accounts::user_add_threepid(&ctx.database, user_id, medium, address, validated_at, now).await?;
    accounts::add_user_bound_threepid(&ctx.database, user_id, medium, address, id_server).await?;
    Ok(())
}

/// The fields `store-invite` accepted: the invite token, the address's display
/// name, and the keys the eventual `m.room.third_party_invite` carries.
pub struct StoredInvite {
    pub token: String,
    pub display_name: String,
    pub public_keys: Vec<Value>,
}

/// `POST /_matrix/identity/v2/store-invite` (Synapse
/// `handlers/identity.py:IdentityHandler.store_invite`). Returns the token and
/// public keys the caller puts into `m.room.third_party_invite`; IS errors are
/// proxied with their status and errcode.
pub async fn store_invite(
    ctx: &Ctx,
    id_server: &str,
    id_access_token: &str,
    body: &Value,
) -> Result<StoredInvite, ApiError> {
    validate_id_server(id_server)?;
    let data = identity_call(
        ctx,
        id_server,
        "/_matrix/identity/v2/store-invite",
        body,
        id_access_token,
    )
    .await?;
    let token = data["token"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("Identity server did not return a token"))?
        .to_owned();
    let display_name = data["display_name"].as_str().unwrap_or("").to_owned();
    let public_keys = data["public_keys"]
        .as_array()
        .map(|keys| keys.iter().filter(|key| key.is_object()).cloned().collect())
        .unwrap_or_default();
    Ok(StoredInvite {
        token,
        display_name,
        public_keys,
    })
}

/// Validate a `submitToken` POST against the stored session and answer the
/// `next_link` that was attached when the session was opened (`None` when the
/// client should stay put). All check ordering lives in the repo helper.
pub async fn validate_submit_token(
    ctx: &Ctx,
    sid: &str,
    client_secret: &str,
    token: &str,
) -> Result<Option<String>, ApiError> {
    accounts::validate_threepid_session(&ctx.database, sid, client_secret, token, now_ms()).await
}

/// `POST .../submitToken` for every medium and purpose: validate the stored
/// session and answer its `next_link` as a `302`, or `{}` when there is none.
pub async fn submit_token(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let body: Value = serde_json::from_slice(request.body())
        .map_err(|error| ApiError::bad_json(format!("request body: {error}")))?;
    let client_secret = body
        .get("client_secret")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing client_secret"))?;
    let sid = body
        .get("sid")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing sid"))?;
    if ctx.temp.is_available() {
        let outcome = ctx
            .temp
            .rate_limit(
                &format!("threepid_submit:{sid}"),
                shitpost_ephemeral::RateLimit {
                    burst_count: 20,
                    rate_hz: 0.33,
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
    let token = body
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing token"))?;
    match validate_submit_token(ctx, sid, client_secret, token).await? {
        Some(next_link) => {
            let parsed = reqwest::Url::parse(&next_link)
                .map_err(|_| ApiError::internal_error("stored next_link is not a valid URL"))?;
            let mut response = Response::new(axum::body::Body::empty());
            *response.status_mut() = StatusCode::FOUND;
            let location = http::HeaderValue::from_str(parsed.as_str()).map_err(|_| {
                ApiError::internal_error("stored next_link is not a valid header value")
            })?;
            response
                .headers_mut()
                .insert(http::header::LOCATION, location);
            Ok(response)
        }
        None => Ok(axum::Json(json!({})).into_response()),
    }
}

/// `try_unbind_threepid`: unbind from the named server, or from every server
/// the user is bound on. Returns whether any server supported unbinding.
pub async fn unbind_threepid(
    ctx: &Ctx,
    user_id: &str,
    medium: &str,
    address: &str,
    id_server: Option<&str>,
) -> Result<bool, ApiError> {
    let servers = match id_server {
        Some(server) => vec![server.to_owned()],
        None => accounts::get_id_servers_user_bound(&ctx.database, user_id).await?,
    };
    if servers.is_empty() {
        return Ok(false);
    }
    let mut changed = true;
    for server in servers {
        changed &= unbind_one(ctx, user_id, medium, address, &server).await?;
    }
    Ok(changed)
}

/// Synapse `_try_unbind_threepid_with_id_server`: 400/404 means "does not
/// support unbinding" (no-support), 200 removes the local bind record.
async fn unbind_one(
    ctx: &Ctx,
    user_id: &str,
    medium: &str,
    address: &str,
    id_server: &str,
) -> Result<bool, ApiError> {
    let url = identity_url(id_server, "/_matrix/identity/v2/3pid/unbind");
    let body = json!({ "medium": medium, "address": address, "mxid": user_id });
    let status = identity_post(ctx, url, &body, None).await?;
    match status.as_u16() {
        200 => {
            accounts::remove_user_bound_threepid(
                &ctx.database,
                user_id,
                medium,
                address,
                id_server,
            )
            .await?;
            Ok(true)
        }
        400 | 404 => Ok(false),
        other => Err(ApiError::internal_error(format!(
            "Failed to unbind threepid on identity server: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::post;
    use http::Method;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::DatabaseConnection;
    use shitpost_data::entity::{
        threepid_validation_session, threepid_validation_token, user_threepid_id_server,
        user_threepids,
    };
    use shitpost_data::repo::{accounts, auth as auth_repo, devices};
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, EntityTrait};
    use tokio::net::TcpListener;

    use super::*;
    use crate::{account, authentication};

    const USER: &str = "@alice:example.org";
    const TOKEN: &str = "secret-token";

    /// One HTTP double: records every request and answers with a fixed status
    /// and body.
    #[derive(Clone)]
    struct MockState {
        requests: Arc<Mutex<Vec<(HeaderMap, Value)>>>,
        status: Arc<AtomicU16>,
        response: Arc<Mutex<Value>>,
    }

    struct Mock {
        state: MockState,
        base: String,
    }

    impl Mock {
        fn requests(&self) -> Vec<(HeaderMap, Value)> {
            self.state.requests.lock().unwrap().clone()
        }

        fn answer(&self, status: u16, body: Value) {
            self.state.status.store(status, Ordering::SeqCst);
            *self.state.response.lock().unwrap() = body;
        }
    }

    async fn spawn_mock() -> Mock {
        let state = MockState {
            requests: Arc::default(),
            status: Arc::new(AtomicU16::new(200)),
            response: Arc::new(Mutex::new(json!({}))),
        };
        let app = Router::new()
            .route("/{*rest}", post(record))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Mock { state, base }
    }

    async fn record(
        State(state): State<MockState>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        state.requests.lock().unwrap().push((headers, value));
        let status = http::StatusCode::from_u16(state.status.load(Ordering::SeqCst)).unwrap();
        (status, axum::Json(state.response.lock().unwrap().clone()))
    }

    fn split_sql(sql: &str) -> Vec<String> {
        sql.lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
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
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    async fn test_ctx(gateway: &Mock, identity_server: Option<String>, attempts: u32) -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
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
                registration_token_validity: Duration::from_secs(60 * 60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(120),
                presence_timeout: Duration::from_secs(60),
            },
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig {
                email_gateway_url: Some(format!("{}/email", gateway.base)),
                email_from: "Matrix <matrix@example.org>".to_owned(),
                sms_gateway_url: Some(format!("{}/sms", gateway.base)),
                sms_from: "Matrix".to_owned(),
                identity_server,
                allowed_local_3pids: Vec::new(),
                validation_token_lifetime: Duration::from_secs(3600),
                validation_session_lifetime: Duration::from_secs(24 * 60 * 60),
                validation_max_attempts: attempts,
            },

            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    async fn seed_user(ctx: &Ctx) {
        accounts::register_user(
            &ctx.database,
            USER,
            Some("hash"),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let user = ruma::OwnedUserId::try_from(USER).unwrap();
        let device = ruma::OwnedDeviceId::from("DEV");
        devices::store_device(&ctx.database, &user, &device, Some("device"))
            .await
            .unwrap();
        auth_repo::add_access_token_to_user(
            &ctx.database,
            USER,
            TOKEN,
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    }

    fn post_request(uri: &str, token: Option<&str>, body: Value) -> http::Request<bytes::Bytes> {
        let mut builder = http::Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(bytes::Bytes::from(body.to_string())).unwrap()
    }

    async fn response_json(response: axum::response::Response) -> (u16, Value) {
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn session_count(ctx: &Ctx) -> u64 {
        threepid_validation_session::Entity::find()
            .all(&ctx.database)
            .await
            .unwrap()
            .len() as u64
    }

    async fn token_count(ctx: &Ctx, sid: &str) -> u64 {
        threepid_validation_token::Entity::find()
            .filter(threepid_validation_token::Column::SessionId.eq(sid))
            .all(&ctx.database)
            .await
            .unwrap()
            .len() as u64
    }

    #[tokio::test]
    async fn register_email_posts_the_body_and_commits_the_session() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 5).await;

        let (status, body) = response_json(
            authentication::request_token_to_register_email(
                &ctx,
                post_request(
                    "/_matrix/client/v3/register/email/requestToken",
                    None,
                    json!({
                        "client_secret": "asecret",
                        "email": "  Alice@Example.ORG ",
                        "send_attempt": 1,
                        "next_link": "https://client.example.org/done?x=1",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        let sid = body["sid"].as_str().unwrap().to_owned();
        assert_eq!(sid.len(), 16);

        let requests = gateway.requests();
        assert_eq!(requests.len(), 1);
        let sent = &requests[0].1;
        assert_eq!(sent["to"], "alice@example.org");
        assert_eq!(sent["from"], "Matrix <matrix@example.org>");
        assert_eq!(sent["subject"], "Your Matrix account");
        let html = sent["html"].as_str().unwrap();
        let mut tokens: Vec<&str> = html
            .split("token=")
            .filter_map(|rest| rest.get(..6))
            .filter(|token| token.bytes().all(|b| b.is_ascii_digit()))
            .collect();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(tokens.len(), 1, "mail carries one six-digit token: {html}");
        assert!(tokens[0].bytes().all(|b| b.is_ascii_digit()));
        assert!(html.contains(&format!("sid={sid}")));
        assert!(html.contains("client_secret=asecret"));
        assert!(html.contains("register/email/submitToken"));
        assert!(html.contains(&format!("sid={sid}")));

        let session = threepid_validation_session::Entity::find()
            .all(&ctx.database)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(session.session_id, sid);
        assert_eq!(session.address, "alice@example.org");
        assert_eq!(session.last_send_attempt, 1);
        assert!(session.validated_at.is_none());
        let stored = threepid_validation_token::Entity::find()
            .all(&ctx.database)
            .await
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].session_id, sid);
        assert_eq!(stored[0].token, tokens[0]);
        assert!(stored[0].expires > now_ms());
        let next_link = stored[0].next_link.as_deref().unwrap();
        assert!(next_link.contains("https://client.example.org/done?x=1&sid="));
        assert!(next_link.contains("&client_secret=asecret"));
    }

    #[tokio::test]
    async fn resend_with_the_same_send_attempt_is_not_resent() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 5).await;
        let body = json!({
            "client_secret": "asecret",
            "email": "alice@example.org",
            "send_attempt": 1,
        });
        let first = authentication::request_token_to_register_email(
            &ctx,
            post_request(
                "/_matrix/client/v3/register/email/requestToken",
                None,
                body.clone(),
            ),
        )
        .await
        .unwrap();
        let (_, first_body) = response_json(first).await;
        let second = authentication::request_token_to_register_email(
            &ctx,
            post_request("/_matrix/client/v3/register/email/requestToken", None, body),
        )
        .await
        .unwrap();
        let (status, second_body) = response_json(second).await;
        assert_eq!(status, 200);
        assert_eq!(first_body["sid"], second_body["sid"]);
        assert_eq!(gateway.requests().len(), 1);
        assert_eq!(session_count(&ctx).await, 1);
    }

    #[tokio::test]
    async fn an_expired_token_is_reissued_on_a_new_send_attempt() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 5).await;
        accounts::start_or_continue_validation_session(
            &ctx.database,
            "email",
            "alice@example.org",
            "old-session",
            "asecret",
            1,
            None,
            "000001",
            now_ms() - 1_000,
        )
        .await
        .unwrap();

        let (status, body) = response_json(
            authentication::request_token_to_register_email(
                &ctx,
                post_request(
                    "/_matrix/client/v3/register/email/requestToken",
                    None,
                    json!({
                        "client_secret": "asecret",
                        "email": "alice@example.org",
                        "send_attempt": 2,
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["sid"], "old-session");
        assert_eq!(token_count(&ctx, "old-session").await, 2);
        let newest = threepid_validation_token::Entity::find()
            .filter(threepid_validation_token::Column::SessionId.eq("old-session"))
            .order_by_desc(threepid_validation_token::Column::Expires)
            .one(&ctx.database)
            .await
            .unwrap()
            .unwrap();
        assert!(newest.expires > now_ms());
    }

    #[tokio::test]
    async fn the_attempt_cap_starts_a_new_session() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 2).await;
        let mut sids = Vec::new();
        for attempt in 1..=3 {
            let (status, body) = response_json(
                authentication::request_token_to_register_email(
                    &ctx,
                    post_request(
                        "/_matrix/client/v3/register/email/requestToken",
                        None,
                        json!({
                            "client_secret": "asecret",
                            "email": "alice@example.org",
                            "send_attempt": attempt,
                        }),
                    ),
                )
                .await
                .unwrap(),
            )
            .await;
            assert_eq!(status, 200);
            sids.push(body["sid"].as_str().unwrap().to_owned());
        }
        assert_eq!(sids[0], sids[1]);
        assert_ne!(sids[1], sids[2]);
        assert_eq!(token_count(&ctx, &sids[0]).await, 2);
        assert_eq!(token_count(&ctx, &sids[2]).await, 1);
        assert_eq!(session_count(&ctx).await, 2);
    }

    #[tokio::test]
    async fn an_address_already_bound_is_threepid_in_use() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 5).await;
        accounts::user_add_threepid(&ctx.database, USER, "email", "alice@example.org", 1, 1)
            .await
            .unwrap();

        let error = authentication::request_token_to_register_email(
            &ctx,
            post_request(
                "/_matrix/client/v3/register/email/requestToken",
                None,
                json!({
                    "client_secret": "asecret",
                    "email": "alice@example.org",
                    "send_attempt": 1,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_THREEPID_IN_USE");
        assert_eq!(session_count(&ctx).await, 0);
        assert_eq!(gateway.requests().len(), 0);
    }

    #[tokio::test]
    async fn a_gateway_failure_is_a_send_failure_and_writes_nothing() {
        let gateway = spawn_mock().await;
        gateway.answer(500, json!({ "error": "boom" }));
        let ctx = test_ctx(&gateway, None, 5).await;

        let error = authentication::request_token_to_register_email(
            &ctx,
            post_request(
                "/_matrix/client/v3/register/email/requestToken",
                None,
                json!({
                    "client_secret": "asecret",
                    "email": "alice@example.org",
                    "send_attempt": 1,
                }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.errcode().as_str(), "M_THREEPID_SEND_FAILURE");
        assert_eq!(session_count(&ctx).await, 0);
    }

    #[tokio::test]
    async fn bind_records_the_threepid_and_unbind_removes_it() {
        let identity = spawn_mock().await;
        identity.answer(
            200,
            json!({
                "medium": "email",
                "address": "alice@example.org",
                "validated_at": 1_700_000_000_000i64,
            }),
        );
        let ctx = test_ctx(&identity, Some(identity.base.clone()), 5).await;
        seed_user(&ctx).await;

        let (status, _) = response_json(
            account::bind_3pid(
                &ctx,
                post_request(
                    "/_matrix/client/v3/account/3pid/bind",
                    Some(TOKEN),
                    json!({
                        "client_secret": "asecret",
                        "id_server": identity.base,
                        "id_access_token": "id-token",
                        "sid": "sid-1",
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, 200);

        let requests = identity.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].0.get(http::header::AUTHORIZATION).unwrap(),
            "Bearer id-token"
        );
        assert_eq!(requests[0].1["sid"], "sid-1");
        assert_eq!(requests[0].1["client_secret"], "asecret");
        assert_eq!(requests[0].1["mxid"], USER);

        let bound = user_threepids::Entity::find()
            .all(&ctx.database)
            .await
            .unwrap();
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].user_id, USER);
        assert_eq!(bound[0].address, "alice@example.org");
        assert_eq!(bound[0].validated_at, 1_700_000_000_000);
        let servers = user_threepid_id_server::Entity::find()
            .all(&ctx.database)
            .await
            .unwrap();
        assert_eq!(servers.len(), 1);

        identity.answer(200, json!({}));
        let (status, body) = response_json(
            account::unbind_3pid_from_account(
                &ctx,
                post_request(
                    "/_matrix/client/v3/account/3pid/unbind",
                    Some(TOKEN),
                    json!({
                        "medium": "email",
                        "address": "alice@example.org",
                        "id_server": identity.base,
                    }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["id_server_unbind_result"], "success");
        assert!(
            user_threepid_id_server::Entity::find()
                .all(&ctx.database)
                .await
                .unwrap()
                .is_empty()
        );
        // Unbind is identity-server-side only: the local threepid stays.
        assert_eq!(
            user_threepids::Entity::find()
                .all(&ctx.database)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn id_server_accepts_a_name_or_base_url_but_not_a_path() {
        assert!(validate_id_server("is.example.org").is_ok());
        assert!(validate_id_server("is.example.org:8448").is_ok());
        assert!(validate_id_server("https://is.example.org").is_ok());
        assert!(validate_id_server("is.example.org/path").is_err());
        assert!(validate_id_server("").is_err());
    }

    #[tokio::test]
    async fn bind_proxies_the_identity_servers_status_and_errcode() {
        let identity = spawn_mock().await;
        identity.answer(
            400,
            json!({ "errcode": "M_SESSION_NOT_VALIDATED", "error": "Session not validated" }),
        );
        let ctx = test_ctx(&identity, Some(identity.base.clone()), 5).await;
        seed_user(&ctx).await;
        let error = bind_threepid(&ctx, USER, &identity.base, "sid-1", "asecret", "id-token")
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_SESSION_NOT_VALIDATED");
        assert_eq!(
            user_threepids::Entity::find()
                .all(&ctx.database)
                .await
                .unwrap()
                .len(),
            0
        );
    }

    async fn seed_validated_session(ctx: &Ctx, sid: &str, secret: &str, next: Option<&str>) {
        accounts::start_or_continue_validation_session(
            &ctx.database,
            "email",
            "alice@example.org",
            sid,
            secret,
            1,
            next,
            "123456",
            now_ms() + 60_000,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn submit_token_redirects_to_the_stored_next_link() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 5).await;
        let next = "https://client.example/done?sid=sid-1&client_secret=asecret";
        seed_validated_session(&ctx, "sid-1", "asecret", Some(next)).await;

        let response = submit_token(
            &ctx,
            post_request(
                "/_matrix/client/v3/register/email/submitToken",
                None,
                json!({ "client_secret": "asecret", "sid": "sid-1", "token": "123456" }),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::FOUND);
        assert_eq!(response.headers()[http::header::LOCATION], next);
    }

    #[tokio::test]
    async fn submit_token_answers_empty_json_without_a_next_link() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 5).await;
        seed_validated_session(&ctx, "sid-2", "asecret", None).await;
        let (status, body) = response_json(
            submit_token(
                &ctx,
                post_request(
                    "/_matrix/client/v3/account/3pid/email/submitToken",
                    None,
                    json!({ "client_secret": "asecret", "sid": "sid-2", "token": "123456" }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, json!({}));
    }

    #[tokio::test]
    async fn submit_token_rejects_a_wrong_token() {
        let gateway = spawn_mock().await;
        let ctx = test_ctx(&gateway, None, 5).await;
        seed_validated_session(&ctx, "sid-3", "asecret", None).await;
        let error = submit_token(
            &ctx,
            post_request(
                "/_matrix/client/v3/account/password/email/submitToken",
                None,
                json!({ "client_secret": "asecret", "sid": "sid-3", "token": "000000" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_THREEPID_AUTH_FAILED");
    }

    #[tokio::test]
    async fn store_invite_returns_the_token_and_public_keys() {
        let identity = spawn_mock().await;
        identity.answer(
            200,
            json!({
                "token": "invite-token",
                "display_name": "al***@example.org",
                "public_keys": [{ "public_key": "abcd", "key_validity_url": "https://is/valid" }],
            }),
        );
        let ctx = test_ctx(&identity, Some(identity.base.clone()), 5).await;
        let stored = store_invite(
            &ctx,
            &identity.base,
            "id-token",
            &json!({ "address": "alice@example.org", "medium": "email" }),
        )
        .await
        .unwrap();
        assert_eq!(stored.token, "invite-token");
        assert_eq!(stored.display_name, "al***@example.org");
        assert_eq!(stored.public_keys.len(), 1);
        let requests = identity.requests();
        assert_eq!(
            requests[0].0.get(http::header::AUTHORIZATION).unwrap(),
            "Bearer id-token"
        );
    }
}
