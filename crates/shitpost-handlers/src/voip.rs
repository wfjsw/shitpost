//! `voip` service group. One function per operationId.
//!
//! Synapse: `rest/client/voip.py` (`VoipRestServlet`). There is no handler
//! layer for TURN — the servlet reads `config.voip` and mints credentials —
//! so this module is that servlet, plus the `get_user_by_req` cut it starts
//! with. Nothing here is process state: the credentials are a pure function of
//! the config, the clock, and the caller, which is what lets any process in
//! the pool answer the request.

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::client::voip::get_turn_server_info::v3 as turn_server;
use ruma::api::error::{Error as RumaError, ErrorBody, ErrorKind};
use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use ruma::{OwnedDeviceId, OwnedUserId};
use serde_json::json;
use shitpost_core::{ApiError, Result, Session};
use shitpost_data::repo::{accounts, appservice, auth, devices};

use crate::Ctx;
use crate::auth::login;

/// `GET /_matrix/client/v3/voip/turnServer` — getTurnServer
///
/// Hand out TURN credentials for a client about to place a call. Three
/// mutually exclusive shapes, exactly as Synapse selects them (`voip.py`):
///
/// 1. shared secret — `username = "<expiry>:<mxid>"` and `password` the
///    HMAC-SHA1 of that username under the secret, base64 with padding. This
///    is the coturn REST long-term-credential scheme; the expiry is an
///    absolute Unix time in seconds so the TURN server can reject stale
///    credentials without consulting us.
/// 2. static `turn_username` / `turn_password`, passed through untouched.
/// 3. nothing configured — `200 {}`. Clients read the empty object as "this
///    server offers no TURN", so the spec's four required fields are absent
///    rather than empty.
///
/// The guest gate is config (`turn_allow_guests`) rather than a property of
/// the credentials, matching Synapse's `get_user_by_req(..., allow_guest=...)`.
pub async fn get_turn_server(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    // Synapse authenticates before it looks at the config at all, so an
    // unauthenticated caller never learns whether TURN is configured.
    let session = Box::pin(require_user(
        ctx,
        &request,
        ctx.config.turn.turn_allow_guests,
    ))
    .await?;

    let (parts, body) = request.into_parts();
    let _request = turn_server::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;

    turn_credentials(ctx, &session)
}

/// Compose the credential body from config and the caller.
fn turn_credentials(ctx: &Ctx, session: &Session) -> Result<Response> {
    let turn = &ctx.config.turn;

    // Synapse tests `userLifetime` for truthiness: a zero lifetime disables
    // every path even when the rest of the block is configured.
    let lifetime_ms = i64::try_from(turn.turn_user_lifetime.as_millis()).unwrap_or(i64::MAX);
    if turn.turn_uris.is_empty() || lifetime_ms <= 0 {
        return no_turn_response();
    }

    let (username, password) = match nonempty(turn.turn_shared_secret.as_deref()) {
        // HMAC path wins over static credentials when both are set, as in
        // Synapse's `if turnUris and turnSecret` branch order.
        Some(shared_secret) => {
            let expiry = auth::now_ms().saturating_add(lifetime_ms) / 1000;
            let username = format!("{expiry}:{}", session.user_id);
            let password = hmac_sha1_password(shared_secret.as_bytes(), &username);
            (username, password)
        }
        None => {
            let (Some(username), Some(password)) = (
                nonempty(turn.turn_username.as_deref()),
                nonempty(turn.turn_password.as_deref()),
            ) else {
                return no_turn_response();
            };
            (username.to_owned(), password.to_owned())
        }
    };

    let response = turn_server::Response::new(
        username,
        password,
        turn.turn_uris.clone(),
        turn.turn_user_lifetime,
    );
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse answers `200 {}` when it has no TURN server to offer. Ruma's
/// response type requires the four credential fields, so this one case builds
/// the body directly rather than faking values the client would try to use.
fn no_turn_response() -> Result<Response> {
    http::Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from("{}"))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// Synapse's config truthiness: an empty string is "not configured", so a
/// `SHITPOST_TURN_SHARED_SECRET=""` cannot silently mint garbage MACs.
fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

// ---------------------------------------------------------------------------
// Auth cut — Synapse `Auth.get_user_by_req` (api/auth/internal.py +
// api/auth/base.py). The route table only records that the operation is
// authenticated; this is where the token becomes a caller, and it does so by
// asking the durable auth authority rather than any process-local session map.
// ---------------------------------------------------------------------------

/// Resolve the caller behind `request`, applying Synapse's
/// `_wrapped_get_user_by_req` gates in Synapse's order.
///
/// The `as_token` branch (`get_appservice_user`) is tried first and skips the
/// locked / account-expiry gates — those run only in the `access_tokens`
/// branch. `users.appservice_id` (which AS *registered* the account) never
/// drives them: an appservice-owned user holding an ordinary access token is
/// an ordinary token request and is gated like any other.
async fn require_user(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    allow_guests: bool,
) -> Result<Session> {
    let token = access_token_from_request(request)?;

    let appservice = Box::pin(appservice_session(ctx, request, &token)).await?;
    let (session, authenticated_entity) = match appservice {
        Some(resolved) => resolved,
        None => Box::pin(user_token_session(ctx, &token)).await?,
    };

    // Synapse `_record_request` runs after both auth branches and before the
    // guest gate, so last-seen metadata is written even for a request about to
    // be refused as guest.
    Box::pin(record_request(
        ctx,
        request,
        &token,
        &session,
        &authenticated_entity,
    ))
    .await?;

    if session.is_guest && !allow_guests {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorKind::GuestAccessForbidden,
            "Guest access not allowed",
        ));
    }
    Ok(session)
}

/// Synapse `api/auth/base.py:get_appservice_user`: the presented token is an
/// `as_token`, so the caller is the application service acting as `?user_id=`
/// (its own sender when the parameter is absent) on `?device_id=` (which must
/// name a device that exists for that user).
///
/// `Ok(None)` means "not an application service caller" and the lookup falls
/// through to the `access_tokens` branch — the same fall-through Synapse takes
/// when the peer is outside the service's `ip_range_whitelist`.
async fn appservice_session(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    token: &str,
) -> Result<Option<(Session, String)>> {
    let Some(service) = Box::pin(appservice::get_app_service_by_token(&ctx.database, token))
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
    else {
        return Ok(None);
    };

    if let Some(whitelist) = service.ip_range_whitelist.as_deref()
        && !whitelist.trim().is_empty()
        && whitelist.trim() != "null"
        && !request_client_ip(request).is_some_and(|ip| login::ip_in_whitelist(&ip, whitelist))
    {
        // Synapse returns `None` from `get_appservice_user`, so the token is
        // then looked up as an opaque access token and 401s.
        return Ok(None);
    }

    let effective_user_id = match login::query_param(request, "user_id") {
        Some(user_id) => {
            // Synapse `validate_appservice_can_control_user_id`.
            Box::pin(login::validate_appservice_can_control_user_id(
                ctx, &service, &user_id,
            ))
            .await?;
            user_id
        }
        None => service.sender.clone(),
    };

    let effective_device_id = match login::query_param(request, "device_id")
        .or_else(|| login::query_param(request, "org.matrix.msc3202.device_id"))
    {
        Some(device_id) => {
            let user: OwnedUserId = effective_user_id
                .parse()
                .map_err(|error| ApiError::internal_error(format!("as_token user_id: {error}")))?;
            let device = OwnedDeviceId::from(device_id.as_str());
            let existing = Box::pin(devices::get_device(
                &ctx.database,
                user.as_ref(),
                device.as_ref(),
            ))
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
            if existing.is_none() {
                return Err(ApiError(RumaError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorBody::Json(json!({
                        "errcode": "M_UNKNOWN_DEVICE",
                        "error": format!(
                            "Application service trying to use a device that doesn't exist \
                             ('{device_id}' for {effective_user_id})"
                        ),
                    })),
                )));
            }
            Some(device)
        }
        None => None,
    };

    let user_id: OwnedUserId = effective_user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("as_token user_id: {error}")))?;
    Ok(Some((
        Session {
            user_id,
            device_id: effective_device_id,
            appservice_id: Some(service.id.clone()),
            is_guest: false,
        },
        // Synapse `create_requester(app_service=...)`: the authenticated
        // entity is the service's sender, whoever is being impersonated.
        service.sender,
    )))
}

/// The `access_tokens` branch of Synapse's `_wrapped_get_user_by_req`, for a
/// request that presented an ordinary opaque access token.
async fn user_token_session(ctx: &Ctx, token: &str) -> Result<(Session, String)> {
    let lookup = auth::get_user_by_access_token(&ctx.database, token)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::unknown_token(false))?;

    // A token past `valid_until_ms` is a soft logout, not an unknown token:
    // the device survives and re-logs-in against it (InvalidClientTokenError
    // with soft_logout=True).
    let now = auth::now_ms();
    if token_expired(lookup.valid_until_ms, now) {
        return Err(ApiError::unknown_token(true));
    }
    if let Some(token_id) = lookup.token_id {
        // Synapse marks the row used on every request so refresh-token
        // rotation can detect reuse. The flag only moves false -> true, so
        // concurrent processes repeating it is harmless.
        auth::mark_access_token_as_used(&ctx.database, token_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
    }

    // Locked / expired gates run for **every** request that resolved through
    // `access_tokens` — Synapse applies both unconditionally in this branch.
    // The `as_token` branch above is the only one that skips them.
    if accounts::get_user_locked_status(&ctx.database, &lookup.user_id).await? {
        return Err(login::user_locked_error());
    }
    if accounts::is_account_expired(&ctx.database, &lookup.user_id, now).await? {
        return Err(login::expired_account_error());
    }

    let user_id = lookup.user_id.parse().map_err(|error| {
        ApiError::internal_error(format!("users.name is not a user id: {error}"))
    })?;
    let session = Session {
        user_id,
        device_id: lookup.device_id.map(Into::into),
        // `users.appservice_id` names which AS *registered* the account, not
        // who authenticated this request — Synapse's `Requester.app_service_id`
        // stays `None` here (see `repo::auth`).
        appservice_id: None,
        is_guest: lookup.is_guest,
    };
    // Synapse's `authenticated_entity` is `access_tokens.user_id` (the token
    // owner). It differs from the effective user only for an admin's
    // puppet token (`puppets_user_id`), which this lookup folds into
    // `user_id`; the second [`accounts::insert_user_ip`] row below then
    // covers the split from the effective side.
    let authenticated_entity = session.user_id.to_string();
    Ok((session, authenticated_entity))
}

/// Synapse `Auth._record_request` (`api/auth/base.py`): the `user_ips` upsert
/// that feeds `GET /devices`' `last_seen_*`, admin whois, and the MAU limiter.
///
/// The primary row is keyed by the **authenticated entity** (the AS sender
/// when the token was an `as_token`, else the token owner), and a request that
/// masquerades as somebody else (`authenticated_entity != user`) writes a
/// second row for the puppeted user. Synapse gates the AS / puppet rows behind
/// `track_appservice_user_ips` / `track_puppeted_user_ips` (both default
/// off); this port has no such knobs and records both rows so last-seen data
/// is complete.
async fn record_request(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    token: &str,
    session: &Session,
    authenticated_entity: &str,
) -> Result<()> {
    let user_agent = request
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    // The HTTP edge does not attach the socket peer to `HttpRequest`, so the
    // forwarding headers are the seam (`auth::login`'s `ip_range_whitelist`
    // cut reads the same ones). With no address visible the row is keyed by
    // the empty IP — still one row per (user, token), as the unique index
    // demands.
    let ip = request_client_ip(request).unwrap_or_default();
    let last_seen = auth::now_ms();

    // Synapse substitutes `dummy-device` for an appservice acting without a
    // device id so the row still names a device.
    let record_device = match (&session.device_id, &session.appservice_id) {
        (None, Some(_)) => Some("dummy-device".to_owned()),
        (device, _) => device.as_ref().map(OwnedDeviceId::to_string),
    };
    accounts::insert_user_ip(
        &ctx.database,
        authenticated_entity,
        token,
        record_device.as_deref(),
        &ip,
        user_agent,
        last_seen,
    )
    .await?;

    // The `devices` row keeps the same denormalisation Synapse merges at read
    // time (`_update_device_from_client_ips`); this write path is also what
    // device expiry reads.
    if let Some(device_id) = session.device_id.as_deref() {
        devices::update_device_last_seen(
            &ctx.database,
            session.user_id.as_str(),
            device_id.as_str(),
            &ip,
            last_seen,
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    }

    // Synapse's second `insert_client_ip` when the request is puppeting
    // (`requester.user != requester.authenticated_entity`).
    if authenticated_entity != session.user_id.as_str() {
        accounts::insert_user_ip(
            &ctx.database,
            session.user_id.as_str(),
            token,
            session.device_id.as_deref().map(|device| device.as_str()),
            &ip,
            user_agent,
            last_seen,
        )
        .await?;
    }
    Ok(())
}

/// The client address Synapse reads from `request.getClientAddress()`. The
/// HTTP edge does not plumb the socket peer into `HttpRequest`, so the
/// forwarding headers are the seam (same cut as `auth::login`'s
/// `client_ip`).
fn request_client_ip(request: &HttpRequest<Bytes>) -> Option<String> {
    if let Some(forwarded) = request.headers().get("x-forwarded-for")
        && let Ok(text) = forwarded.to_str()
    {
        let first = text.split(',').next().unwrap_or("").trim();
        if !first.is_empty() {
            return Some(first.to_owned());
        }
    }
    if let Some(real) = request.headers().get("x-real-ip")
        && let Ok(text) = real.to_str()
        && !text.trim().is_empty()
    {
        return Some(text.trim().to_owned());
    }
    None
}

/// Synapse `Auth.get_access_token_from_request` (`api/auth/base.py`): bearer
/// header or `access_token` query parameter, never both. The error is
/// `M_MISSING_TOKEN` in every failure mode, with Synapse's message text.
fn access_token_from_request(request: &HttpRequest<Bytes>) -> Result<String> {
    let auth_headers: Vec<_> = request
        .headers()
        .get_all(http::header::AUTHORIZATION)
        .iter()
        .collect();
    let query_token = request.uri().query().and_then(query_access_token);

    if !auth_headers.is_empty() {
        if query_token.is_some() {
            return Err(missing_token(
                "Mixing Authorization headers and access_token query parameters.",
            ));
        }
        if auth_headers.len() > 1 {
            return Err(missing_token("Too many Authorization headers."));
        }
        let value = auth_headers[0]
            .to_str()
            .map_err(|_| missing_token("Invalid Authorization header."))?;
        // `split(" ")` with exactly two parts: `"Bearer <token>"` and nothing
        // else. Synapse compares the scheme case-sensitively and rejects
        // `"Bearer a b"` for having too many parts.
        return match value.split(' ').collect::<Vec<_>>().as_slice() {
            ["Bearer", token] => Ok((*token).to_owned()),
            _ => Err(missing_token("Invalid Authorization header.")),
        };
    }

    query_token.ok_or_else(ApiError::missing_token)
}

fn missing_token(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, ErrorKind::MissingToken, message)
}

/// Synapse's expired-token gate (`api/auth/internal.py`): `valid_until_ms <
/// clock.time_msec()` — the cutoff instant itself is still valid, and no
/// cutoff at all never expires.
fn token_expired(valid_until_ms: Option<i64>, now: i64) -> bool {
    valid_until_ms.is_some_and(|until| until < now)
}

/// First `access_token` in the query string, form-decoded — Twisted's
/// `request.args` keeps the first occurrence of a repeated key.
fn query_access_token(query: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (form_decode(key) == "access_token").then(|| form_decode(value))
    })
}

/// Form/query percent-decoding: `+` is a space and `%XX` is a byte. A stray
/// `%` is kept literal rather than rejected, so a malformed escape can never
/// turn a well-formed request into a 401.
fn form_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            // Decoded from the byte view: a `%XX` run can sit next to a
            // multi-byte character, and slicing the `&str` by those offsets
            // would panic on a non-boundary.
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                match (high, low) {
                    (Some(high), Some(low)) => {
                        out.push((high * 16 + low) as u8);
                        index += 3;
                    }
                    _ => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// HMAC-SHA1 over `expiry:mxid`, standard padded base64 — the coturn REST
// long-term-credential wire format. The hash is fixed by that format (no
// negotiation to a newer one), and the workspace has no crypto dependency
// reachable from this crate, so the primitives live here. `test` pins them to
// FIPS 180-4 / RFC 2202 / RFC 4648 vectors.
// ---------------------------------------------------------------------------

/// The password: HMAC-SHA1(key = shared secret, message = username), base64
/// with padding. Synapse comments on the padding explicitly — the TURN server
/// computes the same string — so unpadded output would be silently wrong.
fn hmac_sha1_password(shared_secret: &[u8], username: &str) -> String {
    base64_std(&hmac_sha1(shared_secret, username.as_bytes()))
}

/// SHA-1 (FIPS 180-4).
fn sha1(message: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

    // Padding: 0x80, zeros so the length lands on 56 mod 64, then the bit
    // length as a 64-bit big-endian integer.
    let bit_len = (message.len() as u64).wrapping_mul(8);
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 80];
        for (index, word) in block.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (index, &word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    for (index, word) in state.iter().enumerate() {
        digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// HMAC-SHA1 (RFC 2104), 64-byte block.
fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    const BLOCK: usize = 64;
    let mut block_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        block_key[..20].copy_from_slice(&sha1(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK + message.len());
    let mut outer = Vec::with_capacity(BLOCK + 20);
    for byte in &block_key {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    outer.extend_from_slice(&sha1(&inner));
    sha1(&outer)
}

/// Standard base64 with padding — Python's `base64.b64encode`.
fn base64_std(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let third = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (first << 16) | (second << 8) | third;
        out.push(ALPHABET[(triple >> 18) as usize & 0x3F] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3F] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 0x3F] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 0x3F] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ruma::api::error::UnknownTokenErrorData;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_core::{Config, GeneratedEndpoint};
    use shitpost_data::entity::application_services;
    use shitpost_data::sea_orm::ActiveValue::Set;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::*;
    use crate::dispatch;

    /// Strip `--` line comments and split on `;`, as the repo-layer tests do.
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

    /// In-memory SQLite, one connection, with the accounts + auth + devices +
    /// appservice migrations applied — the real schema the auth lookup and the
    /// `user_ips` / `devices` last-seen writes run against.
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for statement in split_sql(include_str!(
            "../../shitpost-data/src/migrations/0100_accounts.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("accounts");
        }
        for statement in split_sql(include_str!(
            "../../shitpost-data/src/migrations/0200_auth.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("auth");
        }
        for statement in split_sql(include_str!(
            "../../shitpost-data/src/migrations/0300_devices.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("devices");
        }
        for statement in split_sql(include_str!(
            "../../shitpost-data/src/migrations/1500_appservice.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("appservice");
        }
        for statement in split_sql(include_str!(
            "../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"
        )) {
            db.execute_unprepared(&statement)
                .await
                .expect("appservice ephemeral");
        }
        db
    }

    fn config(turn: TurnConfig) -> Config {
        Config {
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
            turn: Box::new(turn),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },
            ..Default::default()
        }
    }

    async fn test_ctx(turn: TurnConfig) -> Ctx {
        Ctx::new(config(turn), test_db().await).await.unwrap()
    }

    /// A fully configured TURN block that matches Synapse's defaults for
    /// `turn_allow_guests` (`config/voip.py`: `True`).
    fn turn_config() -> TurnConfig {
        TurnConfig {
            turn_uris: vec!["turn:turn.example.org:3478?transport=udp".to_owned()],
            turn_shared_secret: Some("shared-secret".to_owned()),
            turn_username: None,
            turn_password: None,
            turn_allow_guests: true,
            turn_user_lifetime: Duration::from_secs(3600),
        }
    }

    async fn register(db: &DatabaseConnection, user_id: &str, guest: bool) {
        accounts::register_user(db, user_id, None, false, guest, None, None, false)
            .await
            .expect("register");
    }

    /// An account owned by application service `as_id` (`users.appservice_id`)
    /// that still authenticates with an ordinary opaque access token.
    async fn register_as_owned(db: &DatabaseConnection, user_id: &str, as_id: &str) {
        accounts::register_user(db, user_id, None, false, false, None, Some(as_id), false)
            .await
            .expect("register");
    }

    async fn issue_token(
        db: &DatabaseConnection,
        user_id: &str,
        valid_until_ms: Option<i64>,
    ) -> String {
        let token = format!("token-{user_id}-{valid_until_ms:?}");
        auth::add_access_token_to_user(
            db,
            user_id,
            &token,
            Some("DEV"),
            valid_until_ms,
            None,
            None,
        )
        .await
        .expect("token");
        token
    }

    fn get_request(token: Option<&str>, uri: &str) -> HttpRequest<Bytes> {
        get_request_headers(token, uri, &[])
    }

    fn get_request_headers(
        token: Option<&str>,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder()
            .method(http::Method::GET)
            .uri(uri.to_owned());
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Bytes::new()).unwrap()
    }

    /// Register the application service `id` with `as_token`, sender
    /// `@<id>as:example.org`, and an exclusive `@<id>_.*` user namespace.
    async fn register_as(ctx: &Ctx, id: &str, as_token: &str) {
        let model = application_services::ActiveModel {
            id: Set(id.to_owned()),
            token: Set(as_token.to_owned()),
            sender: Set(format!("@{id}as:example.org")),
            url: Set(None),
            hs_token: Set(Some("hs-tok".to_owned())),
            namespaces: Set(Some(
                serde_json::json!({ "users": [{ "regex": format!("@{id}_.*"), "exclusive": true }] })
                    .to_string(),
            )),
            protocols: Set(None),
            rate_limited: Set(false),
            supports_ephemeral: Set(false),
            ip_range_whitelist: Set(None),
        };
        appservice::upsert_app_service(&ctx.database, &model)
            .await
            .expect("upsert appservice");
    }

    /// Through `dispatch`, so the operationId routing is covered with the JSON.
    async fn call(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
        Box::pin(dispatch(
            ctx,
            GeneratedEndpoint::new(
                &["voip"],
                &["getTurnServer"],
                "GET",
                &["/voip/turnServer"],
                "/_matrix/client/v3/voip/turnServer",
                true,
            ),
            request,
        ))
        .await
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    // -- primitives ---------------------------------------------------------

    #[test]
    fn sha1_matches_the_fips_vector() {
        assert_eq!(
            sha1(b"abc"),
            [
                0xA9, 0x99, 0x3E, 0x36, 0x47, 0x06, 0x81, 0x6A, 0xBA, 0x3E, 0x25, 0x71, 0x78, 0x50,
                0xC2, 0x6C, 0x9C, 0xD0, 0xD8, 0x9D,
            ]
        );
    }

    #[test]
    fn hmac_sha1_matches_rfc_2202() {
        // RFC 2202 test case 2: the vector the TURN REST scheme lands on.
        assert_eq!(
            hmac_sha1(b"Jefe", b"what do ya want for nothing?"),
            [
                0xEF, 0xFC, 0xDF, 0x6A, 0xE5, 0xEB, 0x2F, 0xA2, 0xD2, 0x74, 0x16, 0xD5, 0xF1, 0x84,
                0xDF, 0x9C, 0x25, 0x9A, 0x7C, 0x79,
            ]
        );
        // RFC 2202 test case 1: a key shorter than the block.
        assert_eq!(
            hmac_sha1(&[0x0B; 20], b"Hi There"),
            [
                0xB6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xE2, 0x8B, 0xC0, 0xB6, 0xFB, 0x37,
                0x8C, 0x8E, 0xF1, 0x46, 0xBE, 0x00,
            ]
        );
    }

    #[test]
    fn base64_std_pads_like_python_b64encode() {
        assert_eq!(base64_std(b""), "");
        assert_eq!(base64_std(b"f"), "Zg==");
        assert_eq!(base64_std(b"fo"), "Zm8=");
        assert_eq!(base64_std(b"foo"), "Zm9v");
        assert_eq!(base64_std(b"foob"), "Zm9vYg==");
    }

    #[test]
    fn form_decode_reads_query_encoding() {
        assert_eq!(form_decode("a+b"), "a b");
        assert_eq!(form_decode("%40alice%3Aexample.org"), "@alice:example.org");
        assert_eq!(form_decode("100%"), "100%");
        assert_eq!(form_decode("%zz"), "%zz");
    }

    // -- the operation ------------------------------------------------------

    #[tokio::test]
    async fn without_turn_config_the_response_is_an_empty_object() {
        let ctx = test_ctx(TurnConfig::default()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let response = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await, serde_json::json!({}));
    }

    #[tokio::test]
    async fn shared_secret_mints_hmac_credentials_bound_to_the_caller() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let before = auth::now_ms();
        let response = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap();
        let after = auth::now_ms();
        assert_eq!(response.status(), StatusCode::OK);

        let body = body_json(response).await;
        let username = body["username"].as_str().unwrap();
        let (expiry, mxid) = username.split_once(':').unwrap();
        assert_eq!(mxid, "@alice:example.org");
        let expiry: i64 = expiry.parse().unwrap();
        // expiry = (now_ms + 1h) / 1000, and both clock readings bracket it.
        assert!(expiry >= (before + 3_600_000) / 1000);
        assert!(expiry <= (after + 3_600_000) / 1000);

        // The password is the MAC of exactly the username we were handed, so
        // the TURN server can verify it without asking us.
        assert_eq!(
            body["password"].as_str().unwrap(),
            hmac_sha1_password(b"shared-secret", username)
        );
        assert_eq!(body["ttl"], serde_json::json!(3600));
        assert_eq!(
            body["uris"],
            serde_json::json!(["turn:turn.example.org:3478?transport=udp"])
        );
    }

    #[tokio::test]
    async fn static_credentials_pass_through_when_no_shared_secret_is_set() {
        let turn = TurnConfig {
            turn_uris: vec!["turns:turn.example.org:443?transport=tcp".to_owned()],
            turn_shared_secret: None,
            turn_username: Some("static-user".to_owned()),
            turn_password: Some("static-pass".to_owned()),
            turn_allow_guests: false,
            turn_user_lifetime: Duration::from_secs(86_400),
        };
        let ctx = test_ctx(turn).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let body = body_json(
            call(
                &ctx,
                get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(
            body,
            serde_json::json!({
                "username": "static-user",
                "password": "static-pass",
                "ttl": 86_400,
                "uris": ["turns:turn.example.org:443?transport=tcp"],
            })
        );
    }

    #[tokio::test]
    async fn shared_secret_wins_when_static_credentials_are_also_set() {
        let turn = TurnConfig {
            turn_username: Some("static-user".to_owned()),
            turn_password: Some("static-pass".to_owned()),
            ..turn_config()
        };
        let ctx = test_ctx(turn).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let body = body_json(
            call(
                &ctx,
                get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
            )
            .await
            .unwrap(),
        )
        .await;
        // HMAC path, not the static pair.
        assert_ne!(body["username"], serde_json::json!("static-user"));
        assert!(
            body["username"]
                .as_str()
                .unwrap()
                .ends_with(":@alice:example.org")
        );
    }

    #[tokio::test]
    async fn half_configured_turn_block_still_offers_nothing() {
        // URIs without a secret or a static pair — Synapse falls through to `{}`.
        let turn = TurnConfig {
            turn_uris: vec!["turn:turn.example.org:3478?transport=udp".to_owned()],
            turn_shared_secret: Some(String::new()),
            turn_username: Some("static-user".to_owned()),
            turn_password: None,
            ..TurnConfig::default()
        };
        let ctx = test_ctx(turn).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let body = body_json(
            call(
                &ctx,
                get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(body, serde_json::json!({}));
    }

    #[tokio::test]
    async fn zero_user_lifetime_disables_the_credential_paths() {
        let turn = TurnConfig {
            turn_user_lifetime: Duration::ZERO,
            ..turn_config()
        };
        let ctx = test_ctx(turn).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let body = body_json(
            call(
                &ctx,
                get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(body, serde_json::json!({}));
    }

    // -- the auth cut -------------------------------------------------------

    #[tokio::test]
    async fn a_missing_token_is_missing_token() {
        let ctx = test_ctx(turn_config()).await;
        let error = call(
            &ctx,
            get_request(None, "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
    }

    #[tokio::test]
    async fn an_unknown_token_is_unknown_token() {
        let ctx = test_ctx(turn_config()).await;
        let error = call(
            &ctx,
            get_request(
                Some("not-a-real-token"),
                "/_matrix/client/v3/voip/turnServer",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        assert!(!unknown_token_soft_logout(&error));
    }

    #[tokio::test]
    async fn an_expired_token_soft_logouts() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(
            &ctx.database,
            "@alice:example.org",
            Some(auth::now_ms() - 1),
        )
        .await;

        let error = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
        assert!(unknown_token_soft_logout(&error));
    }

    #[test]
    fn token_expiry_is_a_strict_less_than() {
        // Synapse's gate: the cutoff instant itself is still valid.
        assert!(!token_expired(None, 1_000));
        assert!(!token_expired(Some(1_000), 1_000));
        assert!(token_expired(Some(999), 1_000));
    }

    #[tokio::test]
    async fn a_token_with_a_future_expiry_is_still_valid() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(
            &ctx.database,
            "@alice:example.org",
            Some(auth::now_ms() + 60_000),
        )
        .await;

        let response = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn guests_are_allowed_by_default_and_denied_when_the_config_says_so() {
        // Synapse's `VoipConfig` defaults `turn_allow_guests` to `True`, so an
        // unconfigured deployment hands guests TURN credentials.
        assert!(TurnConfig::default().turn_allow_guests);

        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@guest:example.org", true).await;
        let token = issue_token(&ctx.database, "@guest:example.org", None).await;
        let response = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let turn = TurnConfig {
            turn_allow_guests: false,
            ..turn_config()
        };
        let ctx = test_ctx(turn).await;
        register(&ctx.database, "@guest:example.org", true).await;
        let token = issue_token(&ctx.database, "@guest:example.org", None).await;
        let error = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_GUEST_ACCESS_FORBIDDEN");
    }

    /// The raw JSON error body Synapse assembles for the out-of-vocabulary
    /// errcodes (`UserLockedError`, `ORG_MATRIX_EXPIRED_ACCOUNT`,
    /// `M_UNKNOWN_DEVICE`).
    fn raw_json(error: &ApiError) -> serde_json::Value {
        let ErrorBody::Json(body) = &error.0.body else {
            panic!("expected a raw error body, got {:?}", error.0.body);
        };
        body.clone()
    }

    #[tokio::test]
    async fn a_locked_account_cannot_get_credentials() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        accounts::set_user_locked_status(&ctx.database, "@alice:example.org", true)
            .await
            .unwrap();
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let error = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        // Synapse `UserLockedError`: `401 M_USER_LOCKED` with `soft_logout`.
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(
            raw_json(&error),
            serde_json::json!({
                "errcode": "M_USER_LOCKED",
                "error": "User account has been locked",
                "soft_logout": true,
            })
        );
    }

    #[tokio::test]
    async fn an_expired_account_cannot_get_credentials() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        accounts::set_account_validity_for_user(
            &ctx.database,
            "@alice:example.org",
            auth::now_ms() - 1,
            false,
        )
        .await
        .unwrap();
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let error = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(
            raw_json(&error)["errcode"],
            serde_json::json!("ORG_MATRIX_EXPIRED_ACCOUNT")
        );
    }

    // -- the appservice branch of the auth cut ------------------------------

    #[tokio::test]
    async fn an_appservice_token_authenticates_as_the_service_sender() {
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;

        let response = call(
            &ctx,
            get_request(Some("as_tok"), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = body_json(response).await;
        assert!(
            body["username"]
                .as_str()
                .unwrap()
                .ends_with(":@as-1as:example.org")
        );
    }

    #[tokio::test]
    async fn an_appservice_may_masquerade_as_a_user_in_its_namespace() {
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;
        register(&ctx.database, "@as-1_puppet:example.org", false).await;

        let response = call(
            &ctx,
            get_request(
                Some("as_tok"),
                "/_matrix/client/v3/voip/turnServer?user_id=%40as-1_puppet%3Aexample.org",
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = body_json(response).await;
        assert!(
            body["username"]
                .as_str()
                .unwrap()
                .ends_with(":@as-1_puppet:example.org")
        );
    }

    #[tokio::test]
    async fn masquerading_outside_the_namespace_is_forbidden() {
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;
        register(&ctx.database, "@stranger:example.org", false).await;

        let error = call(
            &ctx,
            get_request(
                Some("as_tok"),
                "/_matrix/client/v3/voip/turnServer?user_id=%40stranger%3Aexample.org",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn masquerading_with_an_unknown_device_is_unknown_device() {
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;
        register(&ctx.database, "@as-1_puppet:example.org", false).await;

        let error = call(
            &ctx,
            get_request(
                Some("as_tok"),
                "/_matrix/client/v3/voip/turnServer\
                 ?user_id=%40as-1_puppet%3Aexample.org&device_id=NOPE",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(
            raw_json(&error)["errcode"],
            serde_json::json!("M_UNKNOWN_DEVICE")
        );
    }

    #[tokio::test]
    async fn the_appservice_token_path_skips_the_locked_and_expired_gates() {
        // Synapse's AS branch of `_wrapped_get_user_by_req` runs neither gate;
        // locking the service's own account does not stop its `as_token`.
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;
        register(&ctx.database, "@as-1as:example.org", false).await;
        accounts::set_user_locked_status(&ctx.database, "@as-1as:example.org", true)
            .await
            .unwrap();
        accounts::set_account_validity_for_user(
            &ctx.database,
            "@as-1as:example.org",
            auth::now_ms() - 1,
            false,
        )
        .await
        .unwrap();

        let response = call(
            &ctx,
            get_request(Some("as_tok"), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn an_appservice_owned_users_opaque_token_still_hits_the_locked_gate() {
        // `users.appservice_id` is which AS registered the account, not how
        // this request authenticated: an ordinary access token is gated.
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;
        register_as_owned(&ctx.database, "@as-1_bot:example.org", "as-1").await;
        accounts::set_user_locked_status(&ctx.database, "@as-1_bot:example.org", true)
            .await
            .unwrap();
        let token = issue_token(&ctx.database, "@as-1_bot:example.org", None).await;

        let error = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::UNAUTHORIZED);
        assert_eq!(
            raw_json(&error)["errcode"],
            serde_json::json!("M_USER_LOCKED")
        );
    }

    #[tokio::test]
    async fn an_appservice_owned_users_opaque_token_still_hits_the_expiry_gate() {
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;
        register_as_owned(&ctx.database, "@as-1_bot:example.org", "as-1").await;
        accounts::set_account_validity_for_user(
            &ctx.database,
            "@as-1_bot:example.org",
            auth::now_ms() - 1,
            false,
        )
        .await
        .unwrap();
        let token = issue_token(&ctx.database, "@as-1_bot:example.org", None).await;

        let error = call(
            &ctx,
            get_request(Some(&token), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(
            raw_json(&error)["errcode"],
            serde_json::json!("ORG_MATRIX_EXPIRED_ACCOUNT")
        );
    }

    // -- Synapse `Auth._record_request` -------------------------------------

    #[tokio::test]
    async fn a_request_records_last_seen_ip_for_the_devices_endpoint() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let user: OwnedUserId = "@alice:example.org".try_into().unwrap();
        let device = OwnedDeviceId::from("DEV");
        devices::store_device(
            &ctx.database,
            user.as_ref(),
            device.as_ref(),
            Some("A test device"),
        )
        .await
        .unwrap();
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let response = call(
            &ctx,
            get_request_headers(
                Some(&token),
                "/_matrix/client/v3/voip/turnServer",
                &[
                    ("x-forwarded-for", "203.0.113.5"),
                    ("user-agent", "TestClient/1.0"),
                ],
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let rows = accounts::get_user_ip_and_agents(&ctx.database, "@alice:example.org")
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].user_id, "@alice:example.org");
        assert_eq!(rows[0].access_token, token);
        assert_eq!(rows[0].device_id.as_deref(), Some("DEV"));
        assert_eq!(rows[0].ip, "203.0.113.5");
        assert_eq!(rows[0].user_agent, "TestClient/1.0");
        assert!(rows[0].last_seen > 0);

        let row = devices::get_device(&ctx.database, user.as_ref(), device.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.ip.as_deref(), Some("203.0.113.5"));
        assert_eq!(Some(rows[0].last_seen), row.last_seen);
    }

    #[tokio::test]
    async fn an_appservice_masquerade_records_both_the_sender_and_the_puppet() {
        let ctx = test_ctx(turn_config()).await;
        register_as(&ctx, "as-1", "as_tok").await;
        register(&ctx.database, "@as-1_puppet:example.org", false).await;

        let response = call(
            &ctx,
            get_request(
                Some("as_tok"),
                "/_matrix/client/v3/voip/turnServer?user_id=%40as-1_puppet%3Aexample.org",
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let sender_rows = accounts::get_user_ip_and_agents(&ctx.database, "@as-1as:example.org")
            .await
            .unwrap();
        assert_eq!(sender_rows.len(), 1);
        assert_eq!(sender_rows[0].device_id.as_deref(), Some("dummy-device"));

        let puppet_rows =
            accounts::get_user_ip_and_agents(&ctx.database, "@as-1_puppet:example.org")
                .await
                .unwrap();
        assert_eq!(puppet_rows.len(), 1);
    }

    #[tokio::test]
    async fn the_query_parameter_carries_the_token_too() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let uri = format!("/_matrix/client/v3/voip/turnServer?access_token={token}&fish=haddock");
        let response = call(&ctx, get_request(None, &uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn mixing_token_sources_is_missing_token() {
        let ctx = test_ctx(turn_config()).await;
        register(&ctx.database, "@alice:example.org", false).await;
        let token = issue_token(&ctx.database, "@alice:example.org", None).await;

        let error = call(
            &ctx,
            get_request(
                Some(&token),
                "/_matrix/client/v3/voip/turnServer?access_token=other",
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
        assert!(
            error
                .0
                .to_string()
                .contains("Mixing Authorization headers and access_token query parameters")
        );
    }

    #[tokio::test]
    async fn a_malformed_authorization_header_is_missing_token() {
        let ctx = test_ctx(turn_config()).await;
        let request = HttpRequest::builder()
            .method(http::Method::GET)
            .uri("/_matrix/client/v3/voip/turnServer")
            .header(http::header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .body(Bytes::new())
            .unwrap();
        let error = call(&ctx, request).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
        assert!(error.0.to_string().contains("Invalid Authorization header"));
    }

    #[tokio::test]
    async fn a_token_without_a_user_row_is_unknown_token() {
        // The auth authority INNER JOINs `users`: a token whose owner has no
        // account is invisible, exactly as Synapse's `_query_for_auth`.
        let ctx = test_ctx(turn_config()).await;
        auth::add_access_token_to_user(
            &ctx.database,
            "@ghost:example.org",
            "orphan-token",
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let error = call(
            &ctx,
            get_request(Some("orphan-token"), "/_matrix/client/v3/voip/turnServer"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
    }

    fn unknown_token_soft_logout(error: &ApiError) -> bool {
        matches!(
            error.error_kind(),
            Some(ErrorKind::UnknownToken(UnknownTokenErrorData { soft_logout, .. })) if *soft_logout
        )
    }
}
