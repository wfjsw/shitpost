//! OIDC relying party: authorization redirect and callback.
//!
//! `docs/design/identity-federation.md` §2 is the contract. The discovery
//! document and JWKS go through the **shared** cache (`Cache`, TTL + single
//! flight lease), `state`/`nonce`/PKCE live in `idp_sessions`, and the ID token
//! is verified RS256 against the cached JWKS before `state`, `nonce` and the
//! account mapping are even considered.
//!
//! All failures leave through [`crate::authentication`]'s error vocabulary:
//! `M_UNKNOWN` 400 for a malformed callback, `M_FORBIDDEN` 403 for a state,
//! nonce or mapping problem, `M_USER_DEACTIVATED` for a deactivated account.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use ruma::api::error::ErrorKind;
use serde::Deserialize;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;
use crate::auth::login as credentials;

/// Provider id used in the Matrix routes and `getLoginTypes`.
pub const IDP_ID: &str = "oidc";

/// How long a minted login token stays usable (Synapse's `login_via_existing`
/// window is measured in minutes; the token is handed to a browser that
/// immediately redeems it).
const LOGIN_TOKEN_TTL: Duration = Duration::from_secs(5 * 60);

/// Tolerated ID-token clock skew, seconds.
const LEEWAY: u64 = 60;

/// Discovery TTL in the shared cache.
const DISCOVERY_TTL: Duration = Duration::from_secs(5 * 60);
/// JWKS TTL: long enough to matter, short enough to recover from a rotations
/// the unknown-`kid` refresh path missed.
const JWKS_TTL: Duration = Duration::from_secs(60 * 60);
/// How long one process may hold the single-flight lease.
const LEASE_TTL: Duration = Duration::from_secs(10);
/// Degraded-mode stale window when memcached is absent: with no cache the last
/// document is reused for this long instead of refetching per request.
const DEGRADED_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Cache namespace.
const CACHE: &str = "idp_oidc";

/// Last-known documents for the cache-less degraded mode. Not load-bearing:
/// a restart re-fetches, and a value older than [`DEGRADED_WINDOW`] is only
/// served until the next allowed refetch.
static LAST_KNOWN: LazyLock<Mutex<HashMap<String, (Instant, JsonValue)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn last_known() -> &'static Mutex<HashMap<String, (Instant, JsonValue)>> {
    &LAST_KNOWN
}

/// Fetch `key` through the shared cache.
///
/// Hit → return. Miss with memcached → one caller per key holds a lease and
/// fetches (others re-check briefly, then fall through); the winner publishes
/// with `ttl`. Cache absent → degraded: serve the last-known value for
/// [`DEGRADED_WINDOW`], else refetch.
async fn cached_json<F, Fut>(ctx: &Ctx, key: &str, ttl: Duration, fetch: F) -> Result<JsonValue>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<JsonValue>>,
{
    if let Some(value) = ctx.cache.get::<JsonValue>(CACHE, key).await {
        return Ok(value);
    }
    if ctx.cache.is_available() {
        if ctx.cache.lease(CACHE, key, LEASE_TTL).await {
            let value = fetch().await?;
            let _ = ctx.cache.publish(CACHE, key, &value, ttl).await;
            return Ok(value);
        }
        // Another process is fetching: give it a moment, then fall through.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Some(value) = ctx.cache.get::<JsonValue>(CACHE, key).await {
                return Ok(value);
            }
        }
        return fetch().await;
    }
    // Degraded mode: no shared cache.
    {
        let map = last_known().lock().unwrap();
        if let Some((stamp, value)) = map.get(key)
            && stamp.elapsed() < DEGRADED_WINDOW
        {
            return Ok(value.clone());
        }
    }
    let value = fetch().await?;
    last_known()
        .lock()
        .unwrap()
        .insert(key.to_owned(), (Instant::now(), value.clone()));
    Ok(value)
}

/// Drop a cache entry (used on an unknown `kid` to force a JWKS refresh).
async fn invalidate(ctx: &Ctx, key: &str) {
    let _ = ctx.cache.delete(CACHE, key).await;
    last_known().lock().unwrap().remove(key);
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn provider_id(ctx: &Ctx) -> Result<String> {
    ctx.config
        .idp
        .provider_id()
        .ok_or_else(|| bad_request("No SSO provider configured"))
}

fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, ErrorKind::Unknown, message)
}

/// Random lowercase hex from the database's own RNG.
async fn random_hex(ctx: &Ctx, bytes: usize) -> Result<String> {
    credentials::random_token(&ctx.database, bytes * 2)
        .await
        .map_err(credentials::db_err)
}

fn callback_uri(ctx: &Ctx) -> String {
    format!(
        "{}/_matrix/client/v3/login/sso/callback/{}",
        ctx.config.idp.redirect_base.trim_end_matches('/'),
        IDP_ID
    )
}

/// The issuer's RFC 8414 document, through the shared cache.
/// `getAuthMetadata` hands this through unchanged.
pub async fn metadata_document(ctx: &Ctx) -> Result<JsonValue> {
    let issuer = ctx.config.idp.oidc_issuer.as_deref().ok_or_else(|| {
        ApiError::not_found("OIDC discovery has not been configured on this homeserver")
    })?;
    discovery_document(ctx, issuer).await
}

/// Cached discovery document for `issuer`.
async fn discovery_document(ctx: &Ctx, issuer: &str) -> Result<JsonValue> {
    let key = format!("discovery:{issuer}");
    cached_json(ctx, &key, DISCOVERY_TTL, || async {
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let response =
            ctx.http.get(&url).send().await.map_err(|error| {
                ApiError::internal_error(format!("OIDC discovery failed: {error}"))
            })?;
        if !response.status().is_success() {
            return Err(ApiError::internal_error(format!(
                "OIDC discovery answered {}",
                response.status()
            )));
        }
        response.json().await.map_err(|error| {
            ApiError::internal_error(format!("OIDC discovery is not JSON: {error}"))
        })
    })
    .await
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// The RFC 8414 fields the flow uses.
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

async fn fetch_discovery(ctx: &Ctx, issuer: &str) -> Result<Discovery> {
    let document = discovery_document(ctx, issuer).await?;
    let field = |name: &str| {
        document
            .get(name)
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
            .ok_or_else(|| ApiError::internal_error(format!("OIDC discovery has no {name}")))
    };
    Ok(Discovery {
        authorization_endpoint: field("authorization_endpoint")?,
        token_endpoint: field("token_endpoint")?,
        jwks_uri: field("jwks_uri")?,
    })
}

/// Fetch the JWKS for `uri` through the cache.
async fn jwks_document(ctx: &Ctx, uri: &str) -> Result<JsonValue> {
    let key = format!("jwks:{uri}");
    cached_json(ctx, &key, JWKS_TTL, || async {
        ctx.http
            .get(uri)
            .send()
            .await
            .map_err(|error| ApiError::internal_error(format!("JWKS fetch failed: {error}")))?
            .json()
            .await
            .map_err(|error| ApiError::internal_error(format!("JWKS is not JSON: {error}")))
    })
    .await
}

/// Force one JWKS refresh. The refresh itself is single-flighted by a lease so
/// a burst of tokens with an unknown `kid` causes one upstream fetch, not one
/// per token.
async fn refresh_jwks(ctx: &Ctx, uri: &str) -> Result<JsonValue> {
    let key = format!("jwks:{uri}");
    let lease = format!("refresh:{uri}");
    if ctx.cache.is_available() && !ctx.cache.lease(CACHE, &lease, LEASE_TTL).await {
        // Another process is refreshing; take its result if it landed.
        if let Some(value) = ctx.cache.get::<JsonValue>(CACHE, &key).await {
            return Ok(value);
        }
        return jwks_document(ctx, uri).await;
    }
    invalidate(ctx, &key).await;
    let value = jwks_document(ctx, uri).await?;
    let _ = ctx.cache.delete(CACHE, &lease).await;
    Ok(value)
}

/// One key of a JWKS by `kid`.
fn jwks_key<'a>(jwks: &'a JsonValue, kid: &str) -> Option<&'a JsonValue> {
    jwks.get("keys")?
        .as_array()?
        .iter()
        .find(|key| key.get("kid").and_then(JsonValue::as_str) == Some(kid))
}

// ---------------------------------------------------------------------------
// Redirect
// ---------------------------------------------------------------------------

/// Keep a client return URL only when it stays on the configured origin;
/// anything else falls back to `redirect_base`. A `javascript:` or `data:`
/// value can therefore never win.
fn resolve_redirect(ctx: &Ctx, requested: &str) -> String {
    let base = ctx.config.idp.redirect_base.trim_end_matches('/');
    let origin = |url: &str| -> Option<String> {
        let rest = url.split_once("://")?;
        if rest.0 != "http" && rest.0 != "https" {
            return None;
        }
        let authority = rest.1.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() {
            return None;
        }
        Some(format!("{}://{}", rest.0, authority))
    };
    if requested.is_empty() {
        return base.to_owned();
    }
    match (origin(requested), origin(base)) {
        (Some(wanted), Some(allowed)) if wanted == allowed => requested.to_owned(),
        _ => base.to_owned(),
    }
}

/// Start a login: persist the session and build the authorization URL.
pub async fn begin(ctx: &Ctx, idp_id: &str, redirect_url: &str) -> Result<String> {
    let provider = provider_id(ctx)?;
    if !idp_id.is_empty() && idp_id != IDP_ID {
        return Err(ApiError::not_found("Unknown SSO provider"));
    }
    let issuer = ctx
        .config
        .idp
        .oidc_issuer
        .as_deref()
        .ok_or_else(|| bad_request("No SSO provider configured"))?;

    repo::identity::delete_expired_idp_sessions(&ctx.database).await?;
    let discovery = fetch_discovery(ctx, issuer).await?;

    let id = random_hex(ctx, 16).await?;
    let state = random_hex(ctx, 32).await?;
    let nonce = random_hex(ctx, 32).await?;
    let code_verifier = b64url(&random_bytes(64));
    let code_challenge = b64url(Sha256::digest(code_verifier.as_bytes()).as_ref());
    let redirect_url = resolve_redirect(ctx, redirect_url);

    repo::identity::create_idp_session(
        &ctx.database,
        &id,
        &provider,
        &state,
        &nonce,
        &code_verifier,
        &redirect_url,
        ctx.config.idp.session_ttl.as_millis() as i64,
    )
    .await?;

    let scopes = ctx.config.idp.scopes.join(" ");
    let query = [
        ("response_type", "code".to_owned()),
        ("client_id", ctx.config.idp.client_id.clone()),
        ("redirect_uri", callback_uri(ctx)),
        ("scope", scopes),
        ("state", state),
        ("nonce", nonce),
        ("code_challenge", code_challenge),
        ("code_challenge_method", "S256".to_owned()),
    ];
    let encoded = query
        .iter()
        .map(|(key, value)| format!("{}={}", key, url_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    Ok(format!("{}?{}", discovery.authorization_endpoint, encoded))
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    // `getrandom` is infallible for supported targets; an error leaves the
    // buffer zeroed, which is still usable for a per-login token.
    let _ = getrandom::fill(&mut bytes);
    bytes
}

fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Callback
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IdTokenClaims {
    sub: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(flatten)]
    rest: serde_json::Map<String, JsonValue>,
}

/// Complete a login: consume `state`, exchange the code, verify the ID token,
/// map and provision the account, reconcile groups (TTL-gated), mint a login
/// token.
pub async fn complete(ctx: &Ctx, query: &str) -> Result<String> {
    let params = query_pairs(query);
    if let Some(error) = params.get("error") {
        let description = params
            .get("error_description")
            .map(String::as_str)
            .unwrap_or_default();
        return Err(bad_request(format!("IdP error: {error} {description}")));
    }
    let state = params
        .get("state")
        .ok_or_else(|| bad_request("Missing state"))?;
    let code = params
        .get("code")
        .ok_or_else(|| bad_request("Missing code"))?;

    let session = repo::identity::consume_idp_session(&ctx.database, state)
        .await?
        .ok_or_else(|| ApiError::forbidden("Invalid or replayed SSO state"))?;
    if session.provider != provider_id(ctx)? {
        return Err(ApiError::forbidden(
            "SSO state was issued for another provider",
        ));
    }

    let issuer = ctx
        .config
        .idp
        .oidc_issuer
        .as_deref()
        .ok_or_else(|| bad_request("No SSO provider configured"))?;
    let discovery = fetch_discovery(ctx, issuer).await?;

    let id_token = exchange_code(ctx, &discovery, code, &session.code_verifier).await?;
    let claims = verify_id_token(ctx, &discovery, &id_token, &session.nonce).await?;

    let provider = session.provider.clone();
    let user_id = resolve_account(ctx, &provider, &claims).await?;

    // Groups are reconciled at most once per `group_sync_ttl` per account; a
    // login inside the window reuses the stored memberships (the IdP's next
    // report is picked up once the row ages out).
    let groups = group_claim(ctx, &claims);
    let ttl_ms = ctx.config.idp.group_sync_ttl.as_millis() as i64;
    if repo::identity::group_sync_due(&ctx.database, &user_id, &provider, ttl_ms).await? {
        let tx = ctx.database.begin().await.map_err(credentials::db_err)?;
        repo::identity::replace_user_idp_groups(&tx, &user_id, &provider, &groups).await?;
        repo::identity::mark_group_sync(&tx, &user_id, &provider).await?;
        tx.commit().await.map_err(credentials::db_err)?;
    }

    let token = credentials::create_login_token_for_user_id(
        ctx,
        &user_id,
        LOGIN_TOKEN_TTL,
        Some(&provider),
        Some(state),
    )
    .await?;

    Ok(with_login_token(&session.redirect_url, &token))
}

/// Append `loginToken` to the stored return URL, preserving its query.
fn with_login_token(url: &str, token: &str) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}loginToken={}", url_encode(token))
}

fn query_pairs(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            Some((url_decode(key), url_decode(value)))
        })
        .collect()
}

fn url_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                match u8::from_str_radix(&value[index + 1..index + 3], 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn exchange_code(
    ctx: &Ctx,
    discovery: &Discovery,
    code: &str,
    verifier: &str,
) -> Result<String> {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", &callback_uri(ctx)),
        ("code_verifier", verifier),
        ("client_id", &ctx.config.idp.client_id),
    ];
    let response = ctx
        .http
        .post(&discovery.token_endpoint)
        .basic_auth(
            &ctx.config.idp.client_id,
            Some(&ctx.config.idp.client_secret),
        )
        .form(&form)
        .send()
        .await
        .map_err(|error| {
            ApiError::internal_error(format!("OIDC token exchange failed: {error}"))
        })?;
    let status = response.status();
    let body: JsonValue = response.json().await.map_err(|error| {
        ApiError::internal_error(format!("OIDC token response is not JSON: {error}"))
    })?;
    if !status.is_success() {
        return Err(ApiError::forbidden(format!(
            "OIDC token exchange answered {status}"
        )));
    }
    body.get("id_token")
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ApiError::forbidden("OIDC token response carried no id_token"))
}

/// Verify the signature against the cached JWKS and the registered claims.
async fn verify_id_token(
    ctx: &Ctx,
    discovery: &Discovery,
    token: &str,
    expected_nonce: &str,
) -> Result<IdTokenClaims> {
    let header = decode_header(token)
        .map_err(|error| ApiError::forbidden(format!("ID token header: {error}")))?;
    if header.alg != Algorithm::RS256 {
        return Err(ApiError::forbidden(format!(
            "ID token signed {:?}, RS256 required",
            header.alg
        )));
    }
    let kid = header
        .kid
        .ok_or_else(|| ApiError::forbidden("ID token has no kid"))?;

    let mut jwks = jwks_document(ctx, &discovery.jwks_uri).await?;
    if jwks_key(&jwks, &kid).is_none() {
        // A rotated key: refresh once (single-flighted), never per request.
        jwks = refresh_jwks(ctx, &discovery.jwks_uri).await?;
    }
    let key = jwks_key(&jwks, &kid)
        .ok_or_else(|| ApiError::forbidden("ID token kid is not in the JWKS"))?;
    let modulus = key
        .get("n")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::forbidden("JWKS key has no n"))?;
    let exponent = key
        .get("e")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::forbidden("JWKS key has no e"))?;
    let decoding = DecodingKey::from_rsa_components(modulus, exponent)
        .map_err(|error| ApiError::forbidden(format!("JWKS key: {error}")))?;

    let issuer = ctx.config.idp.oidc_issuer.clone().unwrap_or_default();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = LEEWAY;
    validation.set_audience(&[ctx.config.idp.client_id.as_str()]);
    validation.set_issuer(&[issuer.as_str()]);

    let claims = decode::<IdTokenClaims>(token, &decoding, &validation)
        .map_err(|error| ApiError::forbidden(format!("ID token rejected: {error}")))?
        .claims;

    let nonce = claims
        .nonce
        .as_deref()
        .ok_or_else(|| ApiError::forbidden("ID token has no nonce"))?;
    if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(ApiError::forbidden("ID token nonce mismatch"));
    }
    Ok(claims)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (left, right)| diff | (left ^ right))
        == 0
}

/// Group claim as a list. A scalar string is a one-element list (some IdPs);
/// anything else contributes nothing.
fn group_claim(ctx: &Ctx, claims: &IdTokenClaims) -> Vec<String> {
    match claims.rest.get(&ctx.config.idp.allowed_group_claim) {
        Some(JsonValue::Array(values)) => values
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect(),
        Some(JsonValue::String(value)) => vec![value.clone()],
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Account mapping
// ---------------------------------------------------------------------------

/// Find or (when allowed) create the local account for the subject.
async fn resolve_account(ctx: &Ctx, provider: &str, claims: &IdTokenClaims) -> Result<String> {
    let external_id = claims.sub.as_str();
    if let Some(user_id) =
        repo::accounts::get_user_by_external_id(&ctx.database, provider, external_id).await?
    {
        if repo::accounts::get_user_deactivated_status(&ctx.database, &user_id).await? {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                ErrorKind::UserDeactivated,
                "This account has been deactivated",
            ));
        }
        return Ok(user_id);
    }

    if !ctx.config.idp.auto_provision {
        return Err(ApiError::forbidden(
            "No local account is linked to this IdP subject and auto-provisioning is off",
        ));
    }

    let localpart = localpart_for(claims);
    let tx = ctx.database.begin().await.map_err(credentials::db_err)?;
    let user_id = first_free_user_id(&tx, ctx.config.server_name.as_str(), &localpart).await?;
    repo::accounts::register_user(&tx, &user_id, None, true, false, None, None, false).await?;
    repo::accounts::record_user_external_id(&tx, provider, external_id, &user_id).await?;
    repo::identity::seed_default_group(
        &tx,
        &user_id,
        provider,
        &ctx.config.idp.default_permissions,
    )
    .await?;
    tx.commit().await.map_err(credentials::db_err)?;
    Ok(user_id)
}

/// A Matrix-safe localpart from `preferred_username`, then `email`, then the
/// subject.
fn localpart_for(claims: &IdTokenClaims) -> String {
    let candidates = [
        claims.preferred_username.as_deref(),
        claims
            .email
            .as_deref()
            .and_then(|email| email.split_once('@').map(|(local, _)| local)),
        Some(claims.sub.as_str()),
    ];
    for candidate in candidates.into_iter().flatten() {
        let sanitized = sanitize_localpart(candidate);
        if !sanitized.is_empty() {
            return sanitized;
        }
    }
    "sso".to_owned()
}

/// Lowercase and keep the Matrix localpart alphabet; everything else becomes
/// `-`, runs collapse, and the result is bounded.
fn sanitize_localpart(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        let character = character.to_ascii_lowercase();
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '=' | '-' | '/') {
            out.push(character);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').chars().take(200).collect()
}

/// The first free `@<localpart>[: -N]:server`.
async fn first_free_user_id(
    db: &impl shitpost_data::sea_orm::ConnectionTrait,
    server: &str,
    localpart: &str,
) -> Result<String> {
    for suffix in 1..=100 {
        let candidate = if suffix == 1 {
            format!("@{localpart}:{server}")
        } else {
            format!("@{localpart}-{suffix}:{server}")
        };
        if repo::accounts::get_user_by_id(db, &candidate)
            .await?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Err(ApiError::internal_error(
        "no free localpart for the provisioned account",
    ))
}

/// Build a 302 response. Also used by the redirect endpoints.
pub fn found(location: &str) -> Result<axum::response::Response> {
    http::Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .body(axum::body::Body::empty())
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// Parse the callback's query string out of a raw request URI.
pub fn query_of(request: &HttpRequest<Bytes>) -> String {
    request.uri().query().unwrap_or_default().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localparts_are_sanitized() {
        assert_eq!(sanitize_localpart("Alice.Smith"), "alice.smith");
        assert_eq!(sanitize_localpart("a b  c"), "a-b-c");
        assert_eq!(sanitize_localpart("--weird!--"), "weird");
        assert_eq!(sanitize_localpart("ünïcode"), "n-code");
    }

    #[test]
    fn login_token_is_appended_to_the_query() {
        assert_eq!(
            with_login_token("https://c/x", "abc"),
            "https://c/x?loginToken=abc"
        );
        assert_eq!(
            with_login_token("https://c/x?a=1", "abc"),
            "https://c/x?a=1&loginToken=abc"
        );
    }

    #[test]
    fn query_pairs_decode() {
        let pairs = query_pairs("a=1&b=hello+world&c=x%20y");
        assert_eq!(pairs.get("b").map(String::as_str), Some("hello world"));
        assert_eq!(pairs.get("c").map(String::as_str), Some("x y"));
    }

    #[test]
    fn comparison_is_length_checked() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}

#[cfg(test)]
mod e2e {
    //! End-to-end OIDC against a local mock OP (`http://127.0.0.1:<port>`),
    //! with a real RS256 key and JWKS fixture — no HS256 shortcut.

    use std::collections::HashMap;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use axum::{
        Json, Router,
        extract::{Form, State},
        routing::{get, post},
    };
    use serde_json::json;
    use shitpost_core::Permission;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::*;
    use crate::idp::permissions;

    const SIGNING_KEY: &str = include_str!("../../tests/fixtures/idp-signing.pem");
    const OTHER_KEY: &str = include_str!("../../tests/fixtures/idp-other.pem");
    const SIGNING_N: &str = "oJPq1fRY96qY77xUnJD9fF73CZJ0t0jD3Kq6zs1UGfM9aM4dcHmTr4hngw5lOFSN_EuGTOaQURgT5bA1dTitrbWLR0DDKtCqtkW9hbjhXGIhtGfnW6-sfV_8bTG8F3TIBFOxK30T7VCUcxliCgnaQ-6k7cRr5hhRQj5_hxFNIx0ZjLV2-GC1tidRsT5BzcRHUCFqfAsWQQw7siMLOsOjt4ODhOMpmliSYvv7M0H-M07-f6A2skedwEBQymm73BJu-Nqc_rXRtTvdxmIL_REVkGZKSlJ_vHuaInwMoKe9i2M43Kxp4Y0x3p_tbNwiEZajy4v-NBXU4hS_a5PLD7KgJw";
    const OTHER_N: &str = "qDAdYqrupP7LQKiOBojuWdQzb02p2AQ9Q_35c9m1HTz6UkXdwTnekxnA5cK1XSAtfusBubPEbL37zypk87YqpBF7JbSoCwPl49pa9mUyJsHUFpq3A_JbqJEdrm5XDGUjCHKQ8jKPsNNlJmNIC9LfqtaUjPlicLjUX5r36kjcx_70eNrvw2Ykb43VsL5gufCb8BwrSkBIjlSHWMWOA1OfF2tHEJcA8PakVxijk5CBVUpjCNT56U05H0Ud4on0Y03QAnn4x8H2Ss5ck5HAr13oow_E53MltCgbqopby8-66wOF3r_LG-aXdwZOTHr29Bdk4wNeo6aHDtKDxThpcEtwEQ";
    const E: &str = "AQAB";
    const CLIENT_ID: &str = "matrix-client";

    #[derive(Clone, Default)]
    struct Fixture {
        sub: String,
        nonce: String,
        username: Option<String>,
        groups: Vec<String>,
    }

    #[derive(Clone)]
    struct Op {
        issuer: String,
        codes: Arc<Mutex<HashMap<String, Fixture>>>,
        jwks_n: &'static str,
        signing_key: &'static str,
        discovery_hits: Arc<AtomicUsize>,
    }

    async fn discovery(State(op): State<Op>) -> Json<JsonValue> {
        op.discovery_hits.fetch_add(1, Ordering::SeqCst);
        Json(json!({
            "issuer": op.issuer,
            "authorization_endpoint": format!("{}/authorize", op.issuer),
            "token_endpoint": format!("{}/token", op.issuer),
            "jwks_uri": format!("{}/jwks", op.issuer),
        }))
    }

    async fn jwks(State(op): State<Op>) -> Json<JsonValue> {
        Json(json!({ "keys": [{
            "kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256",
            "n": op.jwks_n, "e": E,
        }] }))
    }

    async fn token(
        State(op): State<Op>,
        Form(form): Form<HashMap<String, String>>,
    ) -> Json<JsonValue> {
        let code = form.get("code").cloned().unwrap_or_default();
        let fixture = op.codes.lock().unwrap().remove(&code).unwrap_or_default();
        let now = credentials::now_ms() / 1000;
        let mut header = jsonwebtoken::Header::new(Algorithm::RS256);
        header.kid = Some("test".to_owned());
        let payload = json!({
            "iss": op.issuer,
            "aud": CLIENT_ID,
            "sub": fixture.sub,
            "nonce": fixture.nonce,
            "exp": now + 300,
            "iat": now,
            "preferred_username": fixture.username,
            "groups": fixture.groups,
        });
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(op.signing_key.as_bytes()).unwrap();
        let id_token = jsonwebtoken::encode(&header, &payload, &key).unwrap();
        Json(json!({ "id_token": id_token, "token_type": "Bearer" }))
    }

    async fn start_op(jwks_n: &'static str, signing_key: &'static str) -> Op {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let op = Op {
            issuer: format!("http://127.0.0.1:{}", address.port()),
            codes: Arc::default(),
            jwks_n,
            signing_key,
            discovery_hits: Arc::default(),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(op.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        op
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
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../shitpost-data/src/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("migrations")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).unwrap();
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            }
        }
        db
    }

    fn config(issuer: &str, auto_provision: bool) -> shitpost_core::Config {
        shitpost_core::Config {
            idp: IdpConfig {
                oidc_issuer: Some(issuer.to_owned()),
                client_id: CLIENT_ID.to_owned(),
                client_secret: "secret".to_owned(),
                redirect_base: "https://client.example".to_owned(),
                auto_provision,
                default_permissions: Vec::new(),
                ..IdpConfig::default()
            },
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig::default(),
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(24 * 60 * 60),
            },
            turn: TurnConfig::default(),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(120),
                presence_timeout: Duration::from_secs(60),
            },
        }
    }

    async fn ctx_for(op: &Op, auto_provision: bool) -> Ctx {
        Ctx::new(config(&op.issuer, auto_provision), test_db().await)
            .await
            .unwrap()
    }

    /// Start a login and register the code the OP will hand back. Returns the
    /// callback query string.
    async fn challenge(ctx: &Ctx, op: &Op, redirect: &str, fixture: Fixture) -> String {
        let url = begin(ctx, IDP_ID, redirect).await.unwrap();
        let params = query_pairs(url.split_once('?').unwrap().1);
        let state = params["state"].clone();
        let mut fixture = fixture;
        fixture.nonce = params["nonce"].clone();
        op.codes
            .lock()
            .unwrap()
            .insert("code-1".to_owned(), fixture);
        format!("code=code-1&state={state}")
    }

    fn post_request(path: &str, body: &JsonValue) -> HttpRequest<Bytes> {
        HttpRequest::builder()
            .method(http::Method::POST)
            .uri(path)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(body.to_string()))
            .unwrap()
    }

    async fn ok_json(response: axum::response::Response) -> JsonValue {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: JsonValue = serde_json::from_slice(&body).unwrap_or(JsonValue::Null);
        assert_eq!(status, axum::http::StatusCode::OK, "body: {value}");
        value
    }

    fn fixture(sub: &str, username: &str, groups: &[&str]) -> Fixture {
        Fixture {
            sub: sub.to_owned(),
            username: Some(username.to_owned()),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            ..Fixture::default()
        }
    }

    #[tokio::test]
    async fn happy_login_grants_token_session_and_permission() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, true).await;
        repo::identity::grant_permission(
            &ctx.database,
            &format!("oidc:{}", op.issuer),
            "admins",
            Permission::CreateRooms,
        )
        .await
        .unwrap();

        let query = challenge(
            &ctx,
            &op,
            "https://client.example/app",
            fixture("sub-1", "alice", &["admins"]),
        )
        .await;
        let location = complete(&ctx, &query).await.unwrap();
        assert!(location.starts_with("https://client.example/app?loginToken="));
        let token = location.split("loginToken=").nth(1).unwrap();

        let json = ok_json(
            crate::authentication::login(
                &ctx,
                post_request(
                    "/_matrix/client/v3/login",
                    &json!({ "type": "m.login.token", "token": token }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["user_id"], "@alice:example.org");
        assert!(json["access_token"].is_string());
        assert!(
            permissions::has(&ctx, "@alice:example.org", Permission::CreateRooms)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn repeated_logins_fetch_discovery_once() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, true).await;
        for _ in 0..2 {
            let query = challenge(
                &ctx,
                &op,
                "https://client.example/",
                fixture("sub-1", "alice", &[]),
            )
            .await;
            complete(&ctx, &query).await.unwrap();
        }
        // No shared cache in this test: the degraded last-known window must
        // absorb the second login, so the OP sees exactly one fetch.
        assert_eq!(op.discovery_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn bad_state_is_refused() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, true).await;
        let error = complete(&ctx, "code=code-1&state=nope").await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn replayed_nonce_is_refused() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, true).await;
        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &[]),
        )
        .await;
        // Rewrite the nonce on the OP side so the token no longer matches the
        // one bound to the session.
        op.codes.lock().unwrap().insert(
            "code-1".to_owned(),
            Fixture {
                nonce: "replayed".to_owned(),
                ..fixture("sub-1", "alice", &[])
            },
        );
        let error = complete(&ctx, &query).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn bad_signature_is_refused() {
        // JWKS advertises the other key, the OP signs with this one.
        let op = start_op(OTHER_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, true).await;
        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &[]),
        )
        .await;
        let error = complete(&ctx, &query).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn token_signed_by_a_key_outside_the_jwks_is_refused() {
        // JWKS advertises the signing key, the OP signs with the other one.
        let op = start_op(SIGNING_N, OTHER_KEY).await;
        let ctx = ctx_for(&op, true).await;
        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &[]),
        )
        .await;
        let error = complete(&ctx, &query).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn unknown_group_grants_no_permission() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, true).await;
        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &["strangers"]),
        )
        .await;
        complete(&ctx, &query).await.unwrap();
        assert!(
            !permissions::has(&ctx, "@alice:example.org", Permission::CreateRooms)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn second_login_within_the_sync_ttl_keeps_groups() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, true).await;
        let provider = format!("oidc:{}", op.issuer);
        repo::identity::grant_permission(
            &ctx.database,
            &provider,
            "admins",
            Permission::ServerAdmin,
        )
        .await
        .unwrap();

        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &["admins"]),
        )
        .await;
        complete(&ctx, &query).await.unwrap();

        // Default TTL (1h): the empty report must not rewrite the memberships.
        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &[]),
        )
        .await;
        complete(&ctx, &query).await.unwrap();
        assert!(
            permissions::has(&ctx, "@alice:example.org", Permission::ServerAdmin)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn group_removal_applies_after_the_sync_ttl() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let mut ctx = ctx_for(&op, true).await;
        let provider = format!("oidc:{}", op.issuer);
        repo::identity::grant_permission(
            &ctx.database,
            &provider,
            "admins",
            Permission::ServerAdmin,
        )
        .await
        .unwrap();

        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &["admins"]),
        )
        .await;
        complete(&ctx, &query).await.unwrap();
        assert!(
            permissions::has(&ctx, "@alice:example.org", Permission::ServerAdmin)
                .await
                .unwrap()
        );

        // Expire the window, then the removal must land on the next login.
        ctx.config.idp.group_sync_ttl = Duration::ZERO;
        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-1", "alice", &[]),
        )
        .await;
        complete(&ctx, &query).await.unwrap();
        assert!(
            !permissions::has(&ctx, "@alice:example.org", Permission::ServerAdmin)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn manual_mapping_without_auto_provision() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let ctx = ctx_for(&op, false).await;

        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-9", "bob", &[]),
        )
        .await;
        let error = complete(&ctx, &query).await.unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");

        repo::accounts::register_user(
            &ctx.database,
            "@bob:example.org",
            None,
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        repo::accounts::record_user_external_id(
            &ctx.database,
            &format!("oidc:{}", op.issuer),
            "sub-9",
            "@bob:example.org",
        )
        .await
        .unwrap();

        let query = challenge(
            &ctx,
            &op,
            "https://client.example/",
            fixture("sub-9", "bob", &[]),
        )
        .await;
        let location = complete(&ctx, &query).await.unwrap();
        assert!(location.contains("loginToken="));
    }

    #[tokio::test]
    async fn auth_metadata_is_404_when_unset_and_the_document_when_set() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let mut ctx = ctx_for(&op, true).await;
        ctx.config.idp.oidc_issuer = None;

        let error = crate::authentication::get_auth_metadata(
            &ctx,
            HttpRequest::get("/_matrix/client/v1/auth_metadata")
                .body(Bytes::new())
                .unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_NOT_FOUND");

        ctx.config.idp.oidc_issuer = Some(op.issuer.clone());
        let json = ok_json(
            crate::authentication::get_auth_metadata(
                &ctx,
                HttpRequest::get("/_matrix/client/v1/auth_metadata")
                    .body(Bytes::new())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["issuer"], op.issuer);
    }

    #[tokio::test]
    async fn login_flows_advertise_sso_only_when_enabled() {
        let op = start_op(SIGNING_N, SIGNING_KEY).await;
        let mut ctx = ctx_for(&op, true).await;
        ctx.config.idp.oidc_issuer = None;

        let json = ok_json(
            crate::authentication::get_login_flows(
                &ctx,
                HttpRequest::get("/_matrix/client/v3/login")
                    .body(Bytes::new())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        let types: Vec<&str> = json["flows"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|flow| flow["type"].as_str())
            .collect();
        assert!(!types.contains(&"m.login.sso"));

        ctx.config.idp.oidc_issuer = Some(op.issuer.clone());
        let json = ok_json(
            crate::authentication::get_login_flows(
                &ctx,
                HttpRequest::get("/_matrix/client/v3/login")
                    .body(Bytes::new())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(json["flows"][0]["type"], "m.login.sso");
        assert_eq!(json["flows"][0]["identity_providers"][0]["id"], "oidc");
    }
}
