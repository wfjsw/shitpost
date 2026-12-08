//! Identity providers and provisioning.
//!
//! OIDC and SAML share the account mapping, group reconciliation and login
//! token leg; each module owns only its protocol. SCIM shares the mapping and
//! the group tables. `docs/design/identity-federation.md` is the contract.

pub mod cas;
pub mod ldap;
pub mod oidc;
pub mod permissions;
pub mod saml;
pub mod scim;

use std::future::Future;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use http::StatusCode;
use ruma::api::error::ErrorKind;
use serde_json::Value as JsonValue;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;
use crate::auth::login as credentials;

/// How long a minted login token stays usable.
pub const LOGIN_TOKEN_TTL: Duration = Duration::from_secs(5 * 60);

/// Tolerated IdP clock skew, seconds.
pub const LEEWAY: u64 = 60;

/// Cache namespace for discovery / metadata documents.
pub const CACHE: &str = "idp";

/// How long one process may hold a single-flight lease.
pub const LEASE_TTL: Duration = Duration::from_secs(10);

/// Degraded-mode stale window when the shared cache is absent.
const DEGRADED_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Last-known documents for the cache-less degraded mode. Not load-bearing:
/// a restart re-fetches, and a value older than [`DEGRADED_WINDOW`] is only
/// served until the next allowed refetch.
static LAST_KNOWN: LazyLock<Mutex<std::collections::HashMap<String, (Instant, JsonValue)>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// `400 M_UNKNOWN`, the shape every unconfigured/malformed SSO input uses.
pub fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, ErrorKind::Unknown, message)
}

/// Fixed-time byte comparison (lengths also compare).
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (left, right)| diff | (left ^ right))
        == 0
}

/// Random lowercase hex from the database's own RNG.
pub async fn random_hex(ctx: &Ctx, bytes: usize) -> Result<String> {
    credentials::random_token(&ctx.database, bytes * 2)
        .await
        .map_err(credentials::db_err)
}

/// Keep a client return URL when it is structurally sound — an absolute
/// `http(s)` URL carrying an authority; anything else falls back to
/// `redirect_base`. A `javascript:` or `data:` value can therefore never win.
///
/// Only the *return* URL is decided here: `redirect_base` is the fallback, and
/// the OIDC `redirect_uri` (the callback itself) is derived from it separately.
pub fn resolve_redirect(ctx: &Ctx, requested: &str) -> String {
    let base = ctx.config.idp.redirect_base.trim_end_matches('/');
    let mounted = |url: &str| -> bool {
        let Some((scheme, rest)) = url.split_once("://") else {
            return false;
        };
        if scheme != "http" && scheme != "https" {
            return false;
        }
        !rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
            .is_empty()
    };
    if mounted(requested) {
        requested.to_owned()
    } else {
        base.to_owned()
    }
}

/// Append `loginToken` to the stored return URL, preserving its query.
pub fn with_login_token(url: &str, token: &str) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}loginToken={}", url_encode(token))
}

/// Percent-encode one value for a query string.
pub fn url_encode(value: &str) -> String {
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

/// Fetch `key` through the shared cache.
///
/// Hit → return. Miss with memcached → one caller per key holds a lease and
/// fetches (others re-check briefly, then fall through); the winner publishes
/// with `ttl`. Cache absent → degraded: serve the last-known value for
/// [`DEGRADED_WINDOW`], else refetch.
pub async fn cached_json<F, Fut>(ctx: &Ctx, key: &str, ttl: Duration, fetch: F) -> Result<JsonValue>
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
        let map = LAST_KNOWN.lock().unwrap();
        if let Some((stamp, value)) = map.get(key)
            && stamp.elapsed() < DEGRADED_WINDOW
        {
            return Ok(value.clone());
        }
    }
    let value = fetch().await?;
    LAST_KNOWN
        .lock()
        .unwrap()
        .insert(key.to_owned(), (Instant::now(), value.clone()));
    Ok(value)
}

/// Drop a cache entry (used after a rotated key/document).
pub async fn invalidate(ctx: &Ctx, key: &str) {
    let _ = ctx.cache.delete(CACHE, key).await;
    LAST_KNOWN.lock().unwrap().remove(key);
}

/// Lowercase and keep the Matrix localpart alphabet; everything else becomes
/// `-`, runs collapse, and the result is bounded.
pub fn sanitize_localpart(value: &str) -> String {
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

/// A Matrix-safe localpart from a preferred username, then an email local
/// part, then the subject.
fn localpart_for(preferred_username: Option<&str>, email: Option<&str>, subject: &str) -> String {
    let candidates = [
        preferred_username,
        email.and_then(|email| email.split_once('@').map(|(local, _)| local)),
        Some(subject),
    ];
    for candidate in candidates.into_iter().flatten() {
        let sanitized = sanitize_localpart(candidate);
        if !sanitized.is_empty() {
            return sanitized;
        }
    }
    "sso".to_owned()
}

/// Find or (when allowed) create the local account for one external subject.
///
/// The mapping key is `(provider, external_id)`; a deactivated mapping is
/// refused with `M_USER_DEACTIVATED`, exactly as the OIDC path always did.
pub async fn resolve_account(
    ctx: &Ctx,
    provider: &str,
    external_id: &str,
    preferred_username: Option<&str>,
    email: Option<&str>,
) -> Result<String> {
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

    let localpart = localpart_for(preferred_username, email, external_id);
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
    ctx.place_user(&user_id).await?;
    Ok(user_id)
}

/// Replace the account's provider groups, at most once per
/// `group_sync_ttl` per account. A login inside the window reuses the stored
/// memberships.
pub async fn reconcile_groups(
    ctx: &Ctx,
    provider: &str,
    user_id: &str,
    groups: &[String],
) -> Result<()> {
    let ttl_ms = ctx.config.idp.group_sync_ttl.as_millis() as i64;
    if !repo::identity::group_sync_due(&ctx.database, user_id, provider, ttl_ms).await? {
        return Ok(());
    }
    let tx = ctx.database.begin().await.map_err(credentials::db_err)?;
    repo::identity::replace_user_idp_groups(&tx, user_id, provider, groups).await?;
    repo::identity::mark_group_sync(&tx, user_id, provider).await?;
    tx.commit().await.map_err(credentials::db_err)?;
    Ok(())
}

/// Reconcile groups, mint a one-shot login token and return the client
/// redirect URL. Shared by every SSO provider.
pub async fn finish_login(
    ctx: &Ctx,
    provider: &str,
    state: &str,
    redirect_url: &str,
    user_id: &str,
    groups: &[String],
) -> Result<String> {
    reconcile_groups(ctx, provider, user_id, groups).await?;
    let token = credentials::create_login_token_for_user_id(
        ctx,
        user_id,
        LOGIN_TOKEN_TTL,
        Some(provider),
        Some(state),
    )
    .await?;
    Ok(with_login_token(redirect_url, &token))
}

/// Build a 302 response. Also used by the redirect endpoints.
pub fn found(location: &str) -> Result<axum::response::Response> {
    http::Response::builder()
        .status(StatusCode::FOUND)
        .header(http::header::LOCATION, location)
        .body(axum::body::Body::empty())
        .map_err(|error| ApiError::internal_error(error.to_string()))
}
