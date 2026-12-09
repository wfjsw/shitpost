//! Login flows: password, token, guest, and reauth.
//!
//! Synapse: `handlers/login.py`, `handlers/auth.py` (`LoginRestServlet`,
//! `TokenRefreshRestServlet`, `LoginTokenRestServlet`). The per-operation
//! entry points live in [`crate::authentication`]; this module is the shared
//! credential machinery those servlets cut against — validating a password
//! or login token against `shitpost-data` and minting opaque access tokens
//! through `shitpost-access-token`.
//!
//! Opaque tokens only: no JWT, no process-local session. A process can be
//! restarted mid-login without the others noticing.

use std::time::Duration;

use bytes::Bytes;
use http::Request as HttpRequest;
use ruma::{DeviceId, OwnedDeviceId, OwnedUserId, ServerName, UserId};
use serde_json::{Value as JsonValue, json};
use shitpost_cluster::token::TokenKind;
use shitpost_core::{ApiError, Result, Session};
use shitpost_data::repo;
use shitpost_data::sea_orm::{ConnectionTrait, DbErr, TransactionTrait};

use crate::Ctx;

/// Synapse `synapse/api/auth.py:GUEST_DEVICE_ID` — guests never pick a device
/// id; the device is named for them so the column stays non-null.
pub const GUEST_DEVICE_ID: &str = "guest_device";

/// Synapse `handlers/device.py:MAX_DEVICE_DISPLAY_NAME_LEN`.
pub const MAX_DEVICE_DISPLAY_NAME_LEN: usize = 100;

/// Synapse `INVALID_USERNAME_OR_PASSWORD` (`handlers/auth.py`). One message
/// for "no such user" and "wrong password" so the endpoint is not a user
/// enumeration oracle.
pub const INVALID_CREDENTIALS: &str = "Invalid username or password";

/// Mint a bearer through `random_token`, prefixed with this region when the
/// cluster is on. The prefix is a routing hint; the row stays authoritative.
pub(crate) async fn mint_bearer(
    ctx: &Ctx,
    db: &impl ConnectionTrait,
    user_id: &UserId,
    kind: TokenKind,
    len: usize,
) -> Result<String> {
    let body = random_token(db, len).await.map_err(db_err)?;
    let Some(cluster) = &ctx.cluster else {
        return Ok(body);
    };
    // A travelling client mints at whichever edge it reached; the token still
    // belongs to the user's home, so every edge routes it there.
    let region = match cluster.user_home(user_id.as_str()).await {
        Ok(Some(placement)) => placement.region,
        Ok(None) => cluster.self_region().to_owned(),
        Err(error) => {
            tracing::warn!(%error, "token home lookup");
            cluster.self_region().to_owned()
        }
    };
    let token = cluster.token_prefix_for(&region, kind, &body);
    if let Err(error) = cluster
        .directory()
        .set_token_region(&shitpost_cluster::token::hash(&token), &region)
        .await
    {
        tracing::warn!(%error, "record token region");
    }
    Ok(token)
}

// ---------------------------------------------------------------------------
// Password hashing
// ---------------------------------------------------------------------------
//
// `users.password_hash` is an opaque string (schema-accounts.json: "Argon2 /
// bcrypt hash"). Nothing in this workspace may add a dependency — the same
// constraint that made `shitpost-data` take its session ids from `randomblob`
// — so the hash is a self-contained PBKDF2-HMAC-SHA256:
//
//     pbkdf2-sha256$<iterations>$<salt_hex>$<derived_key_hex>
//
// 24-byte random salt, 32-byte derived key, 29_000 iterations (roughly the
// cost of Synapse's bcrypt cost-12 on a login). The scheme prefix keeps the
// column honest: a future argon2d implementation only has to parse its own
// prefix and can re-hash on the next successful login.

/// PBKDF2 iterations for [`hash_password`]. Stored with the hash so the cost
/// can be raised without invalidating old passwords.
pub const PASSWORD_ITERATIONS: u32 = 29_000;

/// Hash `password` for `users.password_hash`.
pub async fn hash_password(db: &impl ConnectionTrait, password: &str) -> Result<String, DbErr> {
    let salt = random_token(db, 24).await?;
    Ok(format_password_hash(
        password,
        &salt_hex_to_bytes(&salt),
        PASSWORD_ITERATIONS,
    ))
}

/// Verify `password` against a stored `users.password_hash`.
///
/// A malformed or unknown scheme never matches — and never panics: a corrupt
/// row must not take the login endpoint down.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let Some((salt, expected, iterations)) = parse_password_hash(stored) else {
        return false;
    };
    let derived = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
    constant_time_eq(&derived, &expected)
}

fn format_password_hash(password: &str, salt: &[u8], iterations: u32) -> String {
    let derived = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations);
    format!("pbkdf2-sha256${iterations}${}${}", hex(salt), hex(&derived))
}

fn parse_password_hash(stored: &str) -> Option<(Vec<u8>, Vec<u8>, u32)> {
    let mut parts = stored.split('$');
    if parts.next()? != "pbkdf2-sha256" {
        return None;
    }
    let iterations = parts.next()?.parse::<u32>().ok()?;
    let salt = unhex(parts.next()?)?;
    let expected = unhex(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((salt, expected, iterations))
}

/// Compare two byte strings without early exit on the first difference.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn salt_hex_to_bytes(salt_hex: &str) -> Vec<u8> {
    unhex(salt_hex).unwrap_or_default()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// PBKDF2 (RFC 8018) with HMAC-SHA256.
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut derived = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for (out, next) in derived.iter_mut().zip(u) {
            *out ^= next;
        }
    }
    derived
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..32].copy_from_slice(&sha256(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0x36u8; BLOCK];
    let mut outer = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner[i] ^= key_block[i];
        outer[i] ^= key_block[i];
    }
    let mut inner_data = inner.to_vec();
    inner_data.extend_from_slice(message);
    let inner_hash = sha256(&inner_data);
    let mut outer_data = outer.to_vec();
    outer_data.extend_from_slice(&inner_hash);
    sha256(&outer_data)
}

/// SHA-256 (FIPS 180-4). Self-contained because no hash crate may be added
/// to this workspace — see the module note on `users.password_hash`.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut padded = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Opaque randomness
// ---------------------------------------------------------------------------

/// An opaque random string of `len` lowercase hex characters.
///
/// Synapse takes these from `util.stringutils.random_string`; this workspace
/// may not add a randomness dependency (`shitpost-data` documents the same
/// constraint for its session ids), so the bytes come from the database's own
/// CSPRNG exactly as `repo::auth`'s private `random_session_id` does. See the
/// `repo::auth::random_token` gap in the operation report: once that lands,
/// this is a one-line forward.
pub async fn random_token(
    db: &impl ConnectionTrait,
    len: usize,
) -> std::result::Result<String, DbErr> {
    let backend = db.get_database_backend();
    let sql = match backend {
        shitpost_data::sea_orm::DbBackend::Postgres => {
            // A bare `$1` binds as bigint and Postgres has no
            // substr(text, integer, bigint); pin the width.
            "SELECT substr(replace(gen_random_uuid()::text, '-', ''), 1, $1::int)"
        }
        shitpost_data::sea_orm::DbBackend::MySql => {
            "SELECT substr(lower(hex(random_bytes(32))), 1, ?)"
        }
        _ => "SELECT substr(lower(hex(randomblob(32))), 1, ?)",
    };
    let values = [shitpost_data::sea_orm::Value::from(len as u32)];
    let row = db
        .query_one_raw(shitpost_data::repo::sql_stmt(backend, sql, values))
        .await?;
    let token: String = row
        .ok_or_else(|| DbErr::Custom("random token query returned no row".to_owned()))?
        .try_get_by_index(0)?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// Request authentication
// ---------------------------------------------------------------------------

/// The access token on the request, from either accepted Matrix spelling.
///
/// `Authorization: Bearer …` wins over the deprecated `?access_token=` query
/// parameter (Synapse `get_access_token_from_request`).
pub fn access_token_from_request(request: &HttpRequest<Bytes>) -> Option<String> {
    if let Some(header) = request.headers().get(http::header::AUTHORIZATION)
        && let Ok(text) = header.to_str()
        && let Some(token) = text.strip_prefix("Bearer ")
        && !token.is_empty()
    {
        return Some(token.to_owned());
    }
    let query = request.uri().query()?;
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next()?;
        if key == "access_token" {
            let value = kv.next().unwrap_or("");
            if !value.is_empty() {
                return Some(percent_decode(value));
            }
        }
    }
    None
}

/// Percent-decode a query-parameter value (`+` is not a space in Matrix).
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => {
                        out.push(((hi as u8) << 4) | (lo as u8));
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| value.to_owned())
}

// ---------------------------------------------------------------------------
// Application-service callers (Synapse `api/auth/base.py:get_appservice_user`)
// ---------------------------------------------------------------------------

/// One decoded query parameter of the request (already percent-decoded).
pub fn query_param(request: &HttpRequest<Bytes>, name: &str) -> Option<String> {
    let query = request.uri().query()?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (percent_decode(key) == name).then(|| percent_decode(value))
    })
}

/// The client address an `ip_range_whitelist` is matched against.
///
/// Synapse reads the socket peer (`request.getClientAddress()`). The HTTP
/// edge does not attach the peer to the request, so the forwarding headers
/// are the seam; with no address visible, a whitelisting AS sees the caller
/// as anonymous (same outcome as Synapse for a peer outside the set).
fn client_ip(request: &HttpRequest<Bytes>) -> Option<String> {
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

/// Parse one IPv4/IPv6 address into its 16-byte form (v4-mapped for v4).
fn parse_ip(value: &str) -> Option<[u8; 16]> {
    let value = value.trim();
    if let Ok(v4) = value.parse::<std::net::Ipv4Addr>() {
        let octets = v4.octets();
        let mut out = [0u8; 16];
        out[10] = 0xff;
        out[11] = 0xff;
        out[12..].copy_from_slice(&octets);
        return Some(out);
    }
    let v6 = value.parse::<std::net::Ipv6Addr>().ok()?;
    Some(v6.octets())
}

/// `ip` inside the JSON array of CIDR strings Synapse's
/// `app_service.ip_range_whitelist` carries. A bare address is a full-length
/// prefix. An unparseable entry is skipped (Synapse validates at load).
pub fn ip_in_whitelist(ip: &str, whitelist_json: &str) -> bool {
    let Some(ip_bytes) = parse_ip(ip) else {
        return false;
    };
    let Ok(entries) = serde_json::from_str::<Vec<String>>(whitelist_json) else {
        return false;
    };
    entries.iter().any(|entry| {
        let (addr, prefix) = match entry.split_once('/') {
            Some((addr, prefix)) => {
                let Ok(bits) = prefix.parse::<u32>() else {
                    return false;
                };
                (addr, bits)
            }
            None => (entry.as_str(), 128),
        };
        let Some(net) = parse_ip(addr) else {
            return false;
        };
        let mut bits = prefix.min(128);
        if !addr.contains(':') {
            // An IPv4 literal in the whitelist means its v4 prefix inside the
            // v4-mapped space; `x.x.x.x/24` covers `::ffff:x.x.0.0/120`.
            if prefix > 32 {
                return false;
            }
            bits = 96 + prefix;
        }
        let full_bytes = (bits / 8) as usize;
        let rem = bits % 8;
        if ip_bytes[..full_bytes] != net[..full_bytes] {
            return false;
        }
        if rem == 0 {
            return true;
        }
        let mask = 0xffu8 << (8 - rem);
        (ip_bytes[full_bytes] & mask) == (net[full_bytes] & mask)
    })
}

/// Synapse `Auth.validate_appservice_can_control_user_id`: the AS may act as
/// its own sender unconditionally, and as anyone inside its user namespace
/// only once that user exists locally.
pub async fn validate_appservice_can_control_user_id(
    ctx: &Ctx,
    service: &shitpost_core::types::ApplicationService,
    user_id: &str,
) -> Result<()> {
    if service.sender == user_id {
        return Ok(());
    }
    if !repo::appservice::is_interested_in_user_str(service, user_id) {
        return Err(ApiError::forbidden(format!(
            "Application service cannot masquerade as this user ({user_id})."
        )));
    }
    let registered = repo::accounts::get_user_by_id(&ctx.database, user_id)
        .await?
        .is_some();
    if !registered {
        return Err(ApiError::forbidden(format!(
            "Application service has not registered this user ({user_id})"
        )));
    }
    Ok(())
}

/// Synapse `get_appservice_user`: resolve an `as_token` to the [`Session`] it
/// acts as — the AS sender, or the `?user_id=` / `?device_id=` masquerade.
///
/// `Ok(None)` means "not an application service caller"; the caller then
/// falls through to the `access_tokens` lookup. An AS token from an address
/// outside `ip_range_whitelist` is treated exactly that way (Synapse returns
/// `None` and the request 401s).
pub async fn get_appservice_user(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    token: &str,
) -> Result<Option<Session>> {
    let service = if let Some(cluster) = &ctx.cluster {
        let directory = cluster
            .appservice_for_token(&shitpost_cluster::token::hash(token))
            .await;
        match directory {
            Ok(Some(value)) => repo::appservice::service_from_value(&value).ok().or(
                repo::appservice::get_app_service_by_token(&ctx.database, token)
                    .await
                    .map_err(db_err)?,
            ),
            Ok(None) => repo::appservice::get_app_service_by_token(&ctx.database, token)
                .await
                .map_err(db_err)?,
            Err(error) => {
                // A normal user access token must not depend on the
                // appservice directory being writable/readable. The SQL
                // registry is the same one imported at service startup and
                // also covers AS tokens during a directory outage.
                tracing::warn!(%error, "appservice token directory unavailable; using SQL registry");
                repo::appservice::get_app_service_by_token(&ctx.database, token)
                    .await
                    .map_err(db_err)?
            }
        }
    } else {
        repo::appservice::get_app_service_by_token(&ctx.database, token)
            .await
            .map_err(db_err)?
    };
    let Some(service) = service else {
        return Ok(None);
    };

    if let Some(whitelist) = service.ip_range_whitelist.as_deref()
        && !whitelist.trim().is_empty()
        && !whitelist.trim().eq("null")
    {
        let allowed = client_ip(request).is_some_and(|ip| ip_in_whitelist(&ip, whitelist));
        if !allowed {
            return Ok(None);
        }
    }

    let effective_user_id = match query_param(request, "user_id") {
        Some(user_id) => {
            validate_appservice_can_control_user_id(ctx, &service, &user_id).await?;
            user_id
        }
        None => service.sender.clone(),
    };

    let device_arg = query_param(request, "device_id")
        .or_else(|| query_param(request, "org.matrix.msc3202.device_id"));
    let effective_device_id = match device_arg {
        Some(device_id) => {
            let user: OwnedUserId = effective_user_id.parse().map_err(|error| {
                ApiError::internal_error(format!("masquerade user_id: {error}"))
            })?;
            let device: OwnedDeviceId = device_id.clone().into();
            let existing = repo::devices::get_device(&ctx.database, &user, device.as_ref())
                .await
                .map_err(db_err)?;
            if existing.is_none() {
                return Err(ApiError::invalid_param(format!(
                    "Application service trying to use a device that doesn't exist \
                     ('{device_id}' for {effective_user_id})"
                )));
            }
            Some(device)
        }
        None => None,
    };

    let user_id: OwnedUserId = effective_user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("as_token user_id: {error}")))?;
    Ok(Some(Session {
        user_id,
        device_id: effective_device_id,
        appservice_id: Some(service.id.clone()),
        is_guest: false,
    }))
}

// ---------------------------------------------------------------------------
// Request authentication
// ---------------------------------------------------------------------------

/// Resolve the request's access token to a [`Session`].
///
/// This is the auth authority's whole job. Synapse
/// `api/auth/internal.py:_wrapped_get_user_by_req` tries
/// `get_appservice_user` first (an `as_token` is not an access token and
/// never lives in `access_tokens`), then the `access_tokens` row joined to
/// `users`. Nothing is remembered between calls — two processes must agree on
/// every lookup.
///
/// [`Session::appservice_id`] is `Some` only for the as_token path, matching
/// Synapse's `Requester.app_service_id`. The user-token path then applies
/// Synapse's `get_user_by_req` gates: an expired token is `M_UNKNOWN_TOKEN`
/// with `soft_logout: true`, a locked account is `401 M_USER_LOCKED` with
/// `soft_logout: true` (`UserLockedError`), and an account past its validity
/// window is `403 ORG_MATRIX_EXPIRED_ACCOUNT`. Guests are allowed through
/// here because several servlets take `allow_guest=True` and gate at their own
/// cut (`keys.rs`, `account.rs`); endpoints matching Synapse's default
/// `allow_guest=False` pass [`AuthOptions::no_guests`].
pub async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    authenticate_with(
        ctx,
        request,
        AuthOptions {
            allow_guest: true,
            allow_expired: false,
            allow_locked: false,
        },
    )
    .await
}

/// Route-level authority: an internal-hop session first (`internal::session`,
/// already asserted and signed), then a client token through
/// [`authenticate_with`] with guests allowed and locked / expired accounts
/// refused.
///
/// Every room-service route goes through here. Internal forwarding replaces
/// the caller's token with the assertion header, so the internal branch must
/// come first; the client branch keeps [`authenticate`]'s flags, and each
/// servlet's own `allow_guest=False` cut stays its explicit `deny_guest`
/// check rather than moving into this authority.
pub async fn authenticate_route(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    if let Some(session) = crate::internal::session(ctx, request).await? {
        return Ok(session);
    }
    let session = authenticate_with(
        ctx,
        request,
        AuthOptions {
            allow_guest: true,
            allow_expired: false,
            allow_locked: false,
        },
    )
    .await?;
    Ok(session)
}

/// [`authenticate`] for endpoints Synapse runs with
/// `allow_expired=True, allow_locked=True` — `logout` and `logout/all`
/// (`rest/client/logout.py:45,75`). The one call whose purpose is recovering
/// from an expired or locked session must not be refused by one.
pub async fn authenticate_allow_expired(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
) -> Result<Session> {
    authenticate_with(
        ctx,
        request,
        AuthOptions {
            allow_guest: true,
            allow_expired: true,
            allow_locked: true,
        },
    )
    .await
}

/// Synapse `get_user_by_req`'s three opt-outs, one struct per endpoint.
#[derive(Clone, Copy, Debug)]
pub struct AuthOptions {
    /// Synapse `allow_guest` (default `False` at the servlet; `True` on the
    /// guest-capable endpoints).
    pub allow_guest: bool,
    /// Synapse `allow_expired` (logout, and refresh-token flows).
    pub allow_expired: bool,
    /// Synapse `allow_locked` (logout / logout-all only).
    pub allow_locked: bool,
}

impl AuthOptions {
    /// Synapse's bare `get_user_by_req(request)`: no guests, no expired
    /// tokens, no locked accounts — `generateLoginToken` / `requestOpenIdToken`.
    pub const fn no_guests() -> Self {
        Self {
            allow_guest: false,
            allow_expired: false,
            allow_locked: false,
        }
    }
}

/// [`authenticate`] with the endpoint's own `get_user_by_req` flags.
pub async fn authenticate_with(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    options: AuthOptions,
) -> Result<Session> {
    let Some(token) = access_token_from_request(request) else {
        return Err(ApiError::missing_token());
    };
    authenticate_token(ctx, request, &token, options).await
}

/// [`authenticate_with`] for an edge that already extracted the token.
///
/// Synapse `get_access_token_from_request` is stricter than this module's
/// [`access_token_from_request`]: mixing the `Authorization` header and the
/// `access_token` query parameter (and the other spelling failures) is
/// `M_MISSING_TOKEN` with Synapse's own message text. An edge that ports that
/// cut (`crate::third_party`) extracts first and hands the token here.
pub async fn authenticate_token(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    token: &str,
    options: AuthOptions,
) -> Result<Session> {
    // Synapse tries the application service first: an `as_token` is not an
    // access token and would otherwise 401. The locked / expired / guest
    // gates below are for user tokens only (Synapse skips them for a
    // service's own requester).
    if let Some(session) = get_appservice_user(ctx, request, token).await? {
        return Ok(session);
    }

    let Some(lookup) = repo::auth::get_user_by_access_token(&ctx.database, token)
        .await
        .map_err(db_err)?
    else {
        // Tokens live in their home region. A placement-routed endpoint (media)
        // can see a token from another home, so ask that home's whoami.
        if let Some(session) = remote_token_session(ctx, token).await? {
            if session.is_guest && !options.allow_guest {
                return Err(ApiError::new(
                    http::StatusCode::FORBIDDEN,
                    ruma::api::error::ErrorKind::GuestAccessForbidden,
                    "Guest access not allowed",
                ));
            }
            return Ok(session);
        }
        return Err(ApiError::unknown_token(false));
    };

    if !options.allow_expired
        && let Some(valid_until_ms) = lookup.valid_until_ms
        && valid_until_ms < now_ms()
    {
        // Synapse `api/auth/internal.py:get_user_by_access_token`: soft
        // logout once `valid_until_ms` is strictly behind the clock.
        return Err(ApiError::unknown_token(true));
    }

    // Refresh-token reuse detection reads this flag (Synapse
    // `api/auth/internal.py:234`): once an access token is presented the
    // refresh token it replaced may not be refreshed again.
    if let Some(token_id) = lookup.token_id {
        let _ = repo::auth::mark_access_token_as_used(&ctx.database, token_id)
            .await
            .map_err(db_err)?;
    }

    // Synapse `_wrapped_get_user_by_req`: locked / account-expired / guest
    // are refused after the lookup and before the requester is handed out.
    if !options.allow_locked
        && repo::accounts::get_user_locked_status(&ctx.database, &lookup.user_id).await?
    {
        return Err(user_locked_error());
    }
    if !options.allow_expired
        && repo::accounts::is_account_expired(&ctx.database, &lookup.user_id, now_ms()).await?
    {
        return Err(expired_account_error());
    }
    if lookup.is_guest && !options.allow_guest {
        return Err(ApiError::new(
            http::StatusCode::FORBIDDEN,
            ruma::api::error::ErrorKind::GuestAccessForbidden,
            "Guest access not allowed",
        ));
    }

    let user_id: OwnedUserId = lookup
        .user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("access_tokens.user_id: {error}")))?;
    Ok(Session {
        user_id,
        device_id: lookup.device_id.map(OwnedDeviceId::from),
        // Always `None` for an access token — see `repo::auth` — filled only
        // by the as_token path above.
        appservice_id: None,
        is_guest: lookup.is_guest,
    })
}

/// Validate a token at the region encoded in its prefix. The home's whoami
/// applies its own lock/expiry/guest gates; a 401/403 is an unknown token here.
async fn remote_token_session(ctx: &Ctx, token: &str) -> Result<Option<Session>> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(None);
    };
    let Some(region) = cluster.region_for_token(token) else {
        return Ok(None);
    };
    if region == cluster.self_region() {
        return Ok(None);
    }
    let Some(base) = cluster.region_urls().get(&region) else {
        return Ok(None);
    };
    let response = ctx
        .internal
        .get(format!(
            "{}/_matrix/client/v3/account/whoami",
            base.trim_end_matches('/')
        ))
        .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("token home: {error}")))?;
    match response.status() {
        http::StatusCode::OK => {}
        http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN => return Ok(None),
        status => {
            return Err(ApiError::internal_error(format!(
                "token home {status}: {}",
                response.text().await.unwrap_or_default()
            )));
        }
    }
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|error| ApiError::internal_error(format!("token home JSON: {error}")))?;
    let user_id = value["user_id"]
        .as_str()
        .ok_or_else(|| ApiError::internal_error("token home returned no user_id"))?
        .parse()
        .map_err(|_| ApiError::internal_error("token home returned a bad user_id"))?;
    Ok(Some(Session {
        user_id,
        device_id: value["device_id"].as_str().map(Into::into),
        appservice_id: None,
        is_guest: value["is_guest"].as_bool().unwrap_or(false),
    }))
}

/// Synapse `UserLockedError` (`api/errors.py:323`): `401 M_USER_LOCKED` with
/// `soft_logout: true` in the body — ruma's `ErrorKind::UserLocked` carries no
/// payload, so the body is assembled directly (the same shape `account.rs`'s
/// `require_session` builds).
pub fn user_locked_error() -> ApiError {
    ApiError(ruma::api::error::Error::new(
        http::StatusCode::UNAUTHORIZED,
        ruma::api::error::ErrorBody::Json(json!({
            "errcode": "M_USER_LOCKED",
            "error": "User account has been locked",
            "soft_logout": true,
        })),
    ))
}

/// Synapse `AuthError(403, "User account has expired", Codes.EXPIRED_ACCOUNT)`
/// — `ORG_MATRIX_EXPIRED_ACCOUNT` is outside ruma's `ErrorKind`, so the body is
/// assembled directly.
pub fn expired_account_error() -> ApiError {
    ApiError(ruma::api::error::Error::new(
        http::StatusCode::FORBIDDEN,
        ruma::api::error::ErrorBody::Json(json!({
            "errcode": "ORG_MATRIX_EXPIRED_ACCOUNT",
            "error": "User account has expired",
        })),
    ))
}

// ---------------------------------------------------------------------------
// Login types and credential checks
// ---------------------------------------------------------------------------

/// The `GET /login` flow list (Synapse `LoginRestServlet.on_GET` with no
/// SSO/JWT configured).
///
/// `m.login.token` is advertised with `get_login_token` because
/// `generateLoginToken` is served; `m.login.application_service` is always
/// last so clients that pick the first flow get a password prompt.
pub fn login_flows() -> Vec<JsonValue> {
    vec![
        json!({ "type": "m.login.token", "get_login_token": true }),
        json!({ "type": "m.login.password" }),
        json!({ "type": "m.login.application_service" }),
    ]
}

/// What a successful credential check returns: the canonical user and the
/// SSO mapping ids carried by a login token, when the credential was one.
pub struct ValidatedLogin {
    pub user_id: OwnedUserId,
    pub auth_provider_id: Option<String>,
    pub auth_provider_session_id: Option<String>,
}

/// Authenticate a `POST /login` submission (Synapse
/// `AuthHandler.validate_login` for the types we support).
///
/// Password, `m.login.token`, and the 3pid identifiers are implemented;
/// anything else is `400 Unknown login type`, which is what Synapse raises
/// for a type no module registered.
pub async fn validate_login(
    ctx: &Ctx,
    submission: &JsonValue,
    server_name: &ServerName,
) -> Result<ValidatedLogin> {
    let login_type = submission
        .get("type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ApiError::missing_param("Missing 'type' key"))?;

    match login_type {
        "m.login.password" => {
            let password = submission
                .get("password")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ApiError::invalid_param("Bad parameter: password"))?;
            let user_id = resolve_identifier(ctx, submission, server_name).await?;
            match check_local_password(ctx, &user_id, password).await? {
                Some(canonical) => Ok(ValidatedLogin {
                    user_id: canonical,
                    auth_provider_id: None,
                    auth_provider_session_id: None,
                }),
                None => Err(invalid_credentials()),
            }
        }
        "m.login.token" => {
            let token = submission
                .get("token")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ApiError::invalid_param("Bad parameter: token"))?;
            let result = consume_login_token(ctx, token).await?;
            let user_id = result.user_id.parse().map_err(|error| {
                ApiError::internal_error(format!("login_tokens.user_id: {error}"))
            })?;
            Ok(ValidatedLogin {
                user_id,
                auth_provider_id: result.auth_provider_id,
                auth_provider_session_id: result.auth_provider_session_id,
            })
        }
        other => Err(ApiError::invalid_param(format!(
            "Unknown login type {other}"
        ))),
    }
}

/// The `403 M_FORBIDDEN` every failed credential raises (Synapse
/// `LoginError(403, INVALID_USERNAME_OR_PASSWORD, Codes.FORBIDDEN)`).
pub fn invalid_credentials() -> ApiError {
    ApiError::forbidden(INVALID_CREDENTIALS)
}

/// Map the submission's identifier to a qualified MXID (Synapse
/// `convert_client_dict_legacy_fields_to_identifier` plus the 3pid branch).
///
/// `m.id.thirdparty` resolves through `user_threepids`; `m.id.email` and
/// `m.id.phone` are the legacy spellings of the same lookup (Synapse
/// `login_id_phone_to_thirdparty`). A 3pid that is not bound to an account is
/// the same `invalid_credentials()` as a wrong password.
pub async fn resolve_identifier(
    ctx: &Ctx,
    submission: &JsonValue,
    server_name: &ServerName,
) -> Result<String> {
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
            let user = user
                .ok_or_else(|| ApiError::invalid_param("User identifier is missing 'user' key"))?;
            Ok(qualify_user_id(user, server_name))
        }
        "m.id.thirdparty" | "m.id.email" | "m.id.phone" => {
            let (medium, address) = match id_type {
                "m.id.email" => (Some("email"), address.or(user)),
                "m.id.phone" => (Some("msisdn"), address.or(user)),
                _ => (medium, address),
            };
            let (medium, address) = match (medium, address) {
                (Some(medium), Some(address)) => (medium, address),
                _ => return Err(ApiError::invalid_param("Invalid thirdparty identifier")),
            };
            let address = if medium == "email" {
                canonicalise_email(address)?
            } else {
                address.to_owned()
            };
            let user_id =
                repo::accounts::get_user_id_by_threepid(&ctx.database, medium, &address).await?;
            user_id.ok_or_else(invalid_credentials)
        }
        _ => Err(ApiError::invalid_param("Unknown login identifier type")),
    }
}

/// Synapse `UserID(username, hostname).to_string()`: a bare localpart is
/// qualified against the server name; an MXID is taken as-is.
pub fn qualify_user_id(user: &str, server_name: &ServerName) -> String {
    if user.starts_with('@') {
        user.to_owned()
    } else {
        format!("@{user}:{server_name}")
    }
}

/// Synapse `canonicalise_email` (`util/threepids.py`): trim, lowercase.
pub fn canonicalise_email(address: &str) -> Result<String> {
    let trimmed = address.trim();
    if trimmed.is_empty() || !trimmed.contains('@') {
        return Err(ApiError::invalid_param("Invalid email"));
    }
    Ok(trimmed.to_lowercase())
}

/// Check a password against the directory (when configured) and then the
/// local `users.password_hash` (Synapse `_check_local_password`).
///
/// A configured LDAP directory is tried first, exactly like Synapse's
/// `ldap_auth_provider`; a rejected bind falls through to the local hash, and
/// an unknown directory entry with auto-provisioning off is an ordinary
/// credential failure. Returns the canonical user id on success.
pub async fn check_local_password(
    ctx: &Ctx,
    user_id: &str,
    password: &str,
) -> Result<Option<OwnedUserId>> {
    if let Some(canonical) = check_ldap_password(ctx, user_id, password).await? {
        return Ok(Some(canonical));
    }
    let lookup = repo::accounts::get_users_by_id_case_insensitive(&ctx.database, user_id).await?;
    // Case-insensitive match with more than one candidate is ambiguous and
    // therefore not a login (Synapse `_find_user_id_and_pwd_hash`).
    let mut matches = lookup.into_iter().filter(|(_, hash)| !hash.is_empty());
    let Some((canonical, hash)) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Ok(None);
    }
    if verify_password(password, &hash) {
        Ok(Some(canonical.parse().map_err(|error| {
            ApiError::internal_error(format!("users.name: {error}"))
        })?))
    } else {
        Ok(None)
    }
}

/// The LDAP leg of [`check_local_password`]: bind, then map the directory DN
/// onto a local account and reconcile its groups. `None` means "not accepted
/// by the directory" (wrong password, unknown entry, or no linked account
/// while auto-provisioning is off); the caller then tries the local hash.
async fn check_ldap_password(
    ctx: &Ctx,
    user_id: &str,
    password: &str,
) -> Result<Option<OwnedUserId>> {
    let settings = &ctx.config.ldap;
    if !settings.is_enabled() {
        return Ok(None);
    }
    let Some(provider) = settings.provider_id() else {
        return Ok(None);
    };
    // The directory knows the localpart, not the MXID.
    let localpart = user_id.strip_prefix('@').unwrap_or(user_id);
    let localpart = localpart.split(':').next().unwrap_or(localpart);
    let directory = match crate::idp::ldap::authenticate(settings, localpart, password).await {
        Ok(directory) => directory,
        Err(error) if error.errcode().as_str() == "M_FORBIDDEN" => return Ok(None),
        // A down/slow directory must not take local password login down with
        // it (Synapse logs and falls through). The local hash still has to
        // match, so this opens no bypass.
        Err(error) => {
            tracing::warn!(%error, "LDAP unavailable; falling back to the local password");
            return Ok(None);
        }
    };
    let user_id = match crate::idp::resolve_account(
        ctx,
        &provider,
        &directory.dn,
        Some(directory.uid.as_str()),
        Some(directory.mail.as_str()),
    )
    .await
    {
        Ok(user_id) => user_id,
        Err(error) if error.errcode().as_str() == "M_FORBIDDEN" => return Ok(None),
        Err(error) => return Err(error),
    };
    crate::idp::reconcile_groups(ctx, &provider, &user_id, &directory.groups).await?;
    if !directory.display_name.is_empty() {
        let profile = repo::accounts::get_profileinfo(&ctx.database, &user_id).await?;
        if profile.display_name.is_none() {
            let _ = repo::accounts::set_profile_displayname(
                &ctx.database,
                &user_id,
                Some(directory.display_name.as_str()),
            )
            .await;
        }
    }
    Ok(Some(user_id.parse().map_err(|error| {
        ApiError::internal_error(format!("users.name: {error}"))
    })?))
}

// ---------------------------------------------------------------------------
// Login tokens (m.login.token)
// ---------------------------------------------------------------------------

/// Mint a single-use `m.login.token` credential (Synapse
/// `AuthHandler.create_login_token_for_user_id`).
pub async fn create_login_token_for_user_id(
    ctx: &Ctx,
    user_id: &str,
    duration: Duration,
    auth_provider_id: Option<&str>,
    auth_provider_session_id: Option<&str>,
) -> Result<String> {
    let user_id: OwnedUserId = user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("user id: {error}")))?;
    let token = mint_bearer(ctx, &ctx.database, &user_id, TokenKind::Login, 24).await?;
    let expiry_ts = now_ms() + duration.as_millis() as i64;
    repo::auth::add_login_token_to_user(
        &ctx.database,
        user_id.as_str(),
        &token,
        expiry_ts,
        auth_provider_id,
        auth_provider_session_id,
    )
    .await
    .map_err(db_err)?;
    Ok(token)
}

/// Consume a login token.
///
/// A missing token stays the generic `403 M_FORBIDDEN` "Invalid login token";
/// an expired or already-spent one is the 401 with its own errcode, so a client
/// can tell "log in from scratch" from "this link is stale"
/// (`M_LOGIN_TOKEN_EXPIRED` / `M_LOGIN_TOKEN_ALREADY_USED`, Synapse
/// `LoginTokenExpired` / `LoginTokenAlreadyUsed`).
pub async fn consume_login_token(
    ctx: &Ctx,
    token: &str,
) -> Result<repo::auth::LoginTokenLookupResult> {
    use repo::auth::ConsumeLoginTokenStatus;
    match repo::auth::consume_login_token_status(&ctx.database, token, now_ms())
        .await
        .map_err(db_err)?
    {
        ConsumeLoginTokenStatus::Consumed(result) => Ok(result),
        ConsumeLoginTokenStatus::NotFound => Err(ApiError::forbidden("Invalid login token")),
        ConsumeLoginTokenStatus::AlreadyUsed => Err(login_token_error(
            "M_LOGIN_TOKEN_ALREADY_USED",
            "Login token has already been used",
        )),
        ConsumeLoginTokenStatus::Expired => Err(login_token_error(
            "M_LOGIN_TOKEN_EXPIRED",
            "Login token has expired",
        )),
    }
}

/// `401` with an errcode outside ruma's `ErrorKind` set (`M_LOGIN_TOKEN_*`),
/// so the body is a JSON object of the two spec fields.
fn login_token_error(errcode: &str, message: &str) -> ApiError {
    ApiError(ruma::api::error::Error::new(
        http::StatusCode::UNAUTHORIZED,
        ruma::api::error::ErrorBody::Json(json!({
            "errcode": errcode,
            "error": message,
        })),
    ))
}

// ---------------------------------------------------------------------------
// Session issuance
// ---------------------------------------------------------------------------

/// What a completed login or registration hands the client.
pub struct IssuedSession {
    pub device_id: OwnedDeviceId,
    pub access_token: String,
    pub valid_until_ms: Option<i64>,
    pub refresh_token: Option<String>,
}

/// Synapse `handlers/device.py:_check_device_name_length`: a display name is
/// at most [`MAX_DEVICE_DISPLAY_NAME_LEN`] bytes.
fn check_device_display_name_length(name: Option<&str>) -> Result<()> {
    if let Some(name) = name
        && name.len() > MAX_DEVICE_DISPLAY_NAME_LEN
    {
        return Err(ApiError::new(
            http::StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::TooLarge,
            format!("Device display name is too long (max {MAX_DEVICE_DISPLAY_NAME_LEN})"),
        ));
    }
    Ok(())
}

/// Synapse `RegistrationHandler.check_device_id` (`handlers/register.py`):
/// a client-chosen `device_id` is at most 512 characters and must not collide
/// with one of the user's current cross-signing key ids (a key id is
/// `ed25519:<device_id>`, so the suffix is the device id it would shadow).
///
/// Called from [`issue_session`] for every explicit `device_id` (login and
/// registration) and by `updateDevice`, which may create a device for an
/// application service.
pub(crate) async fn validate_device_id_for_user(
    ctx: &Ctx,
    user_id: &UserId,
    device_id: &DeviceId,
) -> Result<()> {
    if device_id.as_str().len() > 512 {
        return Err(ApiError::invalid_param(
            "device_id cannot be longer than 512 characters.",
        ));
    }
    let keys = repo::keys::get_e2e_cross_signing_key(&ctx.database, user_id.as_str(), None)
        .await
        .map_err(db_err)?;
    for key_type in ["master", "self_signing"] {
        let Some(key_ids) = keys
            .get(key_type)
            .and_then(|key| key.get("keys"))
            .and_then(JsonValue::as_object)
        else {
            continue;
        };
        for key_id in key_ids.keys() {
            if key_id.rsplit(':').next() == Some(device_id.as_str()) {
                return Err(ApiError::new(
                    http::StatusCode::BAD_REQUEST,
                    ruma::api::error::ErrorKind::Unknown,
                    format!("Device ID {device_id} is already in use"),
                ));
            }
        }
    }
    Ok(())
}

/// Create (or reuse) the device and mint its access token — Synapse
/// `RegistrationHandler.register_device`.
///
/// When `should_issue_refresh_token` the pair is minted as one unit inside a
/// single transaction: the `refresh_tokens` row first, then the
/// `access_tokens` row pointing at it. `valid_until_ms` is `None` unless the
/// access-token lifetime is configured, which this build has no knob for, so
/// only refreshable sessions can expire.
pub async fn issue_session(
    ctx: &Ctx,
    user_id: &UserId,
    device_id: Option<&DeviceId>,
    initial_device_display_name: Option<&str>,
    is_guest: bool,
    should_issue_refresh_token: bool,
) -> Result<IssuedSession> {
    check_device_display_name_length(initial_device_display_name)?;
    let device_id: OwnedDeviceId = match device_id {
        Some(device_id) => {
            validate_device_id_for_user(ctx, user_id, device_id).await?;
            device_id.to_owned()
        }
        None if is_guest => GUEST_DEVICE_ID.into(),
        None => OwnedDeviceId::from(
            random_token(&ctx.database, 10)
                .await
                .map_err(db_err)?
                .to_uppercase(),
        ),
    };

    // Keep the device, rehydration, and token writes atomic. A login which
    // explicitly reuses the dehydrated device's ID adopts that ordinary device
    // rather than creating a replacement: its keys and to-device backlog stay
    // intact, while the one-shot dehydration metadata is retired.
    let txn = ctx.database.begin().await.map_err(db_err)?;
    repo::devices::store_device(&txn, user_id, &device_id, initial_device_display_name)
        .await
        .map_err(db_err)?;
    if let Some(dehydrated) = repo::dehydrated_devices::get_dehydrated_device(&txn, user_id)
        .await
        .map_err(db_err)?
        && dehydrated.device_id == device_id.as_str()
    {
        repo::keys::mark_e2e_device_rehydrated(&txn, user_id.as_str(), device_id.as_str())
            .await
            .map_err(db_err)?;
        repo::dehydrated_devices::delete_dehydrated_device_by_device_id(
            &txn,
            user_id.as_str(),
            device_id.as_str(),
        )
        .await
        .map_err(db_err)?;
    }

    // Minted through `repo::auth::add_access_token_to_user`, which allocates
    // `access_tokens.id` from the `auth_id_seq` bump (`shitpost_access_token::
    // issue` leaves the id unset and the column is NOT NULL — see the report's
    // access-token gap). The token string is opaque random either way, and
    // the row is what gives it power. Refreshable sessions write both rows in
    // the same transaction, so a crash cannot leave an access token whose
    // refresh token was never written.
    let (refresh_token, refresh_token_id) = if should_issue_refresh_token {
        let refresh_token = mint_bearer(ctx, &txn, user_id, TokenKind::Refresh, 24).await?;
        let refresh_token_id = repo::auth::add_refresh_token_to_user(
            &txn,
            user_id.as_str(),
            device_id.as_str(),
            &refresh_token,
            None,
            None,
        )
        .await
        .map_err(db_err)?;
        (Some(refresh_token), Some(refresh_token_id))
    } else {
        (None, None)
    };
    let access_token = mint_bearer(ctx, &txn, user_id, TokenKind::Access, 24).await?;
    repo::auth::add_access_token_to_user(
        &txn,
        user_id.as_str(),
        &access_token,
        Some(device_id.as_str()),
        None,
        None,
        refresh_token_id,
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    Ok(IssuedSession {
        device_id,
        access_token,
        valid_until_ms: None,
        refresh_token,
    })
}

// ---------------------------------------------------------------------------
// Small helpers shared with crate::authentication
// ---------------------------------------------------------------------------

/// Unix milliseconds, as every timestamp in the storage layer is.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// `DbErr` is plumbing; the wire vocabulary is [`ApiError`].
pub fn db_err(error: DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// The UIAA stages a reauth can present (Synapse
/// `validate_user_via_ui_auth` builds `[[type] for type in
/// _get_available_ui_auth_types(user)]`).
///
/// With a local password the flow is the password stage alone; without one
/// (SSO-only account, no IdP here) there is no flow and UIAA cannot proceed,
/// which is exactly Synapse's position. `m.login.dummy` is NOT offered: the
/// reauth result must be a validated user id to compare against the
/// requester.
pub fn reauth_flows(has_password: bool) -> Vec<Vec<String>> {
    if has_password {
        vec![vec!["m.login.password".to_owned()]]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_fips_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_case_two() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn pbkdf2_matches_the_published_hmac_sha256_vectors() {
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"passwd", b"salt", 1)),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn password_hashes_verify_and_reject() {
        let stored = format_password_hash("correct horse", &[7u8; 24], 1_000);
        assert!(verify_password("correct horse", &stored));
        assert!(!verify_password("wrong horse", &stored));
        // A bcrypt-format string is not ours and must not match — the row
        // format is ours alone and a corrupt row is a failed login.
        assert!(!verify_password("x", "$2b$12$abcdefghijklmnopqrstuv"));
        assert!(!verify_password("x", ""));
    }

    #[test]
    fn percent_decode_keeps_matrix_query_semantics() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("a+b"), "a+b");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn access_token_reads_header_then_query() {
        let request = HttpRequest::builder()
            .header(http::header::AUTHORIZATION, "Bearer headertoken")
            .uri("/x?access_token=querytoken")
            .body(Bytes::new())
            .unwrap();
        assert_eq!(
            access_token_from_request(&request).as_deref(),
            Some("headertoken")
        );

        let request = HttpRequest::builder()
            .uri("/x?access_token=querytoken")
            .body(Bytes::new())
            .unwrap();
        assert_eq!(
            access_token_from_request(&request).as_deref(),
            Some("querytoken")
        );

        let request = HttpRequest::builder().uri("/x").body(Bytes::new()).unwrap();
        assert_eq!(access_token_from_request(&request), None);
    }

    #[test]
    fn login_flows_advertise_token_password_and_appservice() {
        let flows = login_flows();
        assert_eq!(flows[0]["type"], "m.login.token");
        assert_eq!(flows[0]["get_login_token"], true);
        assert_eq!(flows[1]["type"], "m.login.password");
        assert_eq!(flows[2]["type"], "m.login.application_service");
    }
    // ---- LDAP outage fallback --------------------------------------------

    use std::time::Duration;

    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, LdapConfig, MediaConfig, RegistrationConfig, ThreepidConfig,
        TurnConfig,
    };
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

    use crate::Ctx;

    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(index) => stripped.push_str(&line[..index]),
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

    async fn ldap_down_ctx() -> Ctx {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../shitpost-data/src/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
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
        let config = shitpost_core::Config {
            public_base_url: None,
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            ldap: LdapConfig {
                uri: Some("ldap://127.0.0.1:1".to_owned()),
                base_dn: "dc=example,dc=org".to_owned(),
                pool_size: 0,
                ..LdapConfig::default()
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
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(3600),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(120),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, db).await.unwrap()
    }

    #[tokio::test]
    async fn unreachable_ldap_falls_back_to_the_local_hash() {
        let ctx = ldap_down_ctx().await;
        let hash = hash_password(&ctx.database, "local-pass").await.unwrap();
        repo::accounts::register_user(
            &ctx.database,
            "@local:example.org",
            Some(&hash),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        assert!(
            check_local_password(&ctx, "@local:example.org", "local-pass")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            check_local_password(&ctx, "@local:example.org", "wrong")
                .await
                .unwrap()
                .is_none()
        );
    }
}
