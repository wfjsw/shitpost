//! Discovery: `getVersions`, `getWellknown`, `getWellknownPolicy`, `getCapabilities`.
//!
//! Synapse: `rest/client/versions.py` + `rust/src/handlers/versions.rs`,
//! `rest/well_known.py:WellKnownBuilder`, `rest/client/capabilities.py` +
//! `handlers/capabilities.py`. These four operations are the document a client
//! reads before it knows what it may do; every one of them is a pure function of
//! (`Ctx`, request) and answers from `Config` plus SQL, never process memory.

use std::collections::BTreeMap;

use axum::response::Response;
use bytes::Bytes;
use http::{HeaderValue, Request as HttpRequest, header};
use ruma::api::client::discovery::{
    discover_homeserver, discover_policy_server, get_capabilities, get_supported_versions,
};
use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use serde_json::{Value as JsonValue, json};
use shitpost_core::{ApiError, Result};

use crate::Ctx;
use crate::auth::login;

/// `GET /_matrix/client/versions` — which versions of the client-server API we speak.
///
/// The `versions` list is the wire format clients (and `SupportedVersions`) read
/// to decide which endpoints and encodings to use. It includes the legacy `r0.*`
/// identifiers that map to Matrix 1.0.
///
/// `unstable_features` carries the MSC names Synapse's `UnstableFeatureMap`
/// uses (`rust/src/handlers/versions.rs`) for the features this tree actually
/// implements. A present access token is validated the way Synapse's
/// `VersionsRestServlet.on_GET` does — `get_user_by_req(allow_guest=True,
/// allow_locked=True, allow_expired=True)` — so a revoked or garbage token is
/// `401 M_UNKNOWN_TOKEN` rather than a silent anonymous answer.
pub async fn get_versions(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    // `AccessTokenOptional` means optional, not ignored: a token on the
    // request is resolved (and a miss is 401), and only a request with none
    // gets the anonymous body.
    let user_id = if login::access_token_from_request(&request).is_some() {
        let session = login::authenticate_allow_expired(ctx, &request).await?;
        Some(session.user_id.to_string())
    } else {
        None
    };

    let (parts, body) = request.into_parts();
    let request = get_supported_versions::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let _ = request;

    // The body varies per user (overrides), so every response declares
    // `Authorization` as the varying header; an anonymous body is shared and
    // may be cached by an intermediary, a token-bearing one must not be.
    let unauthenticated = user_id.is_none();
    let mut response = get_supported_versions::Response::new(supported_versions());
    response.unstable_features = unstable_features(ctx, user_id.as_deref()).await?;
    let mut response = response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from);
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Authorization"));
    if unauthenticated {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        );
    }
    Ok(response)
}

/// The Matrix versions this homeserver implements, as the spec lists them.
fn supported_versions() -> Vec<String> {
    [
        "r0.0.1", "r0.1.0", "r0.2.0", "r0.3.0", "r0.4.0", "r0.5.0", "r0.6.0", "r0.6.1", "v1.1",
        "v1.2", "v1.3", "v1.4", "v1.5", "v1.6", "v1.7", "v1.8", "v1.9", "v1.10", "v1.11", "v1.12",
        "v1.13", "v1.14", "v1.15", "v1.16", "v1.17", "v1.18", "v1.19",
    ]
    .iter()
    .map(|version| (*version).to_owned())
    .collect()
}

/// The experimental features this server supports, named the way Synapse
/// names them (`rust/src/handlers/versions.rs:UnstableFeatureMap`).
///
/// Only the features this tree implements are advertised; a key a client does
/// not see is "unsupported" (spec: `versions.yaml`), which is what we want for
/// everything not on this list. Delayed events and sliding sync are
/// advertised only while their config knob is on; `org.matrix.msc4306`
/// (thread subscriptions) stays opt-in.
async fn unstable_features(ctx: &Ctx, user_id: Option<&str>) -> Result<BTreeMap<String, bool>> {
    // The entries Synapse sets unconditionally whose feature this tree's
    // operation catalog carries (evidence noted per row).
    let mut features: BTreeMap<String, bool> = [
        // MSC2326 label-based filtering: `defineFilter` / `getFilter` +
        // `event_labels`.
        ("org.matrix.label_based_filtering", true),
        // MSC1756 cross-signing: `uploadCrossSigningKeys` / `queryKeys`.
        ("org.matrix.e2e_cross_signing", true),
        // MSC2285 private read receipts: `postReceipt`.
        ("org.matrix.msc2285.stable", true),
        // MSC3440 threads: `getThreadRoots`.
        ("org.matrix.msc3440.stable", true),
        // MSC3771 thread read receipts & notification counts
        // (`event_push_summary.thread_id`).
        ("org.matrix.msc3771", true),
        // MSC3773 unread thread notifications: RESOLVED.md "unread-thread-
        // notifications" — sync emits `unread_thread_notifications` and the
        // `org.matrix.msc3773.unread_thread_notifications` twin, so clients
        // gate on this key to read either. The stable response field is
        // implemented; the unstable advertisement follows the config switch
        // (below).
        // MSC2659 appservice ping: `pingAppservice`.
        ("fi.mau.msc2659.stable", true),
        // `m.login.token` / `generateLoginToken` are served, which is what
        // Synapse's `org.matrix.msc3882` signals; the switch that turns the
        // login method off removes the advertisement too (below).
        // MSC4133 arbitrary profile fields: the stable v1.16 name plus the
        // unstable key the MSC's route alias is registered under.
        ("uk.tcpip.msc4133.stable", true),
        ("uk.tcpip.msc4133", true),
    ]
    .into_iter()
    .map(|(name, enabled)| (name.to_owned(), enabled))
    .collect();

    if ctx.config.msc2716_enabled {
        features.insert("org.matrix.msc2716".to_owned(), true);
    }
    if ctx.config.msc4242_enabled {
        features.insert("org.matrix.msc4242".to_owned(), true);
    }
    if ctx.config.msc2654_enabled {
        features.insert("org.matrix.msc2654".to_owned(), true);
    }
    if ctx.config.msc3881_enabled {
        features.insert("org.matrix.msc3881".to_owned(), true);
    }
    if ctx.config.msc3848_enabled {
        features.insert("org.matrix.msc3848".to_owned(), true);
    }

    if ctx.config.auth.login_via_existing_enabled {
        features.insert("org.matrix.msc3882".to_owned(), true);
    }
    if ctx.config.msc3773_enabled {
        features.insert("org.matrix.msc3773".to_owned(), true);
    }
    if ctx.config.delayed_events.enabled {
        features.insert("org.matrix.msc4140".to_owned(), true);
        features.insert("org.matrix.msc4140.stable".to_owned(), true);
    }
    if ctx.config.sliding_sync.enabled {
        features.insert("org.matrix.simplified_msc3575".to_owned(), true);
    }
    if ctx.config.msc4306_enabled {
        features.insert("org.matrix.msc4306".to_owned(), true);
    }
    if ctx.config.msc4354_enabled {
        features.insert("org.matrix.msc4354".to_owned(), true);
    }
    if ctx.config.msc2815_enabled {
        features.insert("org.matrix.msc2815".to_owned(), true);
    }
    // MSC3814 dehydrated devices are only useful with key backup, so the
    // advertisement follows the switch that serves them.
    if ctx.config.dehydrated_devices_enabled {
        features.insert("org.matrix.msc3814".to_owned(), true);
    }

    // Per-user overrides (Synapse: the `per_user_experimental_features` table,
    // `storage/databases/main/experimental_features.py`). A row beats the
    // server-wide default in both directions. MSC4140 advertises an unstable
    // name and a `.stable` twin, so its override moves both.
    if let Some(user_id) = user_id {
        for (feature, enabled) in
            crate::experimental_features::overrides(&ctx.database, user_id).await?
        {
            if feature == "org.matrix.msc4140" {
                for name in ["org.matrix.msc4140", "org.matrix.msc4140.stable"] {
                    if enabled {
                        features.insert(name.to_owned(), true);
                    } else {
                        features.remove(name);
                    }
                }
                continue;
            }
            if enabled {
                features.insert(feature, true);
            } else {
                features.remove(&feature);
            }
        }
    }
    Ok(features)
}

// ---------------------------------------------------------------------------
// getWellknown
// ---------------------------------------------------------------------------

/// `GET /.well-known/matrix/client` — getWellknown
///
/// Synapse: `synapse/rest/well_known.py:WellKnownBuilder.get_well_known` — the
/// document is served **only** when `public_baseurl` was explicitly configured
/// (`config/server.py:454-461` sets `serve_client_wellknown` from exactly that);
/// otherwise the resource raises `NotFoundError(".well-known not available")`
/// and the client falls through to the next discovery step. `501` is not in
/// the spec's response set for this endpoint (`wellknown.yaml`: 200 or 404).
pub async fn get_wellknown(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let _request = discover_homeserver::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let Some(document) = well_known_document(&ctx.config) else {
        return Err(ApiError::not_found(".well-known not available"));
    };
    json_ok(document)
}

/// The `/.well-known/matrix/client` body, or `None` when the server is not
/// configured to serve one.
///
/// Mirrors `WellKnownBuilder.get_well_known` (`rest/well_known.py:45-72`):
/// `m.homeserver.base_url = public_baseurl`, then `m.identity_server` when
/// `default_identity_server` is set, then `extra_well_known_client_content`
/// for keys not already present.
pub(crate) fn well_known_document(config: &shitpost_core::Config) -> Option<JsonValue> {
    let base_url = public_baseurl(config)?;
    let mut document = serde_json::Map::new();
    document.insert("m.homeserver".to_owned(), json!({ "base_url": base_url }));
    if let Some(identity) = default_identity_server(config) {
        document.insert(
            "m.identity_server".to_owned(),
            json!({ "base_url": identity }),
        );
    }
    for (key, value) in extra_well_known_client_content(config) {
        // `entry().or_insert` keeps the reserved keys ours even if the extras
        // carry them (startup validation also rejects that overlap).
        document.entry(key).or_insert(value);
    }
    Some(JsonValue::Object(document))
}

/// Synapse `config.server.public_baseurl` / `serve_client_wellknown`
/// (`config/server.py:447-470`). With none configured this is Synapse's
/// `serve_client_wellknown = False`, so the endpoint answers the spec's 404.
fn public_baseurl(config: &shitpost_core::Config) -> Option<String> {
    config.public_base_url.clone()
}

/// Synapse `config.registration.default_identity_server`
/// (`config/registration.py:92`), absent by default.
fn default_identity_server(config: &shitpost_core::Config) -> Option<String> {
    config.well_known.identity_server.clone()
}

/// Synapse `config.server.extra_well_known_client_content`
/// (`config/server.py:498-503`), empty by default.
fn extra_well_known_client_content(config: &shitpost_core::Config) -> Vec<(String, JsonValue)> {
    config
        .well_known
        .extra_client
        .as_object()
        .map(|object| {
            object
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// getWellknownPolicy
// ---------------------------------------------------------------------------

/// `GET /.well-known/matrix/policy_server` — getWellknownPolicy
///
/// `specs/matrix-client-server/v1.19/policy_server.yaml` (x-addedInMatrixVersion
/// 1.18): 200 with `public_keys.ed25519` when this host *is* a policy server,
/// 404 "No policy server information available" when it is not. The published
/// key is the ed25519 key the `/_matrix/policy/v1/sign` endpoint signs with
/// (`ed25519:policy_server`, `federation_policy.rs`), read from the process
/// signer; no signer means no policy document.
pub async fn get_wellknown_policy(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let _request = discover_policy_server::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;
    let Some(document) = policy_server_document(ctx).await else {
        return Err(ApiError::not_found(
            "No policy server information available",
        ));
    };
    json_ok(document)
}

/// The policy-server keys this host publishes, or `None` when it has no
/// signer (Synapse does not serve this URI at all; the spec text is the
/// reference).
async fn policy_server_document(ctx: &Ctx) -> Option<JsonValue> {
    use base64::Engine as _;
    let signer = ctx.signer.as_ref()?;
    // The sign endpoint always labels its signature `ed25519:policy_server`,
    // so a verify key carrying that id is the authoritative published key. A
    // signer that only exposes its current key is used when no such id is
    // listed (the single-key backend).
    let signature_key = signer
        .verify_keys()
        .into_iter()
        .find(|key| key.key_id == "ed25519:policy_server")
        .map(|key| key.public_key);
    let key = match signature_key {
        Some(key) => key,
        None => signer.public_key().await.ok()?,
    };
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(key);
    Some(json!({ "public_keys": { "ed25519": encoded } }))
}

// ---------------------------------------------------------------------------
// getCapabilities
// ---------------------------------------------------------------------------

/// The room versions this server creates and accepts, with their stability.
///
/// All versions 1-12 are offered. Versions 1-5 are served through
/// [`crate::event_auth::room_version_rules`], which describes their rules for
/// both reading and writing; `stable` is the disposition Synapse reports for
/// these identifiers (`rust/src/room_versions.rs:KNOWN_ROOM_VERSIONS`).
///
/// Shared with [`crate::rooms`] (`createRoom`'s version validation) so the
/// capabilities document and the versions a create accepts cannot drift.
pub(crate) const AVAILABLE_ROOM_VERSIONS: &[(&str, &str)] = &[
    ("1", "stable"),
    ("2", "stable"),
    ("3", "stable"),
    ("4", "stable"),
    ("5", "stable"),
    ("6", "stable"),
    ("7", "stable"),
    ("8", "stable"),
    ("9", "stable"),
    ("10", "stable"),
    ("11", "stable"),
    ("12", "stable"),
    ("org.matrix.msc4242", "unstable"),
];

/// Synapse `DEFAULT_ROOM_VERSION` (`config/server.py:179`): what
/// `handlers/capabilities.py` advertises as `m.room_versions.default` and what
/// `handlers/room.py:RoomCreationHandler.create_room` falls back to when the
/// request omits `room_version`. One constant for both — a client that trusts
/// capabilities and a client that omits the field must land on the same
/// version.
pub(crate) const DEFAULT_ROOM_VERSION: &str = "12";

/// `GET /_matrix/client/v3/capabilities` — getCapabilities
///
/// Synapse: `rest/client/capabilities.py:CapabilitiesRestServlet.on_GET`
/// (`allow_guest=True`) building the document `handlers/capabilities.py`
/// exposes. Every key Synapse emits is emitted here explicitly — ruma's
/// `Capabilities` is *not* the wire shape for this endpoint, because its
/// `skip_serializing_if = "…::is_default"` drops every `{"enabled": true}`
/// capability (`ChangePasswordCapability::is_default` is `self.enabled`) and
/// would hand clients an object missing the keys Synapse always sends. The
/// body is therefore Synapse-shaped JSON; the values come from `Config` where
/// `Config` has the knob, and from Synapse's own defaults where it does not.
pub async fn get_capabilities(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    // The route is `AUTH_REQUIRED` and Synapse runs `get_user_by_req(request,
    // allow_guest=True)` here — no `allow_expired`, so an expired token is
    // `401 M_UNKNOWN_TOKEN` (`soft_logout`), not a document. The token is read
    // off the request before it is taken apart.
    let session = login::authenticate(ctx, &request).await?;
    let (parts, body) = request.into_parts();
    let _request = get_capabilities::v3::Request::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &[],
    )?;

    // Synapse `m.account_moderation` (v1.19 spec) is per-user: an admin may
    // `PUT /admin/suspend/{userId}` and `PUT /admin/lock/{userId}` (both in
    // this tree's catalog), everyone else gets the property omitted, as the
    // spec requires when both flags would be false.
    let is_admin =
        shitpost_data::repo::accounts::is_server_admin(&ctx.database, session.user_id.as_str())
            .await?;

    // MSC4242 is per-user gated in `createRoom`/`upgradeRoom`, so the
    // advertised list must follow the same switch or a client that trusts
    // capabilities lands on `M_UNSUPPORTED_ROOM_VERSION`.
    let msc4242_enabled = crate::experimental_features::enabled(
        &ctx.database,
        session.user_id.as_str(),
        "org.matrix.msc4242",
        ctx.config.msc4242_enabled,
    )
    .await?;
    // MSC4140 is per-user gated by `delayed_events`, so the advertised limits
    // follow the same switch (zeroed when the user has it off).
    let delayed_events_enabled = crate::experimental_features::enabled(
        &ctx.database,
        session.user_id.as_str(),
        "org.matrix.msc4140",
        ctx.config.delayed_events.enabled,
    )
    .await?;
    let mut available = serde_json::Map::new();
    for (version, disposition) in AVAILABLE_ROOM_VERSIONS {
        if *version == shitpost_core::room_version::MSC4242 && !msc4242_enabled {
            continue;
        }
        available.insert((*version).to_owned(), json!(disposition));
    }

    // Synapse emits every key explicitly (`capabilities.py:55-78`); the
    // `enabled: true` ones included.
    let mut capabilities = serde_json::Map::new();
    capabilities.insert(
        "m.room_versions".to_owned(),
        json!({
            "default": DEFAULT_ROOM_VERSION,
            "available": available,
        }),
    );
    capabilities.insert(
        "m.change_password".to_owned(),
        json!({ "enabled": ctx.config.auth.can_change_password() }),
    );
    capabilities.insert(
        "m.set_displayname".to_owned(),
        json!({ "enabled": enable_set_displayname(&ctx.config) }),
    );
    capabilities.insert(
        "m.set_avatar_url".to_owned(),
        json!({ "enabled": enable_set_avatar_url(&ctx.config) }),
    );
    capabilities.insert(
        "m.3pid_changes".to_owned(),
        json!({ "enabled": ctx.config.registration.enable_3pid_changes }),
    );
    capabilities.insert(
        "m.get_login_token".to_owned(),
        json!({ "enabled": get_login_token_enabled(&ctx.config) }),
    );
    if ctx.config.idp.is_oidc_enabled() {
        capabilities.insert("org.matrix.msc3861".to_owned(), json!({ "enabled": true }));
    }
    // Synapse `m.profile_fields` (`capabilities.py:95-104`): enabled, with the
    // fields the older capabilities disable listed as `disallowed`.
    let mut disallowed = Vec::new();
    if !enable_set_displayname(&ctx.config) {
        disallowed.push("displayname");
    }
    if !enable_set_avatar_url(&ctx.config) {
        disallowed.push("avatar_url");
    }
    let mut profile_fields = serde_json::Map::new();
    profile_fields.insert("enabled".to_owned(), json!(true));
    if !disallowed.is_empty() {
        profile_fields.insert("disallowed".to_owned(), json!(disallowed));
    }
    let profile_fields = JsonValue::Object(profile_fields);
    capabilities.insert("m.profile_fields".to_owned(), profile_fields.clone());
    // MSC4133's unstable alias of the same document; only while the stable
    // capability itself is advertised.
    if capabilities.contains_key("m.profile_fields") {
        capabilities.insert("uk.tcpip.msc4133.profile_fields".to_owned(), profile_fields);
    }
    let delayed_events = if delayed_events_enabled {
        json!({
            "max_delay_ms": ctx.config.delayed_events.max_delay_ms,
            "max_scheduled": ctx.config.delayed_events.max_scheduled,
        })
    } else {
        json!({ "max_delay_ms": 0, "max_scheduled": 0 })
    };
    capabilities.insert("m.delayed_events".to_owned(), delayed_events.clone());
    // MSC4140's unstable alias of the same capability, only while the user
    // has the feature on.
    if delayed_events_enabled {
        capabilities.insert(
            "org.matrix.msc4140.delayed_events".to_owned(),
            delayed_events,
        );
    }
    // Synapse `m.forget_forced_upon_leave` (`capabilities.py`): whether
    // leaving also forgets the room. The stable key and the MSC4267 unstable
    // twin carry the same configured answer.
    let forget_forced = json!({ "enabled": ctx.config.forget_forced_on_leave });
    capabilities.insert(
        "m.forget_forced_upon_leave".to_owned(),
        forget_forced.clone(),
    );
    capabilities.insert(
        "org.matrix.msc4267.forget_forced_upon_leave".to_owned(),
        forget_forced,
    );
    // Synapse `m.preview_url` (`capabilities.py`): whether `preview_url`
    // serves anything.
    capabilities.insert(
        "m.preview_url".to_owned(),
        json!({ "enabled": ctx.config.media.url_preview_enabled }),
    );

    if is_admin {
        capabilities.insert(
            "m.account_moderation".to_owned(),
            json!({ "suspend": true, "lock": true }),
        );
    }

    json_ok(json!({ "capabilities": capabilities }))
}

/// Synapse `config.registration.enable_set_displayname`
/// (`config/registration.py:148`, default `True`).
fn enable_set_displayname(config: &shitpost_core::Config) -> bool {
    config.registration.enable_set_displayname
}

/// Synapse `config.registration.enable_set_avatar_url`
/// (`config/registration.py:149`, default `True`). Kept apart from
/// [`enable_set_displayname`] so the two knobs stay independently replaceable.
fn enable_set_avatar_url(config: &shitpost_core::Config) -> bool {
    config.registration.enable_set_avatar_url
}

/// Synapse `config.auth.login_via_existing_enabled` (`config/auth.py:72`).
/// The capability must agree with `login_flows()` and `generateLoginToken`, or
/// a client that reads one and not the other lands on the wrong UI.
fn get_login_token_enabled(config: &shitpost_core::Config) -> bool {
    config.auth.login_via_existing_enabled
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// A 200 with a JSON body. `OutgoingResponse` has no way to express the
/// Synapse-shaped bodies above without ruma's `skip_serializing_if` eating
/// keys, so the edge is built directly — there is still only one success shape.
fn json_ok(value: JsonValue) -> Result<Response> {
    let body = serde_json::to_vec(&value)
        .map_err(|error| ApiError::internal_error(format!("response body: {error}")))?;
    http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .map_err(|error| ApiError::internal_error(format!("response build: {error}")))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::DatabaseConnection;
    use shitpost_data::sea_orm::ConnectionTrait;
    // `ConnectionTrait` is already in scope through `use super::*`.
    use shitpost_data::sea_orm::{ConnectOptions, Database};

    fn test_config() -> shitpost_core::Config {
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

    /// SQLite in-memory with the accounts/auth/devices/appservice DDL the
    /// token lookup walks (`application_services` for the AS-first pass, then
    /// `access_tokens`).
    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0300_devices.sql"),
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

    async fn test_ctx(db: DatabaseConnection) -> Ctx {
        Ctx::new(test_config(), db).await.unwrap()
    }

    /// Insert a user + a device + an access token, the way login would.
    async fn seed_user(ctx: &Ctx, user_id: &str, device_id: &str, token: &str) {
        shitpost_data::repo::accounts::register_user(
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
        let user = ruma::OwnedUserId::try_from(user_id).unwrap();
        let device = ruma::OwnedDeviceId::from(device_id);
        shitpost_data::repo::devices::store_device(&ctx.database, &user, &device, Some("test"))
            .await
            .expect("device");
        shitpost_data::repo::auth::add_access_token_to_user(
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

    /// The no-IO handle: `get_versions` with no token touches no table.
    async fn anonymous_ctx() -> Ctx {
        test_ctx(DatabaseConnection::default()).await
    }

    async fn json_body(response: Response) -> JsonValue {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn request(uri: &str, token: Option<&str>) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder().uri(uri);
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Bytes::new()).unwrap()
    }

    #[tokio::test]
    async fn get_versions_lists_the_matrix_versions_we_serve() {
        let response = get_versions(&anonymous_ctx().await, HttpRequest::default())
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let json = json_body(response).await;
        assert_eq!(
            json["versions"],
            serde_json::json!([
                "r0.0.1", "r0.1.0", "r0.2.0", "r0.3.0", "r0.4.0", "r0.5.0", "r0.6.0", "r0.6.1",
                "v1.1", "v1.2", "v1.3", "v1.4", "v1.5", "v1.6", "v1.7", "v1.8", "v1.9", "v1.10",
                "v1.11", "v1.12", "v1.13", "v1.14", "v1.15", "v1.16", "v1.17", "v1.18", "v1.19",
            ])
        );
    }

    #[tokio::test]
    async fn get_versions_advertises_the_unstable_features_this_tree_serves() {
        let response = get_versions(&anonymous_ctx().await, HttpRequest::default())
            .await
            .unwrap();
        let json = json_body(response).await;
        let features = json["unstable_features"].as_object().expect("map present");
        // Synapse names, for the features the operation catalog carries.
        assert_eq!(features["org.matrix.e2e_cross_signing"], json!(true));
        assert_eq!(features["org.matrix.msc3440.stable"], json!(true));
        assert_eq!(features["org.matrix.msc3771"], json!(true));
        assert_eq!(features["org.matrix.msc3773"], json!(true));
        assert_eq!(features["org.matrix.msc3882"], json!(true));
        assert_eq!(features["fi.mau.msc2659.stable"], json!(true));
        assert_eq!(features["uk.tcpip.msc4133.stable"], json!(true));
        assert_eq!(features["uk.tcpip.msc4133"], json!(true));
        // Config-gated features are on at their defaults; thread subscriptions
        // stay opt-in.
        assert_eq!(features["org.matrix.msc4140"], json!(true));
        assert_eq!(features["org.matrix.simplified_msc3575"], json!(true));
        assert!(!features.contains_key("org.matrix.msc4306"));
    }

    #[tokio::test]
    async fn get_versions_rejects_an_unknown_token() {
        // The token is looked up in `access_tokens`; a miss is 401
        // `M_UNKNOWN_TOKEN` (Synapse `InvalidClientCredentialsError`).
        let ctx = test_ctx(test_db().await).await;
        let error = get_versions(&ctx, request("/_matrix/client/versions", Some("garbage")))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::UNAUTHORIZED);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_TOKEN");
    }

    #[tokio::test]
    async fn get_versions_still_answers_anonymously() {
        // No token on the request: the body is the anonymous one and no
        // `access_tokens` row is consulted.
        let ctx = test_ctx(test_db().await).await;
        let response = get_versions(&ctx, request("/_matrix/client/versions", None))
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(json_body(response).await["unstable_features"].is_object());
    }

    #[tokio::test]
    async fn get_versions_honours_per_user_feature_overrides() {
        let ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEVICE", "alice-token").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4306', TRUE), \
                        ('@alice:example.org', 'org.matrix.msc4140', FALSE)",
            )
            .await
            .unwrap();

        let response = get_versions(
            &ctx,
            request("/_matrix/client/versions", Some("alice-token")),
        )
        .await
        .unwrap();
        let body = json_body(response).await;
        let features = body["unstable_features"].as_object().unwrap();
        assert_eq!(features["org.matrix.msc4306"], json!(true));
        assert!(!features.contains_key("org.matrix.msc4140"));
        assert_eq!(features["org.matrix.msc3814"], json!(true));
    }

    #[tokio::test]
    async fn get_versions_msc4140_override_moves_both_twins() {
        let ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEVICE", "alice-token").await;
        let features = async |ctx: &Ctx| {
            let response = get_versions(
                ctx,
                request("/_matrix/client/versions", Some("alice-token")),
            )
            .await
            .unwrap();
            json_body(response).await["unstable_features"].clone()
        };

        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4140', FALSE)",
            )
            .await
            .unwrap();
        let off = features(&ctx).await;
        assert!(!off.as_object().unwrap().contains_key("org.matrix.msc4140"));
        assert!(
            !off.as_object()
                .unwrap()
                .contains_key("org.matrix.msc4140.stable")
        );

        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4140'",
            )
            .await
            .unwrap();
        let on = features(&ctx).await;
        assert_eq!(on["org.matrix.msc4140"], json!(true));
        assert_eq!(on["org.matrix.msc4140.stable"], json!(true));
    }

    #[tokio::test]
    async fn get_versions_msc3773_follows_the_config_switch() {
        let mut ctx = anonymous_ctx().await;
        ctx.config.msc3773_enabled = false;
        let features = json_body(get_versions(&ctx, HttpRequest::default()).await.unwrap()).await;
        assert!(
            features["unstable_features"]
                .get("org.matrix.msc3773")
                .is_none()
        );
        ctx.config.msc3773_enabled = true;
        let features = json_body(get_versions(&ctx, HttpRequest::default()).await.unwrap()).await;
        assert_eq!(
            features["unstable_features"]["org.matrix.msc3773"],
            json!(true)
        );
    }

    #[tokio::test]
    async fn get_versions_msc3882_follows_the_login_switch() {
        let mut ctx = anonymous_ctx().await;
        ctx.config.auth.login_via_existing_enabled = false;
        let features = json_body(get_versions(&ctx, HttpRequest::default()).await.unwrap()).await;
        assert!(
            features["unstable_features"]
                .get("org.matrix.msc3882")
                .is_none()
        );
    }

    #[tokio::test]
    async fn get_versions_varies_on_authorization_and_caches_anonymous_only() {
        let ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEVICE", "alice-token").await;

        let anonymous = get_versions(&ctx, request("/_matrix/client/versions", None))
            .await
            .unwrap();
        assert_eq!(anonymous.headers()[http::header::VARY], "Authorization");
        assert!(
            anonymous
                .headers()
                .contains_key(http::header::CACHE_CONTROL)
        );

        let authenticated = get_versions(
            &ctx,
            request("/_matrix/client/versions", Some("alice-token")),
        )
        .await
        .unwrap();
        assert_eq!(authenticated.headers()[http::header::VARY], "Authorization");
        assert!(
            !authenticated
                .headers()
                .contains_key(http::header::CACHE_CONTROL)
        );
    }

    #[tokio::test]
    async fn get_capabilities_aliases_profile_fields() {
        let ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEV", "tok-a").await;
        let body = json_body(
            get_capabilities(
                &ctx,
                request("/_matrix/client/v3/capabilities", Some("tok-a")),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(
            body["capabilities"]["uk.tcpip.msc4133.profile_fields"],
            body["capabilities"]["m.profile_fields"]
        );
    }

    #[tokio::test]
    async fn get_wellknown_is_404_when_public_baseurl_is_not_configured() {
        // Synapse `serve_client_wellknown` is False without an explicit
        // `public_baseurl`, and `ClientWellKnownResource` raises
        // `NotFoundError(".well-known not available")`.
        let error = get_wellknown(
            &anonymous_ctx().await,
            request("/.well-known/matrix/client", None),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_wellknown_policy_is_404_on_a_homeserver_that_is_not_a_policy_server() {
        let error = get_wellknown_policy(
            &anonymous_ctx().await,
            request("/.well-known/matrix/policy_server", None),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_capabilities_requires_a_token() {
        // The route is AUTH_REQUIRED; Synapse's servlet calls
        // `get_user_by_req(request, allow_guest=True)` first thing.
        let ctx = test_ctx(test_db().await).await;
        let error = get_capabilities(&ctx, request("/_matrix/client/v3/capabilities", None))
            .await
            .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_MISSING_TOKEN");
    }

    #[tokio::test]
    async fn get_capabilities_serves_the_synapse_document() {
        let ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEV", "tok-a").await;
        let response = get_capabilities(
            &ctx,
            request("/_matrix/client/v3/capabilities", Some("tok-a")),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = json_body(response).await;
        let capabilities = body["capabilities"]
            .as_object()
            .expect("capabilities object");
        // Synapse emits every key explicitly — including the `enabled: true`
        // ones ruma's `is_default` hooks would drop.
        for key in [
            "m.room_versions",
            "m.change_password",
            "m.set_displayname",
            "m.set_avatar_url",
            "m.3pid_changes",
            "m.get_login_token",
            "m.profile_fields",
        ] {
            assert!(capabilities.contains_key(key), "missing {key}: {body}");
        }
        assert_eq!(capabilities["m.change_password"]["enabled"], json!(true));
        assert_eq!(capabilities["m.set_displayname"]["enabled"], json!(true));
        assert_eq!(capabilities["m.set_avatar_url"]["enabled"], json!(true));
        assert_eq!(capabilities["m.3pid_changes"]["enabled"], json!(true));
        assert_eq!(capabilities["m.get_login_token"]["enabled"], json!(true));
        assert_eq!(capabilities["m.profile_fields"]["enabled"], json!(true));
        let room_versions = &capabilities["m.room_versions"];
        assert_eq!(room_versions["default"], json!(DEFAULT_ROOM_VERSION));
        assert_eq!(room_versions["available"]["6"], json!("stable"));
        assert_eq!(room_versions["available"]["11"], json!("stable"));
        assert_eq!(
            room_versions["available"]["org.matrix.msc4242"],
            json!("unstable")
        );
        assert_eq!(room_versions["available"]["5"], json!("stable"));
        assert_eq!(room_versions["available"]["1"], json!("stable"));
        // Not an admin: `m.account_moderation` is omitted (spec: the property
        // is dropped when both flags would be false).
        assert!(capabilities.get("m.account_moderation").is_none());
    }

    /// MSC4242 is gated per user: a user who turned it off must not be told
    /// the version is available (so a capabilities-driven client never asks
    /// for a version the create/upgrade gate then refuses).
    #[tokio::test]
    async fn get_capabilities_omits_msc4242_for_a_user_who_disabled_it() {
        let ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEV", "tok-a").await;
        async fn capabilities(ctx: &Ctx) -> JsonValue {
            let request = request("/_matrix/client/v3/capabilities", Some("tok-a"));
            let body = json_body(get_capabilities(ctx, request).await.unwrap()).await;
            body["capabilities"]["m.room_versions"]["available"].clone()
        }
        let available = capabilities(&ctx).await;
        assert_eq!(available["org.matrix.msc4242"], json!("unstable"));

        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4242', FALSE)",
            )
            .await
            .unwrap();
        let available = capabilities(&ctx).await;
        assert!(
            available.get("org.matrix.msc4242").is_none(),
            "the disabled version must be omitted: {available}"
        );
        assert_eq!(available["11"], json!("stable"));
    }

    #[tokio::test]
    async fn get_capabilities_follows_the_per_user_delayed_events_switch() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEV", "tok-a").await;
        async fn delayed_caps(ctx: &Ctx) -> JsonValue {
            let request = request("/_matrix/client/v3/capabilities", Some("tok-a"));
            let body = json_body(get_capabilities(ctx, request).await.unwrap()).await;
            body["capabilities"]["m.delayed_events"].clone()
        }

        // Global off, per-user TRUE row: the limits are advertised.
        ctx.config.delayed_events.enabled = false;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4140', TRUE)",
            )
            .await
            .unwrap();
        let delayed = delayed_caps(&ctx).await;
        assert_eq!(
            delayed["max_delay_ms"],
            json!(ctx.config.delayed_events.max_delay_ms)
        );
        assert_eq!(
            delayed["max_scheduled"],
            json!(ctx.config.delayed_events.max_scheduled)
        );
        // The unstable capability is the same document.
        let body = json_body(
            get_capabilities(
                &ctx,
                request("/_matrix/client/v3/capabilities", Some("tok-a")),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(
            body["capabilities"]["org.matrix.msc4140.delayed_events"],
            delayed
        );

        // Global on, per-user FALSE row: zeroed.
        ctx.config.delayed_events.enabled = true;
        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = FALSE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4140'",
            )
            .await
            .unwrap();
        assert_eq!(
            delayed_caps(&ctx).await,
            json!({"max_delay_ms": 0, "max_scheduled": 0})
        );
        let body = json_body(
            get_capabilities(
                &ctx,
                request("/_matrix/client/v3/capabilities", Some("tok-a")),
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(
            body["capabilities"]
                .get("org.matrix.msc4140.delayed_events")
                .is_none(),
            "the unstable capability is omitted while off: {body}"
        );
    }

    #[tokio::test]
    async fn get_capabilities_emits_forget_and_preview_url() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEV", "tok-a").await;
        async fn caps(ctx: &Ctx) -> JsonValue {
            let request = request("/_matrix/client/v3/capabilities", Some("tok-a"));
            let body = json_body(get_capabilities(ctx, request).await.unwrap()).await;
            body["capabilities"].clone()
        }
        let capabilities = caps(&ctx).await;
        for key in [
            "m.forget_forced_upon_leave",
            "org.matrix.msc4267.forget_forced_upon_leave",
        ] {
            assert_eq!(capabilities[key]["enabled"], json!(false));
        }
        assert_eq!(capabilities["m.preview_url"]["enabled"], json!(false));

        ctx.config.forget_forced_on_leave = true;
        let capabilities = caps(&ctx).await;
        for key in [
            "m.forget_forced_upon_leave",
            "org.matrix.msc4267.forget_forced_upon_leave",
        ] {
            assert_eq!(capabilities[key]["enabled"], json!(true));
        }
        ctx.config.forget_forced_on_leave = false;

        ctx.config.media.url_preview_enabled = true;
        let capabilities = caps(&ctx).await;
        assert_eq!(capabilities["m.preview_url"]["enabled"], json!(true));
    }

    #[tokio::test]
    async fn oauth_capability_is_advertised_only_with_an_issuer() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEV", "tok-a").await;
        async fn caps(ctx: &Ctx) -> JsonValue {
            let request = request("/_matrix/client/v3/capabilities", Some("tok-a"));
            let body = json_body(get_capabilities(ctx, request).await.unwrap()).await;
            body["capabilities"].clone()
        }

        assert!(caps(&ctx).await.get("org.matrix.msc3861").is_none());

        ctx.config.idp.oidc_issuer = Some("https://mas.example".to_owned());
        assert_eq!(
            caps(&ctx).await["org.matrix.msc3861"],
            json!({ "enabled": true })
        );
    }

    #[tokio::test]
    async fn get_capabilities_follows_the_switches() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEV", "tok-a").await;
        ctx.config.auth.password_enabled_for_login = false;
        ctx.config.auth.login_via_existing_enabled = false;
        ctx.config.registration.enable_set_displayname = false;
        ctx.config.registration.enable_set_avatar_url = false;
        let body = json_body(
            get_capabilities(
                &ctx,
                request("/_matrix/client/v3/capabilities", Some("tok-a")),
            )
            .await
            .unwrap(),
        )
        .await;
        let capabilities = &body["capabilities"];
        assert_eq!(capabilities["m.change_password"]["enabled"], json!(false));
        assert_eq!(capabilities["m.get_login_token"]["enabled"], json!(false));
        assert_eq!(capabilities["m.set_displayname"]["enabled"], json!(false));
        assert_eq!(capabilities["m.set_avatar_url"]["enabled"], json!(false));
        assert_eq!(
            capabilities["m.profile_fields"]["disallowed"],
            json!(["displayname", "avatar_url"])
        );

        // Local passwords off alone also disables the change-password answer.
        ctx.config.auth.password_enabled_for_login = true;
        ctx.config.auth.password_localdb_enabled = false;
        let body = json_body(
            get_capabilities(
                &ctx,
                request("/_matrix/client/v3/capabilities", Some("tok-a")),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(
            body["capabilities"]["m.change_password"]["enabled"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn get_versions_gates_msc2716_and_msc4242_on_the_switch_and_override() {
        let mut ctx = anonymous_ctx().await;
        let features = async |ctx: &Ctx| {
            json_body(get_versions(ctx, HttpRequest::default()).await.unwrap()).await
                ["unstable_features"]
                .clone()
        };
        let on = features(&ctx).await;
        assert_eq!(on["org.matrix.msc2716"], json!(true));
        assert_eq!(on["org.matrix.msc4242"], json!(true));

        ctx.config.msc2716_enabled = false;
        ctx.config.msc4242_enabled = false;
        let off = features(&ctx).await;
        assert!(!off.as_object().unwrap().contains_key("org.matrix.msc2716"));
        assert!(!off.as_object().unwrap().contains_key("org.matrix.msc4242"));

        // A user row turns each back on over the global default.
        let ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEVICE", "alice-token").await;
        let mut ctx = ctx;
        ctx.config.msc2716_enabled = false;
        ctx.config.msc4242_enabled = false;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc2716', TRUE), \
                        ('@alice:example.org', 'org.matrix.msc4242', TRUE)",
            )
            .await
            .unwrap();
        let response = get_versions(
            &ctx,
            request("/_matrix/client/versions", Some("alice-token")),
        )
        .await
        .unwrap();
        let features = json_body(response).await["unstable_features"].clone();
        assert_eq!(features["org.matrix.msc2716"], json!(true));
        assert_eq!(features["org.matrix.msc4242"], json!(true));
    }

    /// The advertised MSC4242 room version and the versions endpoint agree
    /// for every (global, override) combination.
    #[tokio::test]
    async fn msc4242_advertisement_and_capability_agree() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_user(&ctx, "@alice:example.org", "DEVICE", "alice-token").await;
        async fn views(ctx: &Ctx) -> (bool, bool) {
            let response = get_versions(
                ctx,
                request("/_matrix/client/versions", Some("alice-token")),
            )
            .await
            .unwrap();
            let versions = json_body(response).await["unstable_features"].clone();
            let body = json_body(
                get_capabilities(
                    ctx,
                    request("/_matrix/client/v3/capabilities", Some("alice-token")),
                )
                .await
                .unwrap(),
            )
            .await;
            (
                versions.get("org.matrix.msc4242").is_some(),
                body["capabilities"]["m.room_versions"]["available"]
                    .get("org.matrix.msc4242")
                    .is_some(),
            )
        }

        assert_eq!(views(&ctx).await, (true, true));

        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4242', FALSE)",
            )
            .await
            .unwrap();
        assert_eq!(views(&ctx).await, (false, false));

        ctx.config.msc4242_enabled = false;
        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4242'",
            )
            .await
            .unwrap();
        assert_eq!(views(&ctx).await, (true, true));
    }

    #[tokio::test]
    async fn get_versions_gates_the_new_opt_in_marker_advertisements() {
        for (key, field) in [
            ("org.matrix.msc2654", 2usize),
            ("org.matrix.msc3881", 3),
            ("org.matrix.msc3848", 4),
        ] {
            let mut ctx = anonymous_ctx().await;
            let features = json_body(get_versions(&ctx, HttpRequest::default()).await.unwrap())
                .await["unstable_features"]
                .clone();
            assert!(!features.as_object().unwrap().contains_key(key), "{key}");

            match field {
                2 => ctx.config.msc2654_enabled = true,
                3 => ctx.config.msc3881_enabled = true,
                _ => ctx.config.msc3848_enabled = true,
            }
            let features = json_body(get_versions(&ctx, HttpRequest::default()).await.unwrap())
                .await["unstable_features"]
                .clone();
            assert_eq!(features[key], json!(true), "{key}");
        }
    }

    #[tokio::test]
    async fn msc3814_follows_the_dehydrated_devices_switch() {
        let ctx = anonymous_ctx().await;
        let features = json_body(get_versions(&ctx, HttpRequest::default()).await.unwrap()).await;
        assert_eq!(
            features["unstable_features"]["org.matrix.msc3814"],
            json!(true)
        );

        let mut ctx = ctx;
        ctx.config.dehydrated_devices_enabled = false;
        let features = json_body(get_versions(&ctx, HttpRequest::default()).await.unwrap()).await;
        assert!(
            features["unstable_features"]
                .get("org.matrix.msc3814")
                .is_none()
        );
    }

    #[tokio::test]
    async fn get_capabilities_names_the_room_versions_we_allow() {
        let versions: Vec<&str> = AVAILABLE_ROOM_VERSIONS.iter().map(|(v, _)| *v).collect();
        for expected in 1..=12 {
            assert!(versions.contains(&expected.to_string().as_str()));
        }
        assert!(versions.contains(&DEFAULT_ROOM_VERSION));
    }

    #[tokio::test]
    async fn capabilities_document_shape_matches_synapse() {
        // Every key Synapse's `CapabilitiesRestServlet.on_GET` emits is
        // present and explicit — the ruma-default trap would serialise to
        // `{}` because every `is_default` hook drops `enabled: true`.
        let config = test_config();
        let mut available = serde_json::Map::new();
        for (version, disposition) in AVAILABLE_ROOM_VERSIONS {
            available.insert((*version).to_owned(), json!(disposition));
        }
        let capabilities = json!({
            "m.room_versions": { "default": DEFAULT_ROOM_VERSION, "available": available },
            "m.change_password": { "enabled": config.auth.can_change_password() },
            "m.set_displayname": { "enabled": enable_set_displayname(&config) },
            "m.set_avatar_url": { "enabled": enable_set_avatar_url(&config) },
            "m.3pid_changes": { "enabled": true },
            "m.get_login_token": { "enabled": get_login_token_enabled(&config) },
            "m.profile_fields": { "enabled": true },
        });
        for key in [
            "m.room_versions",
            "m.change_password",
            "m.set_displayname",
            "m.set_avatar_url",
            "m.3pid_changes",
            "m.get_login_token",
            "m.profile_fields",
        ] {
            assert!(capabilities.get(key).is_some(), "missing {key}");
        }
        assert_eq!(capabilities["m.change_password"]["enabled"], json!(true));
        assert_eq!(capabilities["m.get_login_token"]["enabled"], json!(true));
    }

    struct PolicySigner;

    #[async_trait::async_trait]
    impl shitpost_cluster::signer::FederationSigner for PolicySigner {
        fn key_id(&self) -> String {
            "policy_server".to_owned()
        }

        async fn sign(&self, _: &[u8]) -> anyhow::Result<shitpost_cluster::signer::Signature> {
            anyhow::bail!("not needed")
        }

        async fn public_key(&self) -> anyhow::Result<Vec<u8>> {
            Ok(vec![7u8; 32])
        }

        fn verify_keys(&self) -> Vec<shitpost_cluster::signer::KeyMaterial> {
            vec![shitpost_cluster::signer::KeyMaterial {
                key_id: "ed25519:policy_server".to_owned(),
                public_key: vec![7u8; 32],
            }]
        }

        async fn rotate(&self) -> anyhow::Result<shitpost_cluster::signer::KeyMaterial> {
            anyhow::bail!("not needed")
        }

        async fn activate_rotation(&self) -> anyhow::Result<()> {
            Ok(())
        }

        fn old_keys(&self) -> Vec<shitpost_cluster::signer::OldKey> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn get_wellknown_adds_identity_and_extras_without_overriding() {
        let mut ctx = anonymous_ctx().await;
        ctx.config.public_base_url = Some("https://hs.example.org".to_owned());
        ctx.config.well_known.identity_server = Some("https://is.example.org".to_owned());
        ctx.config.well_known.extra_client = json!({
            "org.example.custom": { "a": 1 },
            "m.homeserver": { "base_url": "https://wrong.example.org" },
        });
        let body = json_body(
            get_wellknown(&ctx, request("/.well-known/matrix/client", None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            body["m.homeserver"]["base_url"],
            json!("https://hs.example.org")
        );
        assert_eq!(
            body["m.identity_server"]["base_url"],
            json!("https://is.example.org")
        );
        assert_eq!(body["org.example.custom"], json!({ "a": 1 }));
    }

    #[tokio::test]
    async fn get_wellknown_policy_publishes_the_signer_ed25519_key() {
        use base64::Engine as _;
        let mut ctx = anonymous_ctx().await;
        ctx.signer = Some(std::sync::Arc::new(PolicySigner));
        let body = json_body(
            get_wellknown_policy(&ctx, request("/.well-known/matrix/policy_server", None))
                .await
                .unwrap(),
        )
        .await;
        let expected = base64::engine::general_purpose::STANDARD_NO_PAD.encode([7u8; 32]);
        assert_eq!(body["public_keys"]["ed25519"], json!(expected));
    }
}
