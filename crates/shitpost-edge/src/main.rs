//! Cluster edge: discovery, key document, token/room routing and verbatim
//! mTLS forwarding.
//!
//! Contract: `docs/design/clustering.md`, "Geo-discovery and routing". The
//! edge is the only service group that talks to another region; the app
//! processes themselves stay local.

use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum_server::tls_rustls::RustlsConfig;
use bytes::Bytes;
use http_body_util::BodyExt;
use percent_encoding::percent_decode_str;
use ruma::canonical_json::CanonicalJsonObject;
use ruma::signatures::to_canonical_json_string_for_signing;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use serde_json::{Value, json};
use shitpost_cluster::directory::MemoryDirectory;
use shitpost_cluster::federation::{FederationVerifier, VerifyError, request_uri};
use shitpost_cluster::health::HealthMap;
use shitpost_cluster::placement_cache::{PlacementCache, PlacementSource};
use shitpost_cluster::rate_limit::OriginRateLimit;
use shitpost_cluster::signer::{FederationSigner, build_signer, key_document};
use shitpost_cluster::{Cluster, token};
use shitpost_core::Config;
use std::collections::BTreeMap;
use tokio::net::TcpListener;
use tower_http::cors::{Any, CorsLayer};

const CLIENT_WELL_KNOWN: &str = "/.well-known/matrix/client";
const SERVER_WELL_KNOWN: &str = "/.well-known/matrix/server";
const SERVER_KEY: &str = "/_matrix/key/v2/server";

type EdgeState = Option<Arc<Edge>>;

struct Edge {
    server_name: ruma::OwnedServerName,
    public_base_url: Option<String>,
    admin_token: Option<String>,
    cluster: Arc<Cluster>,
    health: Arc<HealthMap>,
    signer: Arc<dyn FederationSigner>,
    upstream: reqwest::Client,
    federation: FederationVerifier,
    placements: Arc<PlacementCache>,
    rate: Arc<OriginRateLimit>,
    key_cache: Mutex<Option<(serde_json::Value, i64)>>,
}

impl Edge {
    async fn build(config: Config) -> Result<Option<Arc<Self>>> {
        let server_name = config.server_name.clone();
        let public_base_url = config.public_base_url.clone();
        let admin_token = config.cluster.edge_admin_token.clone();
        let cluster_config = config.cluster;
        // The signer backs the key server, the notary and federation
        // signatures; it is built before any cluster decision so a
        // single-region deployment is still a functional edge.
        let signer = build_signer(
            &cluster_config.signer,
            cluster_config.node_cert.as_deref(),
            cluster_config.node_key.as_deref(),
        )
        .await?;
        let cluster = if cluster_config.is_enabled() {
            Cluster::connect(cluster_config.clone()).await?
        } else {
            Cluster::from_directory(cluster_config.clone(), Arc::new(MemoryDirectory::default()))
        };

        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(30));
        if let Some(ca) = &cluster_config.peer_ca {
            let pem = std::fs::read(ca).with_context(|| format!("read {}", ca.display()))?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        if let (Some(cert), Some(key)) = (&cluster_config.node_cert, &cluster_config.node_key) {
            let mut pem =
                std::fs::read(cert).with_context(|| format!("read {}", cert.display()))?;
            pem.extend_from_slice(
                &std::fs::read(key).with_context(|| format!("read {}", key.display()))?,
            );
            builder = builder.identity(reqwest::Identity::from_pem(&pem)?);
        }

        let health = HealthMap::new(
            cluster.self_region().to_owned(),
            cluster_config.node_id().unwrap_or_default().to_owned(),
            cluster_config.region_urls.clone(),
        );
        tokio::spawn(health.clone().run(cluster.directory().clone()));
        let upstream = builder.build()?;
        let federation = FederationVerifier::new(
            upstream.clone(),
            cluster.directory().clone(),
            server_name.to_string(),
            cluster_config.federation_allowlist.clone(),
            cluster_config.federation_insecure,
        );
        let placements =
            PlacementCache::new(Arc::new(cluster.directory().clone()) as Arc<dyn PlacementSource>);
        let rate = OriginRateLimit::per_minute(
            cluster.directory().clone(),
            cluster_config.federation_rate_limit_per_min,
        );

        Ok(Some(Arc::new(Self {
            server_name,
            public_base_url,
            admin_token,
            cluster,
            health,
            signer,
            upstream,
            federation,
            placements,
            rate,
            key_cache: Mutex::new(None),
        })))
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn json_response(status: StatusCode, body: serde_json::Value, max_age: u32) -> Response {
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        body.to_string(),
    )
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_str(&format!("public, max-age={max_age}")).unwrap(),
    );
    response
}

fn matrix_error(status: StatusCode, errcode: &'static str, message: impl Into<String>) -> Response {
    json_response(
        status,
        json!({"errcode": errcode, "error": message.into()}),
        60,
    )
}

async fn well_known_client(State(state): State<EdgeState>) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    // Well-known is answered by the edge the user reached: advertise this
    // edge's own region, not whichever backend happens to be nearest.
    let region = edge.cluster.self_region().to_owned();
    let base = edge
        .public_base_url
        .as_ref()
        .map(|template| template.replace("{region}", &region))
        .unwrap_or_else(|| edge.cluster.client_base_url(&region));
    json_response(
        StatusCode::OK,
        json!({"m.homeserver": {"base_url": base}}),
        300,
    )
}

async fn well_known_server(State(state): State<EdgeState>) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    let region = edge.cluster.self_region().to_owned();
    json_response(
        StatusCode::OK,
        json!({"m.server": edge.cluster.federation_host(&region)}),
        300,
    )
}

async fn server_key(State(state): State<EdgeState>) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    let now = now_ms();
    if let Some((document, expires)) = edge.key_cache.lock().unwrap().clone()
        && expires > now
    {
        return json_response(StatusCode::OK, document, 300);
    }
    let valid_until = now + 7 * 24 * 60 * 60 * 1000;
    match key_document(edge.signer.as_ref(), edge.server_name.as_str(), valid_until).await {
        Ok(document) => {
            *edge.key_cache.lock().unwrap() = Some((document.clone(), now + 300_000));
            json_response(StatusCode::OK, document, 300)
        }
        Err(error) => {
            if let Some((document, _)) = edge.key_cache.lock().unwrap().clone()
                && document["valid_until_ts"].as_i64().unwrap_or_default() > now
            {
                tracing::warn!(%error, "sign server key; serving cached document");
                return json_response(StatusCode::OK, document, 60);
            }
            tracing::error!(%error, "sign server key");
            matrix_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "M_UNKNOWN",
                "Signing failed",
            )
        }
    }
}

async fn federation_version(State(state): State<EdgeState>) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    json_response(
        StatusCode::OK,
        json!({"server": {"name": edge.server_name.as_str(), "version": env!("CARGO_PKG_VERSION")}}),
        300,
    )
}

async fn notary_sign_document(edge: &Edge, value: &mut Value) -> Result<()> {
    let canonical: CanonicalJsonObject = serde_json::from_value(value.clone())?;
    let payload = to_canonical_json_string_for_signing(&canonical)?;
    let signature = edge.signer.sign(payload.as_bytes()).await?;
    let signatures = value
        .as_object_mut()
        .context("key document is not an object")?
        .entry("signatures")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("signatures is not an object")?;
    let entity = signatures
        .entry(edge.server_name.to_string())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("signature entity is not an object")?;
    entity.insert(signature.key_id, Value::String(signature.signature));
    Ok(())
}

async fn key_query_for(edge: &Edge, requested: Vec<(String, Option<i64>)>) -> Response {
    let now = now_ms();
    let local_base = match key_document(
        edge.signer.as_ref(),
        edge.server_name.as_str(),
        now + 7 * 24 * 60 * 60 * 1000,
    )
    .await
    {
        Ok(document) => document,
        Err(error) => {
            tracing::error!(%error, "sign key query");
            return matrix_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "M_UNKNOWN",
                "Signing failed",
            );
        }
    };
    let mut keys = Vec::new();
    for (server, minimum) in requested {
        let minimum = shitpost_cluster::federation::minimum_valid_until_ts(minimum, now);
        let mut document = if server == edge.server_name.as_str() {
            match key_document(edge.signer.as_ref(), edge.server_name.as_str(), minimum).await {
                Ok(document) => document,
                Err(_) => local_base.clone(),
            }
        } else {
            match edge
                .federation
                .remote_key_doc_until(&server, Some(minimum))
                .await
            {
                Ok(document) => document,
                Err(_) => continue,
            }
        };
        if let Err(error) = notary_sign_document(edge, &mut document).await {
            tracing::error!(%error, "sign key query document");
            continue;
        }
        keys.push(document);
    }
    json_response(StatusCode::OK, json!({"server_keys": keys}), 300)
}

async fn key_query_server(State(state): State<EdgeState>, Path(server): Path<String>) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    let server = percent_decode_str(&server).decode_utf8_lossy().into_owned();
    key_query_for(&edge, vec![(server, None)]).await
}

async fn key_query(State(state): State<EdgeState>, RawQuery(query): RawQuery) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    let mut requested: Vec<(String, Option<i64>)> = Vec::new();
    for pair in query.unwrap_or_default().split('&') {
        if let Some(raw) = pair.strip_prefix("server_name=") {
            let server = percent_decode_str(raw).decode_utf8_lossy().into_owned();
            if !server.is_empty() {
                requested.push((server, None));
            }
        } else if let Some(raw) = pair.strip_prefix("minimum_valid_until_ts=")
            && let Some(last) = requested.last_mut()
        {
            last.1 = raw.parse().ok();
        }
    }
    if requested.is_empty() {
        requested.push((edge.server_name.to_string(), None));
    }
    key_query_for(&edge, requested).await
}

async fn key_query_post(State(state): State<EdgeState>, body: bytes::Bytes) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => {
            return matrix_error(StatusCode::BAD_REQUEST, "M_NOT_JSON", error.to_string());
        }
    };
    let requested = value["server_keys"]
        .as_object()
        .map(|keys| {
            keys.iter()
                .map(|(server, criteria)| {
                    (server.clone(), criteria["minimum_valid_until_ts"].as_i64())
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    key_query_for(&edge, requested).await
}

fn admin(edge: &Edge, headers: &HeaderMap) -> bool {
    edge.admin_token
        .as_deref()
        .zip(
            headers
                .get("x-shitpost-admin")
                .and_then(|value| value.to_str().ok()),
        )
        .is_some_and(|(expected, given)| expected == given)
}

async fn rotate_key(State(state): State<EdgeState>, headers: HeaderMap) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    if !admin(&edge, &headers) {
        return matrix_error(StatusCode::FORBIDDEN, "M_FORBIDDEN", "Bad admin token");
    }
    match edge.signer.rotate().await {
        Ok(material) => {
            edge.key_cache.lock().unwrap().take();
            json_response(
                StatusCode::OK,
                json!({"key_id": material.key_id, "rotated": true}),
                0,
            )
        }
        Err(error) => {
            tracing::error!(%error, "rotate signer key");
            matrix_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "M_UNKNOWN",
                "Rotation failed",
            )
        }
    }
}

async fn activate_key(State(state): State<EdgeState>, headers: HeaderMap) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    if !admin(&edge, &headers) {
        return matrix_error(StatusCode::FORBIDDEN, "M_FORBIDDEN", "Bad admin token");
    }
    match edge.signer.activate_rotation().await {
        Ok(()) => {
            edge.key_cache.lock().unwrap().take();
            json_response(StatusCode::OK, json!({"activated": true}), 0)
        }
        Err(error) => {
            tracing::error!(%error, "activate signer key");
            matrix_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "M_UNKNOWN",
                "Activation failed",
            )
        }
    }
}

fn bearer(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    {
        return Some(token.to_owned());
    }
    let query = uri.query()?;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        if name == "access_token" {
            return Some(percent_decode_str(value).decode_utf8_lossy().into_owned());
        }
    }
    None
}

fn query_param(uri: &Uri, name: &str) -> Option<String> {
    uri.query()?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| percent_decode_str(value).decode_utf8_lossy().into_owned())
    })
}

async fn appservice_puppet(edge: &Edge, headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let token = bearer(headers, uri)?;
    let service = edge
        .cluster
        .directory()
        .appservice_for_token(&token::hash(&token))
        .await
        .ok()??;
    let user =
        query_param(uri, "user_id").or_else(|| service["sender"].as_str().map(str::to_owned))?;
    edge.cluster
        .directory()
        .get_user(&user)
        .await
        .ok()?
        .map(|placement| placement.region)
}

async fn token_home(edge: &Edge, token: &str) -> Option<String> {
    let known = |region: &str| edge.cluster.config().region_urls.contains_key(region);
    // The token row is authoritative; the prefix is only a hint when no index
    // entry exists (legacy token or directory outage).
    match edge
        .cluster
        .directory()
        .token_region(&token::hash(token))
        .await
    {
        Ok(Some(region)) if known(&region) => return Some(region),
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "token region lookup"),
    }
    token::parse(token)
        .map(|(_, region, _)| region)
        .filter(|region| known(region))
        .map(str::to_owned)
}

async fn token_region(edge: &Edge, headers: &HeaderMap, uri: &Uri) -> Option<String> {
    token_home(edge, &bearer(headers, uri)?).await
}

async fn home_from_body(edge: &Edge, path: &str, body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    if path.ends_with("/refresh") {
        return token_home(edge, value["refresh_token"].as_str()?).await;
    }
    if path.ends_with("/login") {
        let raw = value["identifier"]["user"].as_str()?;
        let user_id = if raw.starts_with('@') {
            raw.to_owned()
        } else {
            format!("@{raw}:{}", edge.server_name)
        };
        return edge
            .cluster
            .directory()
            .get_user(&user_id)
            .await
            .ok()?
            .map(|placement| placement.region);
    }
    None
}

fn room_from_path(uri: &Uri) -> Option<String> {
    let mut segments = uri.path().split('/');
    while let Some(segment) = segments.next() {
        if segment == "rooms" {
            let raw = segments.next()?;
            return Some(percent_decode_str(raw).decode_utf8_lossy().into_owned());
        }
    }
    None
}

fn media_from_path(uri: &Uri) -> Option<String> {
    let mut segments = uri.path().split('/');
    while let Some(segment) = segments.next() {
        if matches!(segment, "download" | "thumbnail") {
            segments.next()?;
            return Some(
                percent_decode_str(segments.next()?)
                    .decode_utf8_lossy()
                    .into_owned(),
            );
        }
    }
    None
}

fn alias_from_path(uri: &Uri) -> Option<String> {
    let mut segments = uri.path().split('/');
    while let Some(segment) = segments.next() {
        if segment == "join" {
            let raw = segments.next()?;
            let target = percent_decode_str(raw).decode_utf8_lossy().into_owned();
            if target.starts_with('#') {
                return Some(target);
            }
        }
    }
    None
}

fn room_from_send(body: &[u8]) -> Option<String> {
    let body: serde_json::Value = serde_json::from_slice(body).ok()?;
    body["pdus"]
        .as_array()?
        .iter()
        .find_map(|pdu| pdu["room_id"].as_str().map(str::to_owned))
}

async fn writable_region(edge: &Edge) -> String {
    let healthy = edge.cluster.healthy_regions().await;
    if healthy
        .iter()
        .any(|region| region == edge.cluster.self_region())
    {
        return edge.cluster.self_region().to_owned();
    }
    healthy
        .into_iter()
        .next()
        .unwrap_or_else(|| edge.health.nearest())
}

#[tracing::instrument(skip(edge, headers, body), level = "debug")]
async fn route(
    edge: &Edge,
    headers: &HeaderMap,
    uri: &Uri,
    body: Option<&[u8]>,
) -> (String, Option<i64>) {
    let target = if uri.path().starts_with("/_matrix/federation/") {
        room_from_path(uri).or_else(|| body.and_then(room_from_send))
    } else {
        room_from_path(uri).or_else(|| alias_from_path(uri))
    };
    let media_id = media_from_path(uri);
    if let Some(media_id) = &media_id
        && let Ok(Some(placement)) = edge.cluster.directory().get_media(media_id).await
    {
        return (placement.region, Some(placement.fence));
    }
    let room_id = match target {
        Some(target) if target.starts_with('#') => {
            match edge.cluster.directory().get_alias(&target).await {
                Ok(room_id) => room_id,
                Err(error) => {
                    tracing::warn!(%error, %target, "alias lookup");
                    None
                }
            }
        }
        other => other,
    };
    // Hop and origin survive re-entry; the external front strips a
    // client-supplied hop before the edge.
    let incoming_hop = headers
        .get("x-shitpost-hop")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u8>().ok());
    let placement = match &room_id {
        Some(room_id) => match edge.placements.room(room_id).await {
            Ok(placement) => placement,
            Err(error) => {
                tracing::warn!(%error, %room_id, "room placement lookup");
                None
            }
        },
        None => None,
    };
    // Room-move admin calls go to the source region named by the operator
    // (or the current placement), not to the admin's home region.
    if uri.path().starts_with("/_shitpost/admin/rooms/") {
        if let Some(region) = query_value(uri, "region") {
            return (region, placement.map(|placement| placement.fence));
        }
        if let Some(placement) = &placement {
            return (placement.region.clone(), Some(placement.fence));
        }
    }
    // A re-entering edge with a hop already counted goes straight to the
    // placement; a fresh request goes to the user home, which performs the
    // second hop and repairs a stale fence.
    if let Some(placement) = &placement
        && incoming_hop.is_some()
    {
        return (placement.region.clone(), Some(placement.fence));
    }
    if let Some(region) = appservice_puppet(edge, headers, uri).await {
        return (region, placement.map(|placement| placement.fence));
    }
    if let Some(region) = token_region(edge, headers, uri).await {
        return (region, placement.map(|placement| placement.fence));
    }
    if let Some(body) = body
        && let Some(region) = home_from_body(edge, uri.path(), body).await
    {
        return (region, placement.map(|placement| placement.fence));
    }
    if let Some(placement) = placement {
        return (placement.region, Some(placement.fence));
    }
    (writable_region(edge).await, None)
}

fn replay_mint(method: &str, path: &str) -> bool {
    if method != "POST" {
        return false;
    }
    let path = path.split('?').next().unwrap_or(path);
    path == "/_matrix/client/v3/createRoom"
        || (path.starts_with("/_matrix/client/v3/user/") && path.ends_with("/filter"))
}

fn hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
    )
}

fn forward_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if !hop_header(name) && name.as_str() != "x-shitpost-replay" {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

fn queue_auth(headers: &HeaderMap, uri: &Uri) -> Option<HeaderValue> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        return Some(value.clone());
    }
    let query = uri.query()?;
    for pair in query.split('&') {
        let Some(raw) = pair.strip_prefix("access_token=") else {
            continue;
        };
        let token = percent_decode_str(raw).decode_utf8().ok()?;
        if token.is_empty() {
            continue;
        }
        return HeaderValue::from_str(&format!("Bearer {token}")).ok();
    }
    None
}

fn queue_path(uri: &Uri) -> String {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return path.to_owned();
    };
    let kept = query
        .split('&')
        .filter(|pair| !pair.starts_with("access_token="))
        .collect::<Vec<_>>();
    if kept.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", kept.join("&"))
    }
}

fn verify_error_response(error: VerifyError) -> Response {
    match error {
        VerifyError::Malformed(message) | VerifyError::Unauthorized(message) => {
            matrix_error(StatusCode::UNAUTHORIZED, "M_UNAUTHORIZED", message)
        }
        VerifyError::NotAllowed(origin) => matrix_error(
            StatusCode::FORBIDDEN,
            "M_FORBIDDEN",
            format!("origin {origin}"),
        ),
        VerifyError::Upstream(message) => {
            matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", message)
        }
    }
}

async fn rate_check(edge: &Edge, origin: &str) -> Option<u64> {
    match edge.rate.check(origin).await {
        Ok(verdict) if !verdict.allowed => Some(
            verdict
                .retry_after
                .map_or(1, |delay| delay.as_millis().max(1) as u64),
        ),
        _ => None,
    }
}

fn federation_room_from_path(uri: &Uri) -> Option<String> {
    let segments = uri
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let at = segments.iter().position(|s| *s == "federation")?;
    let verb = *segments.get(at + 2)?;
    if verb == "rooms" {
        return segments
            .get(at + 3)
            .map(|raw| percent_decode_str(raw).decode_utf8_lossy().into_owned());
    }
    if matches!(
        verb,
        "invite"
            | "make_join"
            | "send_join"
            | "send_leave"
            | "make_knock"
            | "make_leave"
            | "send_knock"
            | "hierarchy"
            | "exchange_third_party_invite"
            | "state"
            | "state_ids"
            | "backfill"
            | "get_missing_events"
            | "event_auth"
            | "timestamp_to_event"
    ) {
        return segments
            .get(at + 3)
            .map(|raw| percent_decode_str(raw).decode_utf8_lossy().into_owned());
    }
    None
}

fn federation_media_from_path(uri: &Uri) -> Option<String> {
    let segments = uri
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let at = segments.iter().position(|s| *s == "media")?;
    if !matches!(*segments.get(at + 1)?, "download" | "thumbnail") {
        return None;
    }
    segments
        .get(at + 2)
        .map(|raw| percent_decode_str(raw).decode_utf8_lossy().into_owned())
}

fn query_value(uri: &Uri, name: &str) -> Option<String> {
    query_param(uri, name)
}

async fn fanout_onbind(edge: &Edge, parts: &http::request::Parts, bytes: &Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<Value>(bytes) else {
        return matrix_error(StatusCode::BAD_REQUEST, "M_NOT_JSON", "Unreadable body");
    };
    let mut rooms = Vec::new();
    if let Some(invites) = body["invites"].as_array() {
        for invite in invites {
            if let Some(room) = invite["room_id"].as_str() {
                rooms.push(room.to_owned());
            }
        }
    }
    let user = body["mxid"]
        .as_str()
        .or_else(|| body["invites"][0]["mxid"].as_str())
        .unwrap_or_default();
    let mut regions = std::collections::BTreeSet::new();
    if let Ok(Some(placement)) = edge.placements.user(user).await {
        regions.insert(placement.region);
    }
    let mut any_room = false;
    for room in rooms {
        any_room = true;
        if let Ok(placement) = edge.cluster.ensure_room(&room).await {
            regions.insert(placement.region);
        }
    }
    if regions.is_empty() {
        if any_room {
            return matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "Unknown region");
        }
        regions.insert(writable_region(edge).await);
    }
    let mut failure = None;
    for region in regions {
        let response = forward_federation(
            edge,
            &region,
            &parts.method,
            &parts.uri,
            &parts.headers,
            bytes,
        )
        .await;
        if !response.status().is_success() {
            failure = Some(response);
        }
    }
    match failure {
        Some(response) => response,
        None => json_response(StatusCode::OK, json!({}), 0),
    }
}

async fn forward_federation(
    edge: &Edge,
    region: &str,
    method: &axum::http::Method,
    uri: &Uri,
    headers: &HeaderMap,
    bytes: &Bytes,
) -> Response {
    let Some(base) = edge.cluster.config().region_urls.get(region) else {
        return matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "Unknown region");
    };
    let mut out = forward_headers(headers);
    // The body may have been re-serialised by fan-out; never forward its old
    // length.
    out.remove(header::CONTENT_LENGTH);
    out.insert("x-shitpost-hop", HeaderValue::from_static("0"));
    let url = format!("{}{}", base.trim_end_matches('/'), request_uri(uri));
    let request = edge
        .upstream
        .request(method.clone(), url)
        .headers(out)
        .body(bytes.to_vec());
    let upstream = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, %region, "federation forward");
            return matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "Upstream");
        }
    };
    let status = upstream.status();
    let response_headers = forward_headers(upstream.headers());
    let mut response = Response::new(Body::from_stream(upstream.bytes_stream()));
    *response.status_mut() = status;
    *response.headers_mut() = response_headers;
    response
}

async fn fanout_send(
    edge: &Edge,
    method: &axum::http::Method,
    uri: &Uri,
    headers: &HeaderMap,
    bytes: &Bytes,
) -> Response {
    let body: Value = match serde_json::from_slice(bytes) {
        Ok(body) => body,
        Err(error) => {
            return matrix_error(StatusCode::BAD_REQUEST, "M_NOT_JSON", error.to_string());
        }
    };
    let mut by_region = BTreeMap::<String, Vec<usize>>::new();
    if let Some(pdus) = body["pdus"].as_array() {
        for (index, pdu) in pdus.iter().enumerate() {
            let room = pdu["room_id"].as_str().map(str::to_owned).or_else(|| {
                (pdu["type"].as_str() == Some("m.room.create")
                    && pdu["content"]["room_version"].as_str() == Some("12"))
                .then(|| {
                    shitpost_handlers::event_auth::room_version_rules("12")
                        .ok()
                        .and_then(|rules| {
                            shitpost_handlers::message::reference_hash_for_pdu(pdu, &rules)
                                .ok()
                                .map(|hash| format!("!{hash}"))
                        })
                        .unwrap_or_else(|| format!("!create-{}", token::hash(&pdu.to_string())))
                })
            });
            let Some(room) = room else {
                return matrix_error(StatusCode::BAD_REQUEST, "M_NOT_JSON", "PDU without room");
            };
            match edge.cluster.ensure_room(&room).await {
                Ok(placement) => {
                    by_region.entry(placement.region).or_default().push(index);
                }
                Err(error) => {
                    return matrix_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "M_UNKNOWN",
                        error.to_string(),
                    );
                }
            }
        }
    }
    if by_region.is_empty() {
        for region in edge.cluster.healthy_regions().await {
            by_region.insert(region, Vec::new());
        }
    }
    if by_region.is_empty() {
        by_region.insert(edge.cluster.self_region().to_owned(), Vec::new());
    }
    let mut merged = serde_json::Map::new();
    for (region, indexes) in by_region {
        let mut out = headers.clone();
        out.insert(
            "x-shitpost-pdus",
            HeaderValue::from_str(
                &indexes
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .unwrap(),
        );
        let response = forward_federation(edge, &region, method, uri, &out, bytes).await;
        if !response.status().is_success() {
            return response;
        }
        match response.into_body().collect().await {
            Ok(body) => {
                if let Ok(value) = serde_json::from_slice::<Value>(&body.to_bytes())
                    && let Some(pdus) = value["pdus"].as_object()
                {
                    for (event_id, result) in pdus {
                        let success = result.get("error").is_none();
                        match merged.get(event_id).and_then(Value::as_object) {
                            Some(existing) if existing.get("error").is_some() && success => {
                                merged.insert(event_id.clone(), result.clone());
                            }
                            Some(_) => {}
                            None => {
                                merged.insert(event_id.clone(), result.clone());
                            }
                        }
                    }
                }
            }
            Err(error) => {
                return matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", error.to_string());
            }
        }
    }
    json_response(StatusCode::OK, json!({"pdus": merged}), 0)
}

async fn federation_event(
    edge: &Edge,
    method: &axum::http::Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response {
    let mut last = None;
    for (region, base) in &edge.cluster.config().region_urls {
        let mut out = forward_headers(headers);
        out.remove(header::CONTENT_LENGTH);
        out.insert("x-shitpost-hop", HeaderValue::from_static("0"));
        let url = format!("{}{}", base.trim_end_matches('/'), request_uri(uri));
        let request = edge.upstream.request(method.clone(), url).headers(out);
        let upstream = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(%error, %region, "event forward");
                continue;
            }
        };
        let status = upstream.status();
        if status.is_success() {
            let response_headers = forward_headers(upstream.headers());
            let bytes = match upstream.bytes().await {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::warn!(%error, "event body");
                    continue;
                }
            };
            let mut response = Response::new(Body::from(bytes));
            *response.status_mut() = status;
            *response.headers_mut() = response_headers;
            return response;
        }
        if status != StatusCode::NOT_FOUND {
            let text = upstream.text().await.unwrap_or_default();
            last = Some(matrix_error(status, "M_UNKNOWN", text));
        }
    }
    last.unwrap_or_else(|| matrix_error(StatusCode::NOT_FOUND, "M_NOT_FOUND", "Event not found"))
}

async fn federation_query_keys(
    edge: &Edge,
    method: &axum::http::Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let maps = [
        "device_keys",
        "master_keys",
        "self_signing_keys",
        "user_signing_keys",
        "one_time_keys",
        "failures",
    ];
    let mut merged = serde_json::Map::new();
    for name in maps {
        merged.insert(name.to_owned(), Value::Object(Default::default()));
    }
    let mut answered = false;
    let mut last = None;
    for (region, base) in &edge.cluster.config().region_urls {
        let mut out = forward_headers(headers);
        out.remove(header::CONTENT_LENGTH);
        out.insert("x-shitpost-hop", HeaderValue::from_static("0"));
        let url = format!("{}{}", base.trim_end_matches('/'), request_uri(uri));
        let request = edge
            .upstream
            .request(method.clone(), url)
            .headers(out)
            .body(body.to_vec());
        let upstream = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(%error, %region, "key query forward");
                continue;
            }
        };
        let status = upstream.status();
        if !status.is_success() {
            let text = upstream.text().await.unwrap_or_default();
            last = Some(matrix_error(status, "M_UNKNOWN", text));
            continue;
        }
        let Ok(value) = upstream.json::<Value>().await else {
            continue;
        };
        answered = true;
        for name in maps {
            if let (Some(target), Some(source)) = (
                merged.get_mut(name).and_then(Value::as_object_mut),
                value[name].as_object(),
            ) {
                for (key, value) in source {
                    target.insert(key.clone(), value.clone());
                }
            }
        }
    }
    if answered {
        json_response(StatusCode::OK, Value::Object(merged), 0)
    } else {
        last.unwrap_or_else(|| matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "No region"))
    }
}

async fn federation_metrics(
    State(state): State<EdgeState>,
) -> ([(axum::http::HeaderName, &'static str); 1], String) {
    let Some(edge) = state else {
        return (
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4",
            )],
            shitpost_handlers::metrics::edge_metrics("local"),
        );
    };
    let region = edge.cluster.self_region().to_owned();
    let healthy = edge.health.healthy();
    let regions: Vec<String> = edge.cluster.config().region_urls.keys().cloned().collect();
    let mut promotions = Vec::with_capacity(regions.len());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    for source in &regions {
        let journal = edge
            .cluster
            .directory()
            .get_promotion(source)
            .await
            .ok()
            .flatten();
        let state = journal
            .as_ref()
            .and_then(|journal| journal["state"].as_str())
            .map(str::to_owned);
        let rpo = journal
            .as_ref()
            .and_then(|journal| journal["rpo_ms"].as_i64())
            .unwrap_or(0);
        let updated = journal
            .as_ref()
            .and_then(|journal| journal["updated_at"].as_i64())
            .unwrap_or(0);
        let age = if updated > 0 {
            (now - updated).max(0) / 1000
        } else {
            0
        };
        promotions.push((source.clone(), state, rpo, age));
    }
    let mut output = shitpost_handlers::metrics::edge_metrics(&region);
    output.push_str(&shitpost_handlers::metrics::cluster_metrics(
        &healthy,
        &regions,
        &promotions,
    ));
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        output,
    )
}

async fn federation_proxy(edge: Arc<Edge>, parts: http::request::Parts, body: Body) -> Response {
    shitpost_handlers::metrics::federation_request();
    let bytes = match axum::body::to_bytes(body, 20 * 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return matrix_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "M_TOO_LARGE",
                error.to_string(),
            );
        }
    };
    let uri = request_uri(&parts.uri);
    let public = matches!(
        parts.uri.path(),
        "/_matrix/federation/v1/openid/userinfo" | "/_matrix/federation/v1/3pid/onbind"
    );
    let origin = if public {
        None
    } else {
        let Some(auth) = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
        else {
            return matrix_error(
                StatusCode::UNAUTHORIZED,
                "M_UNAUTHORIZED",
                "Missing X-Matrix",
            );
        };
        match edge
            .federation
            .verify(parts.method.as_str(), &uri, &bytes, auth)
            .await
        {
            Ok(origin) => Some(origin),
            Err(error) => {
                shitpost_handlers::metrics::federation_rejected();
                return verify_error_response(error);
            }
        }
    };
    if let Some(origin) = &origin
        && let Some(retry) = rate_check(&edge, origin).await
    {
        shitpost_handlers::metrics::federation_rate_limited();
        let mut response = json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"errcode": "M_LIMIT_EXCEEDED", "error": "Too many requests", "retry_after_ms": retry}),
            0,
        );
        response.headers_mut().insert(
            header::RETRY_AFTER,
            HeaderValue::from_str(&(retry.div_ceil(1000)).to_string()).unwrap(),
        );
        return response;
    }

    if parts.uri.path().contains("/send/") {
        return fanout_send(&edge, &parts.method, &parts.uri, &parts.headers, &bytes).await;
    }
    if parts
        .uri
        .path()
        .starts_with("/_matrix/federation/v1/event/")
    {
        return federation_event(&edge, &parts.method, &parts.uri, &parts.headers).await;
    }
    if matches!(
        parts.uri.path(),
        "/_matrix/federation/v1/query/keys"
            | "/_matrix/federation/v1/user/keys/query"
            | "/_matrix/federation/v1/user/keys/claim"
    ) {
        return federation_query_keys(&edge, &parts.method, &parts.uri, &parts.headers, &bytes)
            .await;
    }
    if parts.uri.path() == "/_matrix/federation/v1/3pid/onbind" {
        return fanout_onbind(&edge, &parts, &bytes).await;
    }

    let region = if let Some(rest) = parts.uri.path().strip_prefix("/_shitpost/admin/rooms/") {
        if let Some(region) = query_value(&parts.uri, "region") {
            Some(region)
        } else {
            let raw = rest.split('/').next().unwrap_or_default();
            let room = percent_decode_str(raw).decode_utf8_lossy().into_owned();
            match edge.cluster.ensure_room(&room).await {
                Ok(placement) => Some(placement.region),
                Err(_) => None,
            }
        }
    } else if let Some(media_id) = federation_media_from_path(&parts.uri) {
        match edge.cluster.directory().get_media(&media_id).await {
            Ok(Some(placement)) => Some(placement.region),
            _ => None,
        }
    } else if parts.uri.path().contains("/invite/")
        && let Some(user) = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|body| {
                body["event"]["state_key"]
                    .as_str()
                    .or_else(|| body["state_key"].as_str())
                    .map(str::to_owned)
            })
    {
        match edge.placements.user(&user).await {
            Ok(Some(placement)) => Some(placement.region),
            _ => None,
        }
    } else if let Some(room) = federation_room_from_path(&parts.uri).or_else(|| {
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|body| body["room_id"].as_str().map(str::to_owned))
    }) {
        match edge.cluster.ensure_room(&room).await {
            Ok(placement) => Some(placement.region),
            Err(_) => None,
        }
    } else if let Some(user) = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|body| body["state_key"].as_str().map(str::to_owned))
        .or_else(|| query_value(&parts.uri, "user_id"))
        .or_else(|| {
            let segments = parts
                .uri
                .path()
                .split('/')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>();
            let at = segments.iter().position(|s| *s == "user")?;
            segments
                .get(at + 2)
                .map(|raw| percent_decode_str(raw).decode_utf8_lossy().into_owned())
        })
    {
        match edge.placements.user(&user).await {
            Ok(Some(placement)) => Some(placement.region),
            _ => None,
        }
    } else if parts.uri.path().contains("/query/directory")
        && let Some(alias) = query_value(&parts.uri, "room_alias")
    {
        match edge.placements.alias(&alias).await {
            Ok(Some(room)) => match edge.cluster.ensure_room(&room).await {
                Ok(placement) => Some(placement.region),
                Err(_) => None,
            },
            _ => None,
        }
    } else {
        None
    };
    let region = match region {
        Some(region) => region,
        None => writable_region(&edge).await,
    };
    forward_federation(
        &edge,
        &region,
        &parts.method,
        &parts.uri,
        &parts.headers,
        &bytes,
    )
    .await
}

async fn proxy(State(state): State<EdgeState>, request: Request) -> Response {
    let Some(edge) = state else {
        return matrix_error(StatusCode::SERVICE_UNAVAILABLE, "M_UNKNOWN", "No region");
    };
    let (parts, body) = request.into_parts();

    if parts.uri.path().starts_with("/_matrix/federation/")
        || parts.uri.path() == "/_matrix/policy/v1/sign"
    {
        return federation_proxy(edge, parts, body).await;
    }

    let is_send = parts.uri.path().starts_with("/_matrix/federation/v1/send/");
    let is_write = matches!(
        parts.method,
        axum::http::Method::POST | axum::http::Method::PUT | axum::http::Method::DELETE
    ) && parts.uri.path().starts_with("/_matrix/client/")
        && !is_send;
    let (region, fence, body, queue_body) = if is_send {
        let bytes = match body.collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(error) => {
                tracing::warn!(%error, "read federation transaction");
                return matrix_error(StatusCode::BAD_REQUEST, "M_NOT_JSON", "Unreadable body");
            }
        };
        let (region, fence) = route(&edge, &parts.headers, &parts.uri, Some(&bytes)).await;
        (
            region,
            fence,
            reqwest::Body::from(bytes.clone()),
            Some(bytes),
        )
    } else {
        let body_endpoint =
            parts.uri.path().ends_with("/login") || parts.uri.path().ends_with("/refresh");
        if is_write || body_endpoint {
            let bytes = match body.collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(error) => {
                    tracing::warn!(%error, "read client write");
                    return matrix_error(StatusCode::BAD_REQUEST, "M_UNKNOWN", "Unreadable body");
                }
            };
            let route_body = body_endpoint.then_some(bytes.as_ref());
            let (region, fence) = route(&edge, &parts.headers, &parts.uri, route_body).await;
            (
                region,
                fence,
                reqwest::Body::from(bytes.clone()),
                is_write.then_some(bytes),
            )
        } else {
            let (region, fence) = route(&edge, &parts.headers, &parts.uri, None).await;
            (
                region,
                fence,
                reqwest::Body::wrap_stream(body.into_data_stream()),
                None,
            )
        }
    };

    let Some(base) = edge.cluster.config().region_urls.get(&region) else {
        return matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "Unknown region");
    };
    let path = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let url = format!("{}{}", base.trim_end_matches('/'), path);

    let mut headers = forward_headers(&parts.headers);
    if let Ok(value) = HeaderValue::from_str(&region) {
        headers.insert(HeaderName::from_static("x-shitpost-region"), value);
    }
    if let Some(value) = fence.and_then(|fence| HeaderValue::from_str(&fence.to_string()).ok()) {
        headers.insert(HeaderName::from_static("x-shitpost-fence"), value);
    }
    if !headers.contains_key("x-shitpost-hop") {
        headers.insert(
            HeaderName::from_static("x-shitpost-hop"),
            HeaderValue::from_static("0"),
        );
    }
    if !headers.contains_key("x-shitpost-origin-node")
        && let Some(node) = edge.cluster.config().node_id()
        && let Ok(value) = HeaderValue::from_str(node)
    {
        headers.insert(HeaderName::from_static("x-shitpost-origin-node"), value);
    }
    if !headers.contains_key("x-shitpost-request-id") {
        let mut request_id = [0u8; 16];
        getrandom::fill(&mut request_id).expect("entropy");
        headers.insert(
            HeaderName::from_static("x-shitpost-request-id"),
            HeaderValue::from_str(
                &request_id
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            )
            .expect("hex id"),
        );
    }
    let queue_request_id = headers
        .get("x-shitpost-request-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let upstream = match edge
        .upstream
        .request(parts.method.clone(), &url)
        .headers(headers)
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, %url, "edge upstream");
            return matrix_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "Upstream unreachable");
        }
    };

    let status = upstream.status();
    let response_headers = forward_headers(upstream.headers());
    let auth = queue_auth(&parts.headers, &parts.uri);
    let queue = match (status.is_success(), queue_body, auth) {
        (true, Some(body), Some(auth)) => {
            let path = queue_path(&parts.uri);
            Some((
                base.clone(),
                auth,
                queue_request_id,
                parts.method.clone(),
                path,
                body,
            ))
        }
        _ => None,
    };
    if let Some((base, auth, request_id, method, path, body)) = queue
        && !replay_mint(method.as_str(), &path)
    {
        let payload = json!({
            "request_id": request_id,
            "method": method.as_str(),
            "path": path,
            "body": String::from_utf8_lossy(&body),
            "status": status.as_u16(),
        });
        let result = edge
            .upstream
            .post(format!(
                "{}/_internal/migration/queue",
                base.trim_end_matches('/')
            ))
            .header(header::AUTHORIZATION, auth)
            .json(&payload)
            .send()
            .await;
        match result {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                tracing::warn!(status = %response.status(), "user move queue");
                return matrix_error(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "M_UNKNOWN",
                    "User move queue unavailable",
                );
            }
            Err(error) => {
                tracing::warn!(%error, "user move queue");
                return matrix_error(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "M_UNKNOWN",
                    "User move queue unavailable",
                );
            }
        }
    }

    if parts.uri.path().starts_with("/_matrix/client/")
        && let Some(auth) = parts.headers.get(header::AUTHORIZATION)
        && let Some(base) = edge
            .cluster
            .config()
            .region_urls
            .get(edge.cluster.self_region())
    {
        let edge = Arc::clone(&edge);
        let auth = auth.clone();
        let base = base.clone();
        tokio::spawn(async move {
            let _ = edge
                .upstream
                .post(format!(
                    "{}/_internal/migration/activity",
                    base.trim_end_matches('/')
                ))
                .header(header::AUTHORIZATION, auth)
                .send()
                .await;
        });
    }

    let mut response = Response::new(Body::from_stream(upstream.bytes_stream()));
    *response.status_mut() = status;
    *response.headers_mut() = response_headers;
    response
}

async fn health() -> &'static str {
    "ok"
}

fn app(state: EdgeState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(federation_metrics))
        .route(CLIENT_WELL_KNOWN, get(well_known_client))
        .route(SERVER_WELL_KNOWN, get(well_known_server))
        .route(SERVER_KEY, get(server_key))
        .route("/_matrix/key/v2/query", get(key_query).post(key_query_post))
        .route("/_matrix/key/v2/query/{server_name}", get(key_query_server))
        .route("/_matrix/federation/v1/version", get(federation_version))
        .route("/_matrix/policy/v1/sign", post(proxy))
        .route("/_shitpost/keys/rotate", post(rotate_key))
        .route("/_shitpost/keys/activate", post(activate_key))
        .fallback(proxy)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::DELETE,
                    Method::OPTIONS,
                ]),
        )
        .layer(axum::middleware::from_fn(preflight_no_content))
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

/// `OPTIONS` is answered by the CORS layer, which leaves the status at `200`;
/// browser preflights expect `204 No Content`.
async fn preflight_no_content(request: Request, next: axum::middleware::Next) -> Response {
    let preflight = request.method() == Method::OPTIONS;
    let mut response = next.run(request).await;
    if preflight {
        *response.status_mut() = StatusCode::NO_CONTENT;
    }
    response
}

async fn method_not_allowed() -> Response {
    matrix_error(
        StatusCode::METHOD_NOT_ALLOWED,
        "M_UNRECOGNIZED",
        "Unrecognized method",
    )
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn serve_tls(
    listen_addr: SocketAddr,
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    peer_ca: Option<std::path::PathBuf>,
    state: EdgeState,
) -> Result<()> {
    let mut reader = BufReader::new(File::open(&cert)?);
    let certs = rustls_pemfile::certs(&mut reader).collect::<std::result::Result<Vec<_>, _>>()?;
    let mut reader = BufReader::new(File::open(&key)?);
    let key = rustls_pemfile::private_key(&mut reader)?.context("TLS private key")?;

    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?;
    let server = if let Some(ca) = peer_ca {
        let mut roots = RootCertStore::empty();
        let mut reader = BufReader::new(File::open(ca)?);
        for cert in rustls_pemfile::certs(&mut reader) {
            roots.add(cert?)?;
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .allow_unauthenticated()
            .build()?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?
    } else {
        builder.with_no_client_auth().with_single_cert(certs, key)?
    };

    let config = RustlsConfig::from_config(Arc::new(server));
    let handle = axum_server::Handle::<SocketAddr>::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        shutdown().await;
        shutdown_handle.graceful_shutdown(Some(Duration::from_secs(10)));
    });
    axum_server::bind_rustls(listen_addr, config)
        .handle(handle)
        .serve(app(state).into_make_service())
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_BIND", "0.0.0.0:8008")?;
    let listen_addr: SocketAddr = config.listen_addr;
    let tls = config.cluster.edge_tls;
    let cert = config.cluster.edge_cert.clone();
    let key = config.cluster.edge_key.clone();
    let peer_ca = config.cluster.peer_ca.clone();
    let clustered = config.cluster.is_enabled();
    let state = Edge::build(config).await?;
    tracing::info!(%listen_addr, tls, clustered, "edge listening");
    if tls {
        serve_tls(
            listen_addr,
            cert.context("TLS certificate")?,
            key.context("TLS private key")?,
            peer_ca,
            state,
        )
        .await?;
    } else {
        let listener = TcpListener::bind(listen_addr).await?;
        axum::serve(listener, app(state))
            .with_graceful_shutdown(shutdown())
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::body::Bytes as AxBody;
    use axum::http::Request as AxRequest;
    use bytes::Bytes;
    use shitpost_cluster::directory::MemoryDirectory;
    use shitpost_cluster::signer::build_signer;
    use shitpost_core::cluster::{ClusterConfig, SignerConfig, SignerKind};
    use tower::ServiceExt;

    use super::*;

    async fn upstream() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().fallback(|request: Request| async move {
            let (parts, body) = request.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            json!({
                "path": parts.uri.path(),
                "query": parts.uri.query(),
                "region": parts.headers.get("x-shitpost-region").and_then(|value| value.to_str().ok()),
                "fence": parts.headers.get("x-shitpost-fence").and_then(|value| value.to_str().ok()),
                "connection": parts.headers.get("connection").and_then(|value| value.to_str().ok()),
                "hop": parts.headers.get("x-shitpost-hop").and_then(|value| value.to_str().ok()),
                "body": String::from_utf8_lossy(&body),
            })
            .to_string()
        });
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{address}")
    }

    async fn edge_with(regions: BTreeMap<String, String>) -> Arc<Edge> {
        let directory: Arc<dyn shitpost_cluster::Directory> = Arc::new(MemoryDirectory::default());
        let config = ClusterConfig {
            region: Some("a".into()),
            node_id: Some("n1".into()),
            etcd_endpoints: vec!["http://127.0.0.1:1".into()],
            region_urls: regions,
            client_base_url_template: "https://{region}.example.org".into(),
            federation_host_template: "{region}.fed.example.org:8448".into(),
            signer: SignerConfig {
                kind: Some(SignerKind::File),
                file: Some(write_key().await),
                key_id: "1".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let cluster = Cluster::from_directory(config.clone(), directory.clone());
        let health = HealthMap::new("a".into(), "n1".into(), config.region_urls.clone());
        let signer = build_signer(&config.signer, None, None).await.unwrap();
        Arc::new(Edge {
            server_name: "example.org".try_into().unwrap(),
            public_base_url: None,
            admin_token: Some("admin".into()),
            cluster,
            health,
            signer,
            upstream: reqwest::Client::new(),
            federation: FederationVerifier::new(
                reqwest::Client::new(),
                directory.clone(),
                "example.org".into(),
                Vec::new(),
                true,
            ),
            placements: PlacementCache::new(Arc::new(directory.clone()) as Arc<dyn PlacementSource>),
            rate: OriginRateLimit::per_minute(directory.clone(), 0),
            key_cache: Mutex::new(None),
        })
    }

    async fn write_key() -> std::path::PathBuf {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let path =
            std::env::temp_dir().join(format!("edge-key-{}-{}.pem", std::process::id(), now_ms()));
        let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        std::fs::write(
            &path,
            key.to_pkcs8_pem(Default::default()).unwrap().as_bytes(),
        )
        .unwrap();
        path
    }

    fn request(uri: &str) -> AxRequest<Body> {
        AxRequest::builder().uri(uri).body(Body::empty()).unwrap()
    }

    /// A config with clustering disabled and a working file signer.
    async fn unclustered_config() -> Config {
        Config {
            server_name: "example.org".try_into().unwrap(),
            cluster: ClusterConfig {
                signer: SignerConfig {
                    kind: Some(SignerKind::File),
                    file: Some(write_key().await),
                    key_id: "1".into(),
                    ..Default::default()
                },
                edge_admin_token: Some("admin".into()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn builds_without_cluster_and_serves_keys_and_version() {
        let edge = Edge::build(unclustered_config().await)
            .await
            .unwrap()
            .expect("an edge without clustering");

        let response = app(Some(edge.clone()))
            .oneshot(request(SERVER_KEY))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["server_name"], "example.org");
        assert!(json["verify_keys"].is_object());

        let response = app(Some(edge.clone()))
            .oneshot(request("/_matrix/federation/v1/version"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app(Some(edge.clone()))
            .oneshot(request("/_matrix/key/v2/query/example.org"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["server_keys"][0]["server_name"], "example.org");

        let response = app(Some(edge))
            .oneshot(
                AxRequest::builder()
                    .method("POST")
                    .uri("/_shitpost/keys/rotate")
                    .header("x-shitpost-admin", "admin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn well_known_prefers_local_region_and_sets_cors() {
        let region = upstream().await;
        let edge = edge_with(BTreeMap::from([
            ("a".into(), region.clone()),
            ("b".into(), region),
        ]))
        .await;
        let response = app(Some(edge))
            .oneshot(request(CLIENT_WELL_KNOWN))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=300"
        );
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["m.homeserver"]["base_url"], "https://a.example.org");
    }

    #[tokio::test]
    async fn simple_responses_carry_cors_headers() {
        let response = app(None).oneshot(request("/health")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert!(
            response.headers()[header::VARY]
                .to_str()
                .unwrap()
                .contains("origin")
        );
    }

    #[tokio::test]
    async fn preflight_returns_no_content_with_cors_headers() {
        let response = app(None)
            .oneshot(
                AxRequest::builder()
                    .method("OPTIONS")
                    .uri("/_matrix/client/v3/joined_rooms")
                    .header(header::ORIGIN, "https://app.example.org")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                    .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let methods = response.headers()[header::ACCESS_CONTROL_ALLOW_METHODS]
            .to_str()
            .unwrap();
        assert!(methods.contains("GET"));
        assert!(methods.contains("POST"));
        assert!(methods.contains("OPTIONS"));
        let allowed = response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS]
            .to_str()
            .unwrap();
        assert!(allowed.contains("authorization"));
        assert!(
            response.headers()[header::VARY]
                .to_str()
                .unwrap()
                .contains("origin")
        );
    }

    #[tokio::test]
    async fn bearer_prefix_routes_to_the_prefixed_region() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        let response = app(Some(edge))
            .oneshot(
                AxRequest::builder()
                    .uri("/_matrix/client/v3/joined_rooms?x=1")
                    .header("authorization", "Bearer syt_b_abc")
                    .header("connection", "keep-alive")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "b");
        assert_eq!(json["path"], "/_matrix/client/v3/joined_rooms");
        assert_eq!(json["query"], "x=1");
        assert!(json["connection"].is_null());
    }

    #[tokio::test]
    async fn token_index_overrides_a_tampered_prefix() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .set_token_region(&token::hash("syt_a_abc"), "b")
            .await
            .unwrap();
        let response = app(Some(edge))
            .oneshot(
                AxRequest::builder()
                    .uri("/_matrix/client/v3/joined_rooms")
                    .header("authorization", "Bearer syt_a_abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "b");
    }

    #[tokio::test]
    async fn appservice_puppet_routes_by_user_home() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_user("@puppet:example.org", "b")
            .await
            .unwrap();
        edge.cluster
            .directory()
            .put_appservice("as1", serde_json::json!({"sender": "@sender:example.org"}))
            .await
            .unwrap();
        edge.cluster
            .directory()
            .set_appservice_token(&token::hash("as_secret"), "as1")
            .await
            .unwrap();
        let response = app(Some(edge))
            .oneshot(
                AxRequest::builder()
                    .uri("/_matrix/client/v3/joined_rooms?user_id=%40puppet%3Aexample.org")
                    .header("authorization", "Bearer as_secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "b");
    }

    #[tokio::test]
    async fn reentering_hop_routes_straight_to_placement() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_room("!r:example.org", "b")
            .await
            .unwrap();
        let response = app(Some(edge))
            .oneshot(
                AxRequest::builder()
                    .uri("/_matrix/client/v3/rooms/%21r%3Aexample.org/joined_members")
                    .header("authorization", "Bearer syt_a_abc")
                    .header("x-shitpost-hop", "0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "b");
        assert_eq!(json["fence"], "1");
    }

    #[tokio::test]
    async fn media_download_routes_by_media_placement() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_media("mid", "b")
            .await
            .unwrap();
        let response = app(Some(edge))
            .oneshot(request("/_matrix/media/v3/download/example.org/mid"))
            .await
            .unwrap();
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "b");
        assert_eq!(json["fence"], "1");
    }

    #[tokio::test]
    async fn join_alias_routes_by_room_placement() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_alias("#room:example.org", "!r:example.org")
            .await
            .unwrap();
        edge.cluster
            .directory()
            .create_room("!r:example.org", "b")
            .await
            .unwrap();
        let response = app(Some(edge))
            .oneshot(request("/_matrix/client/v3/join/%23room%3Aexample.org"))
            .await
            .unwrap();
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "b");
        assert_eq!(json["fence"], "1");
    }

    #[tokio::test]
    async fn client_room_path_stays_on_home_and_carries_room_fence() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_room("!r:example.org", "b")
            .await
            .unwrap();
        let response = app(Some(edge))
            .oneshot(
                AxRequest::builder()
                    .uri("/_matrix/client/v3/rooms/%21r%3Aexample.org/joined_members")
                    .header("authorization", "Bearer syt_a_abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "a");
        assert_eq!(json["fence"], "1");
        assert_eq!(json["hop"], "0");
    }

    #[tokio::test]
    async fn federation_room_path_routes_by_placement_with_fence() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_room("!r:example.org", "b")
            .await
            .unwrap();
        let uri: Uri = "/_matrix/federation/v1/rooms/%21r%3Aexample.org/state"
            .parse()
            .unwrap();
        let (region, fence) = route(&edge, &HeaderMap::new(), &uri, None).await;
        assert_eq!(region, "b");
        assert_eq!(fence, Some(1));
    }

    #[tokio::test]
    async fn tls_listener_serves_health() {
        let dir =
            std::env::temp_dir().join(format!("edge-tls-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        assert!(
            std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ed25519",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-keyout"
                ])
                .arg(&key)
                .arg("-out")
                .arg(&cert)
                .output()
                .unwrap()
                .status
                .success()
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let task = tokio::spawn(serve_tls(addr, cert, key, None, None));
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let mut status = None;
        for _ in 0..40 {
            if let Ok(response) = client.get(format!("https://{addr}/health")).send().await {
                status = Some(response.status());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(status, Some(StatusCode::OK));
        task.abort();
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn admin_rotation_publishes_then_activates_the_key() {
        let a = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a)])).await;
        let app = app(Some(edge));

        let first = app.clone().oneshot(request(SERVER_KEY)).await.unwrap();
        let first: serde_json::Value = serde_json::from_slice(&body_collect(first).await).unwrap();
        assert!(first["old_verify_keys"].as_object().unwrap().is_empty());

        let response = app
            .clone()
            .oneshot(
                AxRequest::builder()
                    .method("POST")
                    .uri("/_shitpost/keys/rotate")
                    .header("x-shitpost-admin", "admin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let rotated = app.clone().oneshot(request(SERVER_KEY)).await.unwrap();
        let rotated: serde_json::Value =
            serde_json::from_slice(&body_collect(rotated).await).unwrap();
        assert!(rotated["old_verify_keys"].as_object().unwrap().is_empty());
        assert_eq!(rotated["verify_keys"].as_object().unwrap().len(), 2);

        let response = app
            .clone()
            .oneshot(
                AxRequest::builder()
                    .method("POST")
                    .uri("/_shitpost/keys/activate")
                    .header("x-shitpost-admin", "admin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let activated = app.clone().oneshot(request(SERVER_KEY)).await.unwrap();
        let activated: serde_json::Value =
            serde_json::from_slice(&body_collect(activated).await).unwrap();
        assert_eq!(activated["verify_keys"].as_object().unwrap().len(), 1);
        assert!(!activated["old_verify_keys"].as_object().unwrap().is_empty());

        let denied = app
            .oneshot(
                AxRequest::builder()
                    .method("POST")
                    .uri("/_shitpost/keys/rotate")
                    .header("x-shitpost-admin", "wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn disabled_cluster_well_known_is_404() {
        let response = app(None).oneshot(request(SERVER_WELL_KNOWN)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn tokenless_login_and_refresh_route_by_home() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a.clone()), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_user("@alice:example.org", "b")
            .await
            .unwrap();

        let body = serde_json::to_vec(&json!({
            "identifier": {"type": "m.id.user", "user": "alice"}
        }))
        .unwrap();
        assert_eq!(
            home_from_body(&edge, "/_matrix/client/v3/login", &body)
                .await
                .as_deref(),
            Some("b")
        );

        let token = "syr_a_refresh";
        edge.cluster
            .directory()
            .set_token_region(&shitpost_cluster::token::hash(token), "b")
            .await
            .unwrap();
        let body = serde_json::to_vec(&json!({"refresh_token": token})).unwrap();
        assert_eq!(
            home_from_body(&edge, "/_matrix/client/v3/refresh", &body)
                .await
                .as_deref(),
            Some("b")
        );
    }

    #[test]
    fn replay_header_is_not_forwarded_and_queue_path_drops_query_token() {
        let mut headers = HeaderMap::new();
        headers.insert("x-shitpost-replay", "1".parse().unwrap());
        headers.insert(header::AUTHORIZATION, "Bearer t".parse().unwrap());
        let forwarded = forward_headers(&headers);
        assert!(!forwarded.contains_key("x-shitpost-replay"));
        assert_eq!(forwarded[header::AUTHORIZATION], "Bearer t");

        let uri: Uri = "/send/e?access_token=abc&org.matrix.msc=1".parse().unwrap();
        assert_eq!(queue_path(&uri), "/send/e?org.matrix.msc=1");
        let uri: Uri = "/send/e?access_token=abc".parse().unwrap();
        assert_eq!(queue_path(&uri), "/send/e");
    }

    async fn body_collect(response: Response) -> Bytes {
        response.into_body().collect().await.unwrap().to_bytes()
    }
}
