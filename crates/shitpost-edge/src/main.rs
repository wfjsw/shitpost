//! Cluster edge: discovery, key document, token/room routing and verbatim
//! mTLS forwarding.
//!
//! Contract: `docs/design/clustering.md`, "Geo-discovery and routing". The
//! edge is the only service group that talks to another region; the app
//! processes themselves stay local.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http_body_util::BodyExt;
use percent_encoding::percent_decode_str;
use serde_json::json;
use shitpost_cluster::health::HealthMap;
use shitpost_cluster::signer::{FederationSigner, build_signer, key_document};
use shitpost_cluster::{Cluster, token};
use shitpost_core::Config;
use tokio::net::TcpListener;

const CLIENT_WELL_KNOWN: &str = "/.well-known/matrix/client";
const SERVER_WELL_KNOWN: &str = "/.well-known/matrix/server";
const SERVER_KEY: &str = "/_matrix/key/v2/server";

type EdgeState = Option<Arc<Edge>>;

struct Edge {
    server_name: ruma::OwnedServerName,
    cluster: Arc<Cluster>,
    health: Arc<HealthMap>,
    signer: Arc<dyn FederationSigner>,
    upstream: reqwest::Client,
}

impl Edge {
    async fn build(config: Config) -> Result<Option<Arc<Self>>> {
        if !config.cluster.is_enabled() {
            return Ok(None);
        }
        let server_name = config.server_name.clone();
        let cluster_config = config.cluster;
        let cluster = Cluster::connect(cluster_config.clone()).await?;
        let signer = build_signer(
            &cluster_config.signer,
            cluster_config.node_cert.as_deref(),
            cluster_config.node_key.as_deref(),
        )
        .await?;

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

        Ok(Some(Arc::new(Self {
            server_name,
            cluster,
            health,
            signer,
            upstream: builder.build()?,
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

fn matrix_error(status: StatusCode, errcode: &'static str, message: &'static str) -> Response {
    json_response(status, json!({"errcode": errcode, "error": message}), 60)
}

async fn well_known_client(State(state): State<EdgeState>) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    let region = edge.health.nearest();
    json_response(
        StatusCode::OK,
        json!({"m.homeserver": {"base_url": edge.cluster.client_base_url(&region)}}),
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
    let region = edge.health.nearest();
    json_response(
        StatusCode::OK,
        json!({"m.server": edge.cluster.federation_host(&region)}),
        300,
    )
}

async fn cors_options() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("*"),
    );
    response
}

async fn server_key(State(state): State<EdgeState>) -> Response {
    let Some(edge) = state else {
        return matrix_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Clustering is disabled",
        );
    };
    let signer = edge.signer.as_ref();
    let valid_until = now_ms() + 7 * 24 * 60 * 60 * 1000;
    match key_document(
        signer,
        edge.server_name.as_str(),
        &edge.cluster.config().signer.old_keys,
        valid_until,
    )
    .await
    {
        Ok(document) => json_response(StatusCode::OK, document, 3600),
        Err(error) => {
            tracing::error!(%error, "sign server key");
            matrix_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "M_UNKNOWN",
                "Signing failed",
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

async fn token_region(edge: &Edge, headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let token = bearer(headers, uri)?;
    if let Some(region) = token::parse(&token)
        .map(|(_, region, _)| region)
        .filter(|region| edge.cluster.config().region_urls.contains_key(*region))
    {
        return Some(region.to_owned());
    }
    match edge
        .cluster
        .directory()
        .token_region(&token::hash(&token))
        .await
    {
        Ok(region) => {
            region.filter(|region| edge.cluster.config().region_urls.contains_key(region))
        }
        Err(error) => {
            tracing::warn!(%error, "token region lookup");
            None
        }
    }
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

fn room_from_send(body: &[u8]) -> Option<String> {
    let body: serde_json::Value = serde_json::from_slice(body).ok()?;
    body["pdus"]
        .as_array()?
        .iter()
        .find_map(|pdu| pdu["room_id"].as_str().map(str::to_owned))
}

async fn route(
    edge: &Edge,
    headers: &HeaderMap,
    uri: &Uri,
    body: Option<&[u8]>,
) -> (String, Option<i64>) {
    if let Some(region) = token_region(edge, headers, uri).await {
        return (region, None);
    }
    let room_id = if uri.path().starts_with("/_matrix/federation/") {
        room_from_path(uri).or_else(|| body.and_then(room_from_send))
    } else {
        None
    };
    if let Some(room_id) = room_id {
        match edge.cluster.directory().get_room(&room_id).await {
            Ok(Some(placement)) => return (placement.region, Some(placement.fence)),
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, %room_id, "room placement lookup"),
        }
    }
    (edge.health.nearest(), None)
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
            | "content-length"
    )
}

fn forward_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if !hop_header(name) {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

async fn proxy(State(state): State<EdgeState>, request: Request) -> Response {
    let Some(edge) = state else {
        return matrix_error(StatusCode::SERVICE_UNAVAILABLE, "M_UNKNOWN", "No region");
    };
    let (parts, body) = request.into_parts();

    let is_send = parts.uri.path().starts_with("/_matrix/federation/v1/send/");
    let (region, fence, body) = if is_send {
        let bytes = match body.collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(error) => {
                tracing::warn!(%error, "read federation transaction");
                return matrix_error(StatusCode::BAD_REQUEST, "M_NOT_JSON", "Unreadable body");
            }
        };
        let (region, fence) = route(&edge, &parts.headers, &parts.uri, Some(&bytes)).await;
        (region, fence, reqwest::Body::from(bytes))
    } else {
        let (region, fence) = route(&edge, &parts.headers, &parts.uri, None).await;
        (
            region,
            fence,
            reqwest::Body::wrap_stream(body.into_data_stream()),
        )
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
        .route(
            CLIENT_WELL_KNOWN,
            get(well_known_client).options(cors_options),
        )
        .route(
            SERVER_WELL_KNOWN,
            get(well_known_server).options(cors_options),
        )
        .route(SERVER_KEY, get(server_key))
        .fallback(proxy)
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::from_env("SHITPOST_BIND", "0.0.0.0:8008")?;
    let listen_addr: SocketAddr = config.listen_addr;
    let state = Edge::build(config).await?;
    let listener = TcpListener::bind(listen_addr).await?;
    tracing::info!(%listen_addr, clustered = state.is_some(), "edge listening");
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown())
        .await?;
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
        let directory = Arc::new(MemoryDirectory::default());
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
            cluster,
            health,
            signer,
            upstream: reqwest::Client::new(),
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
    async fn federation_room_path_routes_by_placement_with_fence() {
        let a = upstream().await;
        let b = upstream().await;
        let edge = edge_with(BTreeMap::from([("a".into(), a), ("b".into(), b)])).await;
        edge.cluster
            .directory()
            .create_room("!r:example.org", "b")
            .await
            .unwrap();
        let response = app(Some(edge))
            .oneshot(request(
                "/_matrix/federation/v1/rooms/%21r%3Aexample.org/state",
            ))
            .await
            .unwrap();
        let bytes: AxBody = body_collect(response).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["region"], "b");
        assert_eq!(json["fence"], "1");
    }

    #[tokio::test]
    async fn disabled_cluster_well_known_is_404() {
        let response = app(None).oneshot(request(SERVER_WELL_KNOWN)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    async fn body_collect(response: Response) -> Bytes {
        response.into_body().collect().await.unwrap().to_bytes()
    }
}
