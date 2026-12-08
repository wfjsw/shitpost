//! Unit tests for the `media` service group (Synapse parity cases).

use super::*;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body as AxumBody;
use axum::extract::Request as AxumRequest;
use axum::http::header::ACCEPT;
use axum::response::IntoResponse;
use axum::routing::get;
use ruma::api::error::ErrorCode;
use shitpost_cluster::Cluster;
use shitpost_cluster::directory::MemoryDirectory;
use shitpost_cluster::signer::{FederationSigner, KeyMaterial, OldKey, Signature};
use shitpost_core::Config;
use shitpost_core::config::{
    EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, ThumbnailMethod,
    TurnConfig,
};
use shitpost_data::DatabaseConnection;
use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
use tokio::net::TcpListener;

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

/// In-memory SQLite with the media schema; the media tables have no FKs so
/// nothing else is needed.
async fn test_db() -> DatabaseConnection {
    let mut options = ConnectOptions::new("sqlite::memory:");
    options.max_connections(1).sqlx_logging(false);
    let db = Database::connect(options).await.expect("connect");
    db.execute_unprepared(
        "CREATE TABLE IF NOT EXISTS stream_sequences (
             stream_name TEXT PRIMARY KEY,
             last_id BIGINT NOT NULL
         )",
    )
    .await
    .expect("stream_sequences");
    for statement in split_sql(include_str!(
        "../../../shitpost-data/src/migrations/1200_media.sql"
    )) {
        db.execute_unprepared(&statement)
            .await
            .expect("media schema");
    }
    db
}

fn test_config(root: PathBuf) -> Config {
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
        media: MediaConfig {
            media_store_path: root,
            thumbnail_sizes: Vec::new(),
            ..MediaConfig::default()
        },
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

fn temp_root() -> PathBuf {
    std::env::temp_dir().join(format!(
        "shitpost-media-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ))
}

async fn test_ctx(root: PathBuf) -> Ctx {
    Ctx::new(test_config(root), test_db().await).await.unwrap()
}

fn session() -> Session {
    Session {
        user_id: "@alice:example.org".try_into().unwrap(),
        device_id: Some("DEVICE".into()),
        appservice_id: None,
        is_guest: false,
    }
}

struct TestSigner(ed25519_dalek::SigningKey);

impl TestSigner {
    fn new() -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]))
    }
}

#[async_trait::async_trait]
impl FederationSigner for TestSigner {
    fn key_id(&self) -> String {
        "ed25519:test".to_owned()
    }
    async fn sign(&self, bytes: &[u8]) -> anyhow::Result<Signature> {
        use ed25519_dalek::Signer as _;
        Ok(Signature {
            key_id: self.key_id(),
            signature: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD_NO_PAD,
                self.0.sign(bytes).to_bytes(),
            ),
        })
    }
    async fn public_key(&self) -> anyhow::Result<Vec<u8>> {
        Ok(self.0.verifying_key().to_bytes().to_vec())
    }
    fn verify_keys(&self) -> Vec<KeyMaterial> {
        vec![KeyMaterial {
            key_id: self.key_id(),
            public_key: self.0.verifying_key().to_bytes().to_vec(),
        }]
    }
    async fn rotate(&self) -> anyhow::Result<KeyMaterial> {
        Ok(self.verify_keys().remove(0))
    }
    async fn activate_rotation(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn old_keys(&self) -> Vec<OldKey> {
        Vec::new()
    }
}

async fn federation_ctx(root: PathBuf) -> Ctx {
    let mut ctx = test_ctx(root).await;
    let directory = Arc::new(MemoryDirectory::default());
    let cluster = shitpost_core::config::ClusterConfig {
        federation_insecure: true,
        ..Default::default()
    };
    ctx.cluster = Some(Cluster::from_directory(cluster, directory));
    ctx.signer = Some(Arc::new(TestSigner::new()));
    ctx
}

struct Mock {
    addr: String,
    hits: Arc<AtomicUsize>,
    accepts: Arc<Mutex<Vec<String>>>,
}

fn multipart(part_type: &str, bytes: &[u8], location: Option<&str>) -> Vec<u8> {
    let mut out = b"--B\r\nContent-Type: application/json\r\n\r\n{}\r\n--B\r\n".to_vec();
    match location {
        Some(location) => {
            out.extend_from_slice(b"Location: ");
            out.extend_from_slice(location.as_bytes());
        }
        None => {
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(part_type.as_bytes());
            out.extend_from_slice(b"\r\nContent-Disposition: inline; filename=\"a b.txt\"");
        }
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n--B--\r\n");
    out
}

/// A mock federation media server. `path` is `download`, `thumbnail` or
/// `redirected`; the response is the multipart body for that route.
async fn spawn_media(path: &'static str, status: u16, body: Vec<u8>) -> Mock {
    let hits = Arc::new(AtomicUsize::new(0));
    let accepts = Arc::new(Mutex::new(Vec::new()));
    let mut router = Router::new();
    for route in ["download", "thumbnail"] {
        router = router.route(
            &format!("/_matrix/federation/v1/media/{route}/{{mediaId}}"),
            get({
                let hits = hits.clone();
                let accepts = accepts.clone();
                let body = body.clone();
                move |request: AxumRequest| {
                    let hits = hits.clone();
                    let accepts = accepts.clone();
                    let body = body.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            request.headers().contains_key(http::header::AUTHORIZATION),
                            "signed GET must carry X-Matrix"
                        );
                        let accept = request
                            .headers()
                            .get(ACCEPT)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_owned();
                        accepts.lock().unwrap().push(accept);
                        let mut response = axum::response::Response::builder()
                            .status(StatusCode::from_u16(status).unwrap())
                            .header(header::CONTENT_TYPE, "multipart/mixed; boundary=B");
                        if path != "download" || status != 200 {
                            response = response.header("x-mock", path);
                        }
                        response.body(AxumBody::from(body)).unwrap().into_response()
                    }
                }
            }),
        );
    }
    router = router.route(
        "/redirected",
        get({
            let hits = hits.clone();
            let accepts = accepts.clone();
            let body = body.clone();
            move |request: AxumRequest| {
                let hits = hits.clone();
                let accepts = accepts.clone();
                let body = body.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let accept = request
                        .headers()
                        .get(ACCEPT)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    accepts.lock().unwrap().push(accept);
                    ([(header::CONTENT_TYPE, "text/plain")], AxumBody::from(body)).into_response()
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Mock {
        addr: format!("127.0.0.1:{}", addr.port()),
        hits,
        accepts,
    }
}

async fn response_body(response: Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

#[test]
fn media_ids_are_24_characters_of_the_synapse_alphabet() {
    let id = random_media_id();
    assert_eq!(id.len(), 24);
    assert!(id.chars().all(|c| c.is_ascii_alphanumeric()));
    // Two draws must not collide; a counter would.
    assert_ne!(random_media_id(), random_media_id());
}

#[test]
fn sha256_matches_the_nist_vector() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn error_shapes_match_the_spec() {
    assert_eq!(not_yet_uploaded().errcode(), ErrorCode::NotYetUploaded);
    assert_eq!(
        cannot_overwrite_media().errcode(),
        ErrorCode::CannotOverwriteMedia
    );
    assert_eq!(media_missing().errcode(), ErrorCode::NotFound);
}

#[test]
fn media_config_defaults_are_synapses() {
    let media = MediaConfig::default();
    assert_eq!(media.max_upload_size, 50 * 1024 * 1024);
    assert_eq!(
        media.unused_expiration_time,
        Duration::from_secs(24 * 60 * 60)
    );
    assert!(media.enable_authenticated_media);
    assert_eq!(media.max_pending_media_uploads, 5);
    assert_eq!(media.thumbnail_sizes.len(), 5);
    assert_eq!(media.thumbnail_sizes[0].method, ThumbnailMethod::Crop);
    assert!(!media.dynamic_thumbnails);
}

#[tokio::test]
async fn upload_stores_bytes_and_the_serve_path_returns_them() {
    let root = temp_root();
    let ctx = test_ctx(root.clone()).await;

    let media_id = store_content(
        &ctx,
        &session(),
        None,
        Some("text/plain"),
        Some("hi.txt"),
        b"hello",
    )
    .await
    .expect("store");

    let row = media_repo::get_local_media(&ctx.database, &media_id)
        .await
        .unwrap()
        .expect("row");
    assert_eq!(row.media_length, Some(5));
    assert_eq!(row.sha256.as_deref(), Some(sha256_hex(b"hello").as_str()));
    assert!(row.authenticated);
    assert_eq!(row.upload_name.as_deref(), Some("hi.txt"));

    let response = serve_local_media(
        &ctx,
        &ctx.config.server_name.clone(),
        &media_id,
        None,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn pending_media_is_504_and_unknown_is_404() {
    let root = temp_root();
    let ctx = test_ctx(root.clone()).await;

    media_repo::store_local_media_id(
        &ctx.database,
        "pendingid0000000000000",
        now_ms(),
        "@alice:example.org",
        true,
    )
    .await
    .unwrap();

    let error = serve_local_media(
        &ctx,
        &ctx.config.server_name.clone(),
        "pendingid0000000000000",
        None,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .expect_err("pending");
    assert_eq!(error.errcode(), ErrorCode::NotYetUploaded);

    let error = serve_local_media(
        &ctx,
        &ctx.config.server_name.clone(),
        "missingid0000000000000",
        None,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .expect_err("missing");
    assert_eq!(error.errcode(), ErrorCode::NotFound);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn quarantined_and_authenticated_media_are_404_on_the_legacy_endpoint() {
    let root = temp_root();
    let ctx = test_ctx(root.clone()).await;

    let media_id = store_content(&ctx, &session(), None, None, None, b"x")
        .await
        .expect("store");

    // `authenticated = true` (the default config): the legacy serve path
    // must 404, the authenticated one must serve.
    let error = serve_local_media(
        &ctx,
        &ctx.config.server_name.clone(),
        &media_id,
        None,
        None,
        Duration::ZERO,
        false,
    )
    .await
    .expect_err("legacy");
    assert_eq!(error.errcode(), ErrorCode::NotFound);
    serve_local_media(
        &ctx,
        &ctx.config.server_name.clone(),
        &media_id,
        None,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .expect("authed serves");

    // Quarantine is 404 everywhere.
    media_repo::update_local_media(
        &ctx.database,
        &media_id,
        "text/plain",
        None,
        1,
        "@alice:example.org",
        &sha256_hex(b"x"),
        None,
        Some("system"),
    )
    .await
    .unwrap();
    let error = serve_local_media(
        &ctx,
        &ctx.config.server_name.clone(),
        &media_id,
        None,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .expect_err("quarantined");
    assert_eq!(error.errcode(), ErrorCode::NotFound);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_media_is_fetched_and_cached() {
    let mock = spawn_media("download", 200, multipart("text/plain", b"hello", None)).await;
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let server: ruma::OwnedServerName = mock.addr.parse().unwrap();
    let media_id = "aabbccddeeff0011223344";

    let response = serve_local_media(
        &ctx,
        &server,
        media_id,
        None,
        None,
        Duration::from_secs(5),
        true,
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_body(response).await, b"hello");
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);
    assert!(
        mock.accepts.lock().unwrap()[0].contains("application/octet-stream"),
        "download must negotiate octets"
    );

    let row = media_repo::get_cached_remote_media_row(&ctx.database, &mock.addr, media_id)
        .await
        .unwrap()
        .expect("cache row");
    assert_eq!(row.media_type.as_deref(), Some("text/plain"));
    assert_eq!(row.upload_name.as_deref(), Some("a b.txt"));
    assert_eq!(row.media_length, Some(5));
    let object = ctx
        .objects
        .get(&store::content_key(row.sha256.as_deref().unwrap()))
        .await
        .unwrap()
        .expect("cached bytes");
    assert_eq!(object.as_ref(), b"hello");

    // Second read is served from the cache; the origin is not contacted.
    let response = serve_local_media(
        &ctx,
        &server,
        media_id,
        None,
        None,
        Duration::from_secs(5),
        true,
    )
    .await
    .unwrap();
    assert_eq!(response_body(response).await, b"hello");
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_media_forwards_accept_and_negotiates_the_cached_type() {
    let mock = spawn_media("download", 200, multipart("image/png", b"png", None)).await;
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let server: ruma::OwnedServerName = mock.addr.parse().unwrap();

    let response = serve_local_media(
        &ctx,
        &server,
        "aabbccddeeff0011223344",
        None,
        Some("image/png"),
        Duration::from_secs(5),
        true,
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(response.headers()[header::VARY], "Accept");
    assert!(
        mock.accepts.lock().unwrap()[0].starts_with("image/png"),
        "the client's Accept must lead the federation request"
    );

    // The octet relabel keeps bytes that are not one of the client's types.
    let response = serve_local_media(
        &ctx,
        &server,
        "aabbccddeeff0011223344",
        None,
        Some("application/octet-stream"),
        Duration::from_secs(5),
        true,
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );

    // A cached PNG cannot satisfy text/html, even after the refetch.
    let error = serve_local_media(
        &ctx,
        &server,
        "aabbccddeeff0011223344",
        None,
        Some("text/html"),
        Duration::from_secs(5),
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_ACCEPTABLE);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_media_maps_upstream_errors() {
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let media_id = "aabbccddeeff0011223344";

    for (status, expected) in [
        (404, StatusCode::NOT_FOUND),
        (502, StatusCode::BAD_GATEWAY),
        (504, StatusCode::GATEWAY_TIMEOUT),
        (403, StatusCode::FORBIDDEN),
        (500, StatusCode::BAD_GATEWAY),
    ] {
        let mock = spawn_media("download", status, Vec::new()).await;
        let server: ruma::OwnedServerName = mock.addr.parse().unwrap();
        let error = serve_local_media(&ctx, &server, media_id, None, None, Duration::ZERO, true)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, expected, "status {status}");
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_media_rejects_oversized_content() {
    let mock = spawn_media("download", 200, multipart("text/plain", b"hello", None)).await;
    let root = temp_root();
    let mut ctx = federation_ctx(root.clone()).await;
    ctx.config.media.max_upload_size = 3;
    let server: ruma::OwnedServerName = mock.addr.parse().unwrap();
    let error = serve_local_media(
        &ctx,
        &server,
        "aabbccddeeff0011223344",
        None,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_GATEWAY);
    assert_eq!(error.errcode(), ErrorCode::TooLarge);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_media_follows_a_location_part_without_caching_the_url() {
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let media_id = "aabbccddeeff0011223344";

    // The Location points at a second route on the same mock.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target = format!("http://127.0.0.1:{}/redirected", addr.port());
    let body = multipart("", b"redirected", Some(&target));
    let app = Router::new()
        .route(
            "/_matrix/federation/v1/media/download/{mediaId}",
            get({
                let body = body.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            [(header::CONTENT_TYPE, "multipart/mixed; boundary=B")],
                            AxumBody::from(body),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/redirected",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/plain")],
                    AxumBody::from("redirected"),
                )
                    .into_response()
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let server: ruma::OwnedServerName = format!("127.0.0.1:{}", addr.port()).parse().unwrap();
    let response = serve_local_media(&ctx, &server, media_id, None, None, Duration::ZERO, true)
        .await
        .unwrap();
    assert_eq!(response_body(response).await, b"redirected");
    let row = media_repo::get_cached_remote_media_row(&ctx.database, server.as_str(), media_id)
        .await
        .unwrap()
        .expect("cache row");
    assert_eq!(row.media_type.as_deref(), Some("text/plain"));

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_thumbnail_caches_content_metadata_and_the_thumbnail() {
    let payload = multipart("image/png", b"\x89PNGthumb", None);
    let mock = spawn_media("thumbnail", 200, payload).await;
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let server: ruma::OwnedServerName = mock.addr.parse().unwrap();
    let media_id = "aabbccddeeff0011223344";

    let response = serve_thumbnail(
        &ctx,
        &server,
        media_id,
        UInt::from(32u8),
        UInt::from(32u8),
        None,
        false,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .unwrap();
    assert_eq!(response_body(response).await, b"\x89PNGthumb");
    assert!(
        mock.accepts.lock().unwrap()[1].contains("image/png"),
        "thumbnails must negotiate an image type"
    );
    assert!(
        media_repo::get_cached_remote_media_row(&ctx.database, &mock.addr, media_id)
            .await
            .unwrap()
            .is_some()
    );
    let thumbs = media_repo::get_remote_media_thumbnails(&ctx.database, &mock.addr, media_id)
        .await
        .unwrap();
    assert_eq!(thumbs.len(), 1);
    assert_eq!(thumbs[0].thumbnail_type, "image/png");

    // The stored thumbnail serves the second request without a fetch.
    let hits = mock.hits.load(Ordering::SeqCst);
    let response = serve_thumbnail(
        &ctx,
        &server,
        media_id,
        UInt::from(32u8),
        UInt::from(32u8),
        None,
        false,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .unwrap();
    assert_eq!(response_body(response).await, b"\x89PNGthumb");
    assert_eq!(mock.hits.load(Ordering::SeqCst), hits);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn inbound_federation_serves_a_cached_remote_media_id() {
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let media_id = "aabbccddeeff0011223344";
    let image = {
        let mut bytes = Vec::new();
        image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(8, 8, image::Rgb([1, 2, 3])))
            .write_to(
                &mut std::io::Cursor::new(&mut bytes),
                image::ImageFormat::Png,
            )
            .unwrap();
        bytes
    };
    let sha = sha256_hex(&image);
    let key = store::content_key(&sha);
    ctx.objects.put(&key, &image).await.unwrap();
    media_repo::store_cached_remote_media(
        &ctx.database,
        "other.example.org",
        media_id,
        "image/png",
        i32::try_from(image.len()).unwrap(),
        now_ms(),
        None,
        &key,
        Some(&sha),
        true,
    )
    .await
    .unwrap();

    let part = crate::federation_media::download_part(&ctx, media_id, None)
        .await
        .unwrap();
    assert_eq!(part.bytes.as_ref(), image.as_slice());
    assert_eq!(part.content_type, "image/png");
    assert_eq!(
        crate::federation_media::thumbnail_part(
            &ctx,
            media_id,
            Some("8"),
            Some("8"),
            None,
            false,
            None
        )
        .await
        .unwrap()
        .content_type,
        "image/png"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn cached_remote_media_still_honours_the_authenticated_gate() {
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let media_id = "aabbccddeeff0011223344";
    let sha = sha256_hex(b"cached");
    let key = store::content_key(&sha);
    ctx.objects.put(&key, b"cached").await.unwrap();
    media_repo::store_cached_remote_media(
        &ctx.database,
        "other.example.org",
        media_id,
        "text/plain",
        6,
        now_ms(),
        None,
        &key,
        Some(&sha),
        true,
    )
    .await
    .unwrap();
    let server: ruma::OwnedServerName = "other.example.org".try_into().unwrap();

    // Legacy endpoint: the authenticated row is invisible.
    let error = serve_local_media(&ctx, &server, media_id, None, None, Duration::ZERO, false)
        .await
        .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);

    // Authenticated endpoint: it is served from cache.
    let response = serve_local_media(&ctx, &server, media_id, None, None, Duration::ZERO, true)
        .await
        .unwrap();
    assert_eq!(response_body(response).await, b"cached");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn verify_can_upload_enforces_the_create_content_gates() {
    let ctx = test_ctx(temp_root()).await;
    let txn = ctx.database.begin().await.unwrap();

    // Unknown.
    let error = verify_can_upload(&ctx, &txn, "missingid0000000000000", &session())
        .await
        .expect_err("unknown");
    assert_eq!(error.errcode(), ErrorCode::NotFound);

    // Another user's pending id is not ours to fill. The inserts ride the
    // test's own transaction: the pool is one connection and the open
    // transaction already owns it.
    media_repo::store_local_media_id(
        &txn,
        "bobsidid00000000000000",
        now_ms(),
        "@bob:example.org",
        true,
    )
    .await
    .unwrap();
    let error = verify_can_upload(&ctx, &txn, "bobsidid00000000000000", &session())
        .await
        .expect_err("not creator");
    assert_eq!(error.errcode(), ErrorCode::Forbidden);

    // Expired pending id.
    let expired = now_ms() - duration_ms(ctx.config.media.unused_expiration_time) - 1;
    media_repo::store_local_media_id(
        &txn,
        "expiredid0000000000000",
        expired,
        "@alice:example.org",
        true,
    )
    .await
    .unwrap();
    let error = verify_can_upload(&ctx, &txn, "expiredid0000000000000", &session())
        .await
        .expect_err("expired");
    assert_eq!(error.errcode(), ErrorCode::NotFound);
}

fn request(uri: &str) -> HttpRequest<Bytes> {
    HttpRequest::builder()
        .method("GET")
        .uri(uri)
        .body(Bytes::new())
        .unwrap()
}

#[tokio::test]
async fn legacy_allow_remote_false_skips_federation_and_default_true_fetches() {
    let mock = spawn_media("download", 200, multipart("text/plain", b"hello", None)).await;
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let media_id = "aabbccddeeff0011223344";

    for (uri, is_thumbnail) in [
        (
            format!(
                "/_matrix/media/v3/download/{}/{media_id}?allow_remote=false",
                mock.addr
            ),
            false,
        ),
        (
            format!(
                "/_matrix/media/v3/thumbnail/{}/{media_id}?width=8&height=8&allow_remote=false",
                mock.addr
            ),
            true,
        ),
    ] {
        let error = if is_thumbnail {
            get_content_thumbnail(&ctx, request(&uri))
                .await
                .unwrap_err()
        } else {
            get_content(&ctx, request(&uri)).await.unwrap_err()
        };
        assert_eq!(error.errcode(), ErrorCode::NotFound, "{uri}");
        assert_eq!(mock.hits.load(Ordering::SeqCst), 0, "{uri}");
    }

    // An absent parameter keeps the default (`true`) and federates.
    let response = get_content(
        &ctx,
        request(&format!(
            "/_matrix/media/v3/download/{}/{media_id}",
            mock.addr
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_body(response).await, b"hello");
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn allow_remote_false_still_serves_local_media() {
    let root = temp_root();
    let mut ctx = test_ctx(root.clone()).await;
    ctx.config.media.enable_authenticated_media = false;
    let media_id = store_content(&ctx, &session(), None, Some("text/plain"), None, b"hi")
        .await
        .unwrap();
    let server = ctx.config.server_name.clone();

    let response = get_content(
        &ctx,
        request(&format!(
            "/_matrix/media/v3/download/{server}/{media_id}?allow_remote=false"
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_body(response).await, b"hi");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn inline_safe_covers_browser_viewable_types() {
    for allowed in [
        "image/png",
        "image/svg+xml",
        "text/plain",
        "text/plain; charset=utf-8",
        "application/pdf",
        "audio/mpeg",
        "video/mp4",
        "IMAGE/PNG",
    ] {
        assert!(inline_safe(allowed), "{allowed}");
    }
    for denied in [
        "application/octet-stream",
        "application/zip",
        "application/json",
        "application/pdfx",
    ] {
        assert!(!inline_safe(denied), "{denied}");
    }
}

#[tokio::test]
async fn downloads_inline_only_viewable_types_and_always_name_the_file() {
    let root = temp_root();
    let mut ctx = test_ctx(root.clone()).await;
    ctx.config.media.enable_authenticated_media = false;
    let server = ctx.config.server_name.clone();

    for (content_type, expected) in [
        ("text/plain", "inline"),
        ("application/pdf", "inline"),
        ("application/zip", "attachment"),
    ] {
        let media_id = store_content(&ctx, &session(), None, Some(content_type), None, b"body")
            .await
            .unwrap();
        let response = serve_local_media(
            &ctx,
            &server,
            &media_id,
            Some("file.bin"),
            None,
            Duration::ZERO,
            false,
        )
        .await
        .unwrap();
        let disposition = response.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            disposition.starts_with(expected),
            "{content_type}: {disposition}"
        );
        assert!(
            disposition.contains("file.bin"),
            "{content_type}: {disposition}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn local_downloads_negotiate_accept_against_the_one_representation() {
    let root = temp_root();
    let ctx = test_ctx(root.clone()).await;
    let server = ctx.config.server_name.clone();
    let media_id = store_content(&ctx, &session(), None, Some("image/png"), None, b"png")
        .await
        .unwrap();

    // The stored type, a class wildcard, and raw octets are all acceptable;
    // octets are relabelled and switched to an attachment.
    for (accept, expected_type, expected_disposition) in [
        (None, "image/png", "inline"),
        (Some("image/*"), "image/png", "inline"),
        (
            Some("application/octet-stream"),
            "application/octet-stream",
            "attachment",
        ),
        (Some("*/*"), "image/png", "inline"),
    ] {
        let response = serve_local_media(
            &ctx,
            &server,
            &media_id,
            Some("a.png"),
            accept,
            Duration::ZERO,
            true,
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{accept:?}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE].to_str().unwrap(),
            expected_type,
            "{accept:?}"
        );
        assert!(
            response.headers()[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .starts_with(expected_disposition),
            "{accept:?}"
        );
        assert_eq!(response.headers()[header::VARY].to_str().unwrap(), "Accept");
    }

    // Nothing the client accepts can represent the bytes.
    for accept in ["text/*", "image/jpeg", "*/*;q=0"] {
        let error = serve_local_media(
            &ctx,
            &server,
            &media_id,
            Some("a.png"),
            Some(accept),
            Duration::ZERO,
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_ACCEPTABLE, "{accept}");
        assert_eq!(error.errcode(), ErrorCode::Unknown, "{accept}");
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn download_handlers_forward_the_accept_header() {
    let root = temp_root();
    let mut ctx = test_ctx(root.clone()).await;
    ctx.config.media.enable_authenticated_media = false;
    let media_id = store_content(&ctx, &session(), None, Some("image/png"), None, b"png")
        .await
        .unwrap();
    let server = ctx.config.server_name.clone();
    let uri = format!("/_matrix/media/v3/download/{server}/{media_id}");

    let mut rejected = request(&uri);
    rejected
        .headers_mut()
        .insert(header::ACCEPT, header::HeaderValue::from_static("text/*"));
    let error = get_content(&ctx, rejected).await.unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_ACCEPTABLE);

    let mut octets = request(&uri);
    octets.headers_mut().insert(
        header::ACCEPT,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    let response = get_content(&ctx, octets).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE].to_str().unwrap(),
        "application/octet-stream"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn local_thumbnails_negotiate_accept_against_the_stored_type() {
    let root = temp_root();
    let mut ctx = test_ctx(root.clone()).await;
    ctx.config.media.enable_authenticated_media = false;
    let server = ctx.config.server_name.clone();

    let mut png = Vec::new();
    image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(16, 16, image::Rgb([1, 2, 3])))
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let media_id = store_content(&ctx, &session(), None, Some("image/png"), None, &png)
        .await
        .unwrap();
    let uri = format!("/_matrix/media/v3/thumbnail/{server}/{media_id}?width=8&height=8");

    // The stored type and image class wildcards are acceptable.
    for accept in ["image/png", "image/*", "*/*"] {
        let mut request = request(&uri);
        request.headers_mut().insert(
            header::ACCEPT,
            header::HeaderValue::try_from(accept).unwrap(),
        );
        let response = get_content_thumbnail(&ctx, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{accept}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE].to_str().unwrap(),
            "image/png",
            "{accept}"
        );
        assert_eq!(
            response.headers()[header::VARY].to_str().unwrap(),
            "Accept",
            "{accept}"
        );
    }

    // Thumbnails are not relabelled as octet-stream and are not transcoded:
    // anything else is a 406.
    for accept in ["text/*", "image/jpeg", "application/octet-stream"] {
        let mut request = request(&uri);
        request.headers_mut().insert(
            header::ACCEPT,
            header::HeaderValue::try_from(accept).unwrap(),
        );
        let error = get_content_thumbnail(&ctx, request).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_ACCEPTABLE, "{accept}");
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn thumbnails_are_always_inline_and_named() {
    let root = temp_root();
    let mut ctx = test_ctx(root.clone()).await;
    ctx.config.media.enable_authenticated_media = false;
    let server = ctx.config.server_name.clone();

    let mut png = Vec::new();
    image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(16, 16, image::Rgb([1, 2, 3])))
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let media_id = store_content(&ctx, &session(), None, Some("image/png"), None, &png)
        .await
        .unwrap();

    let response = serve_thumbnail(
        &ctx,
        &server,
        &media_id,
        UInt::from(8u8),
        UInt::from(8u8),
        None,
        false,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .unwrap();
    let disposition = response.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap();
    assert!(disposition.starts_with("inline"), "{disposition}");
    assert!(
        disposition.contains(&format!("{media_id}.png")),
        "{disposition}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn thumbnail_zero_dimensions_are_invalid_param() {
    let root = temp_root();
    let mut ctx = test_ctx(root.clone()).await;
    ctx.config.media.enable_authenticated_media = false;
    let local = ctx.config.server_name.clone();
    let remote: ruma::OwnedServerName = "other.example.org".try_into().unwrap();

    // Both arms answer before any media is looked up.
    for server in [&local, &remote] {
        for (width, height) in [(0u8, 8u8), (8u8, 0u8)] {
            let error = serve_thumbnail(
                &ctx,
                server,
                "missingid0000000000000",
                UInt::from(width),
                UInt::from(height),
                None,
                false,
                None,
                Duration::ZERO,
                true,
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.0.status_code,
                StatusCode::BAD_REQUEST,
                "{server} {width}x{height}"
            );
            assert_eq!(error.errcode(), ErrorCode::InvalidParam);
        }
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn upload_filename_is_capped_at_255_bytes() {
    let root = temp_root();
    let ctx = test_ctx(root.clone()).await;
    // 400 bytes of `é` plus ASCII: the cap must stop on a char boundary.
    let name = format!("{}tail", "é".repeat(200));

    let media_id = store_content(
        &ctx,
        &session(),
        None,
        Some("text/plain"),
        Some(&name),
        b"hi",
    )
    .await
    .unwrap();
    let row = media_repo::get_local_media(&ctx.database, &media_id)
        .await
        .unwrap()
        .expect("row");
    let stored = row.upload_name.expect("upload name");
    assert_eq!(stored.len(), 254, "{stored}");
    assert!(name.starts_with(&stored));

    // Exactly 255 bytes survives untouched.
    let exact = "a".repeat(255);
    let media_id = store_content(
        &ctx,
        &session(),
        None,
        Some("text/plain"),
        Some(&exact),
        b"hi",
    )
    .await
    .unwrap();
    let row = media_repo::get_local_media(&ctx.database, &media_id)
        .await
        .unwrap()
        .expect("row");
    assert_eq!(row.upload_name.as_deref(), Some(exact.as_str()));

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn allow_redirect_is_a_307_to_the_same_download_with_redirect_off() {
    let mock = spawn_media("download", 200, multipart("text/plain", b"hello", None)).await;
    let root = temp_root();
    let ctx = federation_ctx(root.clone()).await;
    let media_id = "aabbccddeeff0011223344";
    let path = format!("/_matrix/media/v3/download/{}/{media_id}", mock.addr);

    let response = get_content(
        &ctx,
        request(&format!("{path}?timeout_ms=1000&allow_redirect=true")),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = response.headers()[header::LOCATION].to_str().unwrap();
    assert_eq!(
        location,
        format!("{path}?timeout_ms=1000&allow_redirect=false")
    );
    // The redirect is answered before the bytes (and the federation fetch).
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // One hop to the returned Location serves the media.
    let location = location.to_owned();
    let response = get_content(&ctx, request(&location)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_body(response).await, b"hello");
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

    // Thumbnails ignore `allow_redirect` and answer with the bytes.
    let response = get_content_thumbnail(
        &ctx,
        request(&format!(
            "/_matrix/media/v3/thumbnail/{}/{media_id}?width=8&height=8&allow_redirect=true",
            mock.addr
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_body(response).await, b"hello");
    assert_eq!(mock.hits.load(Ordering::SeqCst), 2);

    let _ = std::fs::remove_dir_all(&root);
}

fn oversized_png() -> Vec<u8> {
    let height = 36_700_160u32 / 6000 + 1;
    let source = image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
        6000,
        height,
        image::Rgb([1, 2, 3]),
    ));
    let mut bytes = Vec::new();
    source
        .write_to(
            &mut std::io::Cursor::new(&mut bytes),
            image::ImageFormat::Png,
        )
        .unwrap();
    bytes
}

async fn thumbnail_error(ctx: &Ctx, media_id: &str) -> ApiError {
    serve_thumbnail(
        ctx,
        &ctx.config.server_name.clone(),
        media_id,
        UInt::from(8u8),
        UInt::from(8u8),
        None,
        false,
        None,
        Duration::ZERO,
        true,
    )
    .await
    .unwrap_err()
}

#[tokio::test]
async fn thumbnail_failures_map_missing_undecodable_and_oversized() {
    let root = temp_root();
    let mut ctx = test_ctx(root.clone()).await;
    ctx.config.media.enable_authenticated_media = false;

    let error = thumbnail_error(&ctx, "missingid0000000000000").await;
    assert_eq!(error.errcode(), ErrorCode::NotFound);

    let text_id = store_content(
        &ctx,
        &session(),
        None,
        Some("text/plain"),
        None,
        b"not an image",
    )
    .await
    .unwrap();
    let error = thumbnail_error(&ctx, &text_id).await;
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    assert_eq!(error.errcode(), ErrorCode::Unknown);
    assert_eq!(
        error.to_string(),
        "[400 / M_UNKNOWN] Cannot generate thumbnails for this file"
    );

    let image = oversized_png();
    let big_id = store_content(&ctx, &session(), None, Some("image/png"), None, &image)
        .await
        .unwrap();
    let error = thumbnail_error(&ctx, &big_id).await;
    assert_eq!(error.0.status_code, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(error.errcode(), ErrorCode::TooLarge);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn federation_thumbnail_failures_use_413_local_and_502_remote() {
    let root = temp_root();
    let ctx = test_ctx(root.clone()).await;
    let image = oversized_png();

    let big_local = store_content(&ctx, &session(), None, Some("image/png"), None, &image)
        .await
        .unwrap();
    let error = crate::federation_media::thumbnail_part(
        &ctx,
        &big_local,
        Some("8"),
        Some("8"),
        None,
        false,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(error.errcode(), ErrorCode::TooLarge);

    let text_local = store_content(&ctx, &session(), None, Some("text/plain"), None, b"nope")
        .await
        .unwrap();
    let error = crate::federation_media::thumbnail_part(
        &ctx,
        &text_local,
        Some("8"),
        Some("8"),
        None,
        false,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.errcode(), ErrorCode::Unknown);
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);

    // A cached remote source by id: overflow becomes 502, undecodable 400.
    let media_id = "aabbccddeeff0011223344";
    let sha = sha256_hex(&image);
    let key = store::content_key(&sha);
    ctx.objects.put(&key, &image).await.unwrap();
    media_repo::store_cached_remote_media(
        &ctx.database,
        "other.example.org",
        media_id,
        "image/png",
        i32::try_from(image.len()).unwrap(),
        now_ms(),
        None,
        &key,
        Some(&sha),
        false,
    )
    .await
    .unwrap();
    let error = crate::federation_media::thumbnail_part(
        &ctx,
        media_id,
        Some("8"),
        Some("8"),
        None,
        false,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_GATEWAY);
    assert_eq!(error.errcode(), ErrorCode::TooLarge);

    let _ = std::fs::remove_dir_all(&root);
}
