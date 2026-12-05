//! Unit tests for the `media` service group (Synapse parity cases).

use super::*;
use std::path::PathBuf;

use ruma::api::error::ErrorCode;
use shitpost_core::Config;
use shitpost_core::config::{
    EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, ThumbnailMethod,
    TurnConfig,
};
use shitpost_data::DatabaseConnection;
use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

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
            registration_shared_secret: None,
            registration_token_validity: Duration::from_secs(24 * 60 * 60),
        },
        turn: TurnConfig::default(),
        ephemeral: EphemeralConfig {
            typing_timeout: Duration::from_secs(2 * 60),
            presence_timeout: Duration::from_secs(60),
        },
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
        Duration::ZERO,
        true,
    )
    .await
    .expect_err("quarantined");
    assert_eq!(error.errcode(), ErrorCode::NotFound);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_media_is_the_network_seam() {
    let root = temp_root();
    let ctx = test_ctx(root.clone()).await;
    let error = serve_local_media(
        &ctx,
        "other.example.org".try_into().unwrap(),
        "aabbccddeeff0011223344",
        None,
        Duration::ZERO,
        true,
    )
    .await
    .expect_err("remote");
    assert_eq!(error.errcode(), ErrorCode::NotFound);
    assert!(error.to_string().contains("Remote media is not supported"));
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
