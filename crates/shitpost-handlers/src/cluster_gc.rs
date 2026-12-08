//! Placement GC for abandoned rooms and media.
//!
//! Contract: `docs/design/clustering.md` and
//! `docs/design/adr-directory-primitives.md`. Only the owning region deletes;
//! fenced CAS makes a concurrent move win.

use std::sync::Arc;
use std::time::Duration;

use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use crate::Ctx;

const INTERVAL: Duration = Duration::from_secs(60 * 60);

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn aged(updated_at: i64, now: i64, retention_ms: i64) -> bool {
    updated_at == 0 || now.saturating_sub(updated_at) >= retention_ms
}

/// One pass. Returns `(rooms, media)` deleted.
pub async fn gc_once(ctx: &Ctx) -> Result<(usize, usize)> {
    let Some(cluster) = &ctx.cluster else {
        return Ok((0, 0));
    };
    let now = now_ms();
    let retention_ms =
        i64::try_from(cluster.config().room_gc_retention.as_millis()).unwrap_or(i64::MAX);
    let self_region = cluster.self_region();
    let mut rooms = 0;
    let mut users = 0;
    let mut media = 0;

    for (room_id, placement) in cluster
        .room_placements()
        .await
        .map_err(|error| ApiError::internal_error(format!("gc room scan: {error}")))?
    {
        if placement.region != self_region
            || placement.state != shitpost_cluster::PlacementState::Settled
            || !aged(placement.updated_at, now, retention_ms)
        {
            continue;
        }
        if cluster
            .has_alias_for_room(&room_id)
            .await
            .map_err(|error| ApiError::internal_error(format!("gc alias: {error}")))?
            || !repo::rooms::get_aliases_for_room(&ctx.database, &room_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?
                .is_empty()
        {
            continue;
        }
        let exists = repo::rooms::get_room(&ctx.database, &room_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
            .is_some();
        if exists {
            let members = repo::rooms::get_local_users_in_room(&ctx.database, &room_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
            if !members.is_empty() {
                continue;
            }
        }
        if cluster
            .delete_room_placement(&room_id, placement.fence)
            .await
            .map_err(|error| ApiError::internal_error(format!("gc room: {error}")))?
        {
            rooms += 1;
        }
    }

    let _ = repo::federation::delete_before(&ctx.database, now - 7 * 24 * 3600 * 1000).await;
    for (user_id, target, fence, previous_updated_ts) in
        repo::user_migration::draining_before(&ctx.database, now - 3_600_000)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
    {
        let Some(placement) = cluster
            .directory()
            .get_user(&user_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
        else {
            repo::user_migration::delete(&ctx.database, &user_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
            continue;
        };
        if placement.region != target
            || placement.fence < fence
            || !matches!(
                placement.state,
                shitpost_cluster::PlacementState::Draining
                    | shitpost_cluster::PlacementState::Settled
            )
        {
            continue;
        }
        // Stop accepting new queue rows first. Requests already in flight are
        // drained below before any source rows disappear.
        let fence = if placement.state == shitpost_cluster::PlacementState::Draining {
            let Ok(updated) = cluster
                .update_user(
                    &user_id,
                    placement.fence,
                    &target,
                    shitpost_cluster::PlacementState::Settled,
                )
                .await
            else {
                continue;
            };
            if updated.fence != placement.fence + 1 {
                continue;
            }
            if let Err(error) =
                repo::user_migration::set_fence(&ctx.database, &user_id, updated.fence).await
            {
                tracing::warn!(%error, %user_id, "gc user fence");
                continue;
            }
            // Keep the aging clock from being reset by the fence write, so a
            // failed pass can retry on the next interval.
            if let Err(error) =
                repo::user_migration::set_updated_ts(&ctx.database, &user_id, previous_updated_ts)
                    .await
            {
                tracing::warn!(%error, %user_id, "gc user timestamp");
                continue;
            }
            updated.fence
        } else {
            placement.fence
        };
        match repo::user_migration::claim_gc(&ctx.database, &user_id, &target, fence).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                tracing::warn!(%error, %user_id, "gc user claim");
                continue;
            }
        }
        let mut tokens = repo::auth::user_access_tokens(&ctx.database, &user_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        tokens.extend(
            repo::auth::user_refresh_tokens(&ctx.database, &user_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?,
        );
        let mut token_error = None;
        for token in tokens {
            if let Err(error) = cluster
                .directory()
                .set_token_region(&shitpost_cluster::token::hash(&token), &target)
                .await
            {
                token_error = Some(error);
                break;
            }
        }
        if let Some(error) = token_error {
            tracing::warn!(%error, %user_id, "gc user token index");
            let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
            continue;
        }
        let mut head = match repo::user_migration::queue_head(&ctx.database, &user_id).await {
            Ok(head) => head.unwrap_or(0),
            Err(error) => {
                tracing::warn!(%error, %user_id, "gc user queue head");
                let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
                continue;
            }
        };
        let mut replay_failed = false;
        loop {
            if let Err(error) = crate::internal::call_replay(ctx, &target, &user_id, fence).await {
                tracing::warn!(%error, %user_id, "gc user replay");
                replay_failed = true;
                break;
            }
            let next = match repo::user_migration::queue_head(&ctx.database, &user_id).await {
                Ok(next) => next.unwrap_or(0),
                Err(error) => {
                    tracing::warn!(%error, %user_id, "gc user queue head");
                    replay_failed = true;
                    break;
                }
            };
            if next <= head {
                head = next;
                break;
            }
            head = next;
        }
        // A failed replay or a queue row that landed after the last replay
        // keeps the source rows (and their ack) for the next pass.
        if replay_failed {
            let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
            continue;
        }
        match repo::user_migration::queue_len(&ctx.database, &user_id).await {
            Ok(0) => {}
            Ok(_) => {
                let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
                continue;
            }
            Err(error) => {
                tracing::warn!(%error, %user_id, "gc user queue len");
                let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
                continue;
            }
        }
        if let Err(error) = crate::user_migration_copy::delete_rows(ctx, &user_id).await {
            tracing::warn!(%error, %user_id, "gc user rows");
            let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
            continue;
        }
        if let Err(error) =
            repo::user_migration::ack_queue_through(&ctx.database, &user_id, head).await
        {
            tracing::warn!(%error, %user_id, "gc user queue ack");
            let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
            continue;
        }
        if let Err(error) = repo::user_migration::delete(&ctx.database, &user_id).await {
            let _ = repo::user_migration::restore_gc(&ctx.database, &user_id).await;
            return Err(ApiError::internal_error(error.to_string()));
        }
        users += 1;
    }

    for (media_id, placement) in cluster
        .media_placements()
        .await
        .map_err(|error| ApiError::internal_error(format!("gc media scan: {error}")))?
    {
        if placement.region != self_region
            || placement.state != shitpost_cluster::PlacementState::Settled
            || !aged(placement.updated_at, now, retention_ms)
        {
            continue;
        }
        let row = repo::media::get_local_media_row(&ctx.database, &media_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let Some(row) = row else {
            if cluster
                .delete_media(&media_id, placement.fence)
                .await
                .map_err(|error| ApiError::internal_error(format!("gc media: {error}")))?
            {
                media += 1;
            }
            continue;
        };
        if let Some(user_id) = row.user_id.as_deref() {
            match cluster.directory().get_user(user_id).await {
                Ok(Some(home)) if home.region == self_region => continue,
                Ok(None) | Err(_) => continue,
                Ok(Some(_)) => {}
            }
        }
        if cluster
            .delete_media(&media_id, placement.fence)
            .await
            .map_err(|error| ApiError::internal_error(format!("gc media: {error}")))?
        {
            media += 1;
        }
    }
    let _ = users;
    Ok((rooms, media))
}

pub fn spawn(ctx: Arc<Ctx>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match gc_once(&ctx).await {
                Ok((0, 0)) => {}
                Ok((rooms, media)) => tracing::debug!(rooms, media, "placement GC"),
                Err(error) => tracing::warn!(%error, "placement GC failed"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU16, Ordering};

    use super::*;
    use shitpost_cluster::{MemoryDirectory, PlacementState};
    use shitpost_core::Config;
    use shitpost_core::cluster::{ClusterConfig, SignerConfig, SignerKind};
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

    async fn ctx() -> Ctx {
        ctx_with_mock().await.0
    }

    async fn ctx_with_mock() -> (Ctx, Arc<AtomicU16>) {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let database = Database::connect(options).await.unwrap();
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2000_user_migration.sql"),
            include_str!("../../shitpost-data/src/migrations/1200_media.sql"),
        ] {
            for statement in split_sql(file) {
                database.execute_unprepared(&statement).await.unwrap();
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status = Arc::new(AtomicU16::new(200));
        let reply_status = status.clone();
        tokio::spawn(async move {
            let app = axum::Router::new().fallback(move || {
                let status = reply_status.clone();
                async move {
                    let code = http::StatusCode::from_u16(status.load(Ordering::SeqCst)).unwrap();
                    (code, axum::Json(serde_json::json!({"replayed": 0})))
                }
            });
            axum::serve(listener, app).await.unwrap();
        });
        let cluster = ClusterConfig {
            region: Some("a".into()),
            node_id: Some("n1".into()),
            region_urls: [
                ("a".into(), "http://a.invalid".into()),
                ("b".into(), format!("http://{addr}")),
            ]
            .into(),
            room_gc_retention: std::time::Duration::ZERO,
            ..Default::default()
        };
        let config = Config {
            public_base_url: None,
            cluster: cluster.clone(),
            ldap: Default::default(),
            idp: Default::default(),
            threepid: Default::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: Default::default(),
            registration: shitpost_core::config::RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(86400),
            },
            turn: Box::default(),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: std::time::Duration::from_secs(120),
                presence_timeout: std::time::Duration::from_secs(60),
            },

            ..Default::default()
        };
        let dir = Arc::new(MemoryDirectory::default());
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let path = std::env::temp_dir().join(format!(
            "gc-key-{}-{}.pem",
            std::process::id(),
            shitpost_data::repo::auth::now_ms()
        ));
        std::fs::write(
            &path,
            key.to_pkcs8_pem(Default::default()).unwrap().as_bytes(),
        )
        .unwrap();
        let signer = shitpost_cluster::signer::build_signer(
            &SignerConfig {
                kind: Some(SignerKind::File),
                file: Some(path),
                key_id: "1".into(),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        (
            Ctx {
                objects: std::sync::Arc::new(crate::media::store::LocalStore::new(
                    config.media.media_store_path.clone(),
                )),
                config: Box::new(config),
                database,
                temp: shitpost_ephemeral::Temp::connect(None).await.unwrap(),
                notify: shitpost_ephemeral::Notify::connect(None).await.unwrap(),
                cache: shitpost_ephemeral::Cache::connect(None).await.unwrap(),
                http: reqwest::Client::new(),
                internal: reqwest::Client::new(),
                cluster: Some(shitpost_cluster::Cluster::from_directory(cluster, dir)),
                signer: Some(signer),
            },
            status,
        )
    }

    #[tokio::test]
    async fn gc_deletes_orphan_rows_and_keeps_referenced_ones() {
        let ctx = ctx().await;
        let cluster = ctx.cluster.as_ref().unwrap();
        cluster
            .directory()
            .create_room("!gone:x", "a")
            .await
            .unwrap();
        cluster
            .directory()
            .create_room("!aliased:x", "a")
            .await
            .unwrap();
        cluster
            .directory()
            .create_alias("#a:x", "!aliased:x")
            .await
            .unwrap();
        cluster
            .directory()
            .create_room("!sqlalias:x", "a")
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO room_aliases (room_alias, room_id, creator) \
                 VALUES ('#sql:x', '!sqlalias:x', '@a:x')",
            )
            .await
            .unwrap();
        cluster
            .directory()
            .create_room("!moving:x", "a")
            .await
            .unwrap();
        cluster
            .directory()
            .update_placement(
                shitpost_cluster::PlacementKind::Room,
                "!moving:x",
                1,
                "b",
                shitpost_cluster::PlacementState::Moving,
            )
            .await
            .unwrap();
        cluster.directory().create_media("m1", "a").await.unwrap();

        assert_eq!(gc_once(&ctx).await.unwrap(), (1, 1));
        assert!(
            cluster
                .directory()
                .get_room("!gone:x")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cluster
                .directory()
                .get_room("!aliased:x")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cluster
                .directory()
                .get_room("!moving:x")
                .await
                .unwrap()
                .is_some()
        );
        assert!(cluster.directory().get_media("m1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn gc_user_keeps_rows_and_queue_when_replay_fails() {
        let (ctx, status) = ctx_with_mock().await;
        let cluster = ctx.cluster.as_ref().unwrap();
        let created = cluster
            .directory()
            .create_user("@bob:example.org", "a")
            .await
            .unwrap();
        cluster
            .update_user(
                "@bob:example.org",
                created.fence,
                "b",
                PlacementState::Draining,
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO users (name, creation_ts) VALUES ('@bob:example.org', 1)",
            )
            .await
            .unwrap();
        repo::user_migration::begin(
            &ctx.database,
            "move-1",
            "@bob:example.org",
            "a",
            "b",
            created.fence + 1,
        )
        .await
        .unwrap();
        repo::user_migration::set_state(
            &ctx.database,
            "@bob:example.org",
            "draining",
            created.fence + 1,
            None,
        )
        .await
        .unwrap();
        ctx.database
            .execute_unprepared("UPDATE user_migration SET updated_ts = 1")
            .await
            .unwrap();
        repo::user_migration::enqueue(
            &ctx.database,
            "@bob:example.org",
            "r1",
            "PUT",
            "/x",
            "",
            200,
            "Bearer t",
        )
        .await
        .unwrap();

        status.store(500, Ordering::SeqCst);
        assert_eq!(gc_once(&ctx).await.unwrap(), (0, 0));
        assert!(
            repo::user_migration::get(&ctx.database, "@bob:example.org")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            repo::user_migration::queue_len(&ctx.database, "@bob:example.org")
                .await
                .unwrap(),
            1
        );
        assert!(
            repo::accounts::get_user_by_id(&ctx.database, "@bob:example.org")
                .await
                .unwrap()
                .is_some()
        );

        status.store(200, Ordering::SeqCst);
        // The real target acks the source queue as it replays; the mock only
        // returns 200, so clear the applied row here.
        repo::user_migration::clear_queue(&ctx.database, "@bob:example.org")
            .await
            .unwrap();
        gc_once(&ctx).await.unwrap();
        assert!(
            repo::user_migration::get(&ctx.database, "@bob:example.org")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            repo::user_migration::queue_len(&ctx.database, "@bob:example.org")
                .await
                .unwrap(),
            0
        );
        assert!(
            repo::accounts::get_user_by_id(&ctx.database, "@bob:example.org")
                .await
                .unwrap()
                .is_none()
        );
    }
}
