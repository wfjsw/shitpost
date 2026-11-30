//! Media background loops (Synapse `url_previewer._expire_url_cache_data` and
//! `media_repository._apply_media_retention_rules`).
//!
//! `docs/design/RESOLVED.md` "background-workers": there is no 17th binary and
//! no in-process timer map — these are thin loops in the media binary, each
//! pass a durable SQL scan plus a `worker_locks` advisory lease. The lease
//! only schedules: the deletes underneath are idempotent, so a stolen lease
//! costs a second sweep, never a double-delete effect. A crash mid-pass leaves
//! at most a half-deleted file set that the next pass finishes.
//!
//! Placement (`RESOLVED.md`): `handlers/src/media/background.rs`, started from
//! the media binary's `main()` alongside `ServiceState` init — see
//! `operations/client-server/media/src/main.rs`.

use std::time::Duration;

use shitpost_core::Config;
use shitpost_data::DatabaseConnection;
use shitpost_data::repo::{auth::now_ms, media as media_repo, streams};
use shitpost_data::sea_orm::TransactionTrait;

use super::{random_media_id, storage};

/// Synapse `UrlPreviewer`'s `looping_call(..., Duration(seconds=10))`.
const URL_CACHE_EXPIRY_PERIOD: Duration = Duration::from_secs(10);
/// Synapse `MEDIA_RETENTION_CHECK_PERIOD = Duration(hours=1)`.
const MEDIA_RETENTION_PERIOD: Duration = Duration::from_secs(60 * 60);
/// Synapse `IMAGE_CACHE_EXPIRY_MS = 2 * ONE_DAY`: preview images outlive the
/// preview itself by two days ("may be cached for a bit on the client").
const IMAGE_CACHE_EXPIRY_MS: i64 = 2 * 24 * 60 * 60 * 1000;

/// The advisory lock names. One lease per loop, key = the loop.
const URL_CACHE_LOCK: &str = "media_url_cache_expiry";
const RETENTION_LOCK: &str = "media_retention";
const LOCK_NAME: &str = "media_background";

/// Start both loops on the current tokio runtime. Returns the join handles so
/// `main()` can keep them alive (and so a future shutdown path can abort them).
///
/// Both loops run regardless of configuration: the url-cache expiry is a
/// no-op on an empty table (and cleans up rows from a previous
/// `url_preview_enabled = true` era), while the retention pass only does work
/// when a lifetime is configured.
pub fn start(config: Config, database: DatabaseConnection) -> Vec<tokio::task::JoinHandle<()>> {
    vec![
        tokio::spawn(url_cache_expiry_loop(config.clone(), database.clone())),
        tokio::spawn(media_retention_loop(config, database)),
    ]
}

async fn url_cache_expiry_loop(config: Config, database: DatabaseConnection) {
    loop {
        match lease(&database, URL_CACHE_LOCK).await {
            Ok(Some(token)) => {
                if let Err(error) = expire_url_cache(&config, &database).await {
                    tracing::warn!(%error, "media url_cache expiry pass failed");
                }
                release(&database, URL_CACHE_LOCK, &token).await;
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "media url_cache expiry lease failed"),
        }
        tokio::time::sleep(URL_CACHE_EXPIRY_PERIOD).await;
    }
}

async fn media_retention_loop(config: Config, database: DatabaseConnection) {
    loop {
        match lease(&database, RETENTION_LOCK).await {
            Ok(Some(token)) => {
                if let Err(error) = apply_media_retention_rules(&config, &database).await {
                    tracing::warn!(%error, "media retention pass failed");
                }
                release(&database, RETENTION_LOCK, &token).await;
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "media retention lease failed"),
        }
        tokio::time::sleep(MEDIA_RETENTION_PERIOD).await;
    }
}

/// Acquire the advisory `worker_locks` lease for one pass. `Ok(None)` means
/// another process holds it and this cycle is skipped — the lease is
/// scheduling only; the deletes underneath are idempotent.
async fn lease(
    database: &DatabaseConnection,
    lock_key: &str,
) -> Result<Option<String>, shitpost_data::sea_orm::DbErr> {
    let token = random_media_id();
    let txn = database.begin().await?;
    let acquired = streams::worker_locks::try_acquire_lock(
        &txn,
        LOCK_NAME,
        lock_key,
        "media",
        &token,
        now_ms(),
    )
    .await?;
    txn.commit().await?;
    Ok(acquired.then_some(token))
}

/// Release a lease. Best-effort: a missed release expires with the lease.
async fn release(database: &DatabaseConnection, lock_key: &str, token: &str) {
    if let Ok(release_txn) = database.begin().await {
        let _ = streams::worker_locks::release_lock(&release_txn, LOCK_NAME, lock_key, token).await;
        let _ = release_txn.commit().await;
    }
}

/// Synapse `UrlPreviewer._expire_url_cache_data`: drop expired preview rows
/// and their bodies, then preview images older than
/// [`IMAGE_CACHE_EXPIRY_MS`] and their thumbnails.
async fn expire_url_cache(
    config: &Config,
    database: &DatabaseConnection,
) -> Result<(), shitpost_data::sea_orm::DbErr> {
    let root = &config.media.media_store_path;
    let now = now_ms();

    // 1. Expired preview rows: the cached body goes first, then the row.
    let expired = media_repo::get_expired_url_cache(database, now).await?;
    let mut removed = Vec::new();
    for media_id in &expired {
        if let Ok(path) = storage::url_cache_path(root, media_id) {
            if let Err(error) = storage::remove_file(&path) {
                tracing::warn!(%error, media_id, "failed to remove url cache body");
                continue;
            }
            storage::remove_empty_parents(root, &storage::url_cache_dirs_to_delete(root, media_id));
        }
        removed.push(media_id.clone());
    }
    media_repo::delete_url_cache(database, &removed).await?;
    if !removed.is_empty() {
        tracing::debug!(
            count = removed.len(),
            "deleted expired url preview cache rows"
        );
    }

    // 2. Preview images past the image cache window: files, thumbnail dirs,
    //    then the `local_media_repository` rows Synapse drops via
    //    `delete_url_cache_media`.
    let before = now - IMAGE_CACHE_EXPIRY_MS;
    let old_images = media_repo::get_url_cache_media_before(database, before).await?;
    let mut removed = Vec::new();
    for media_id in &old_images {
        if let Ok(path) = storage::url_cache_path(root, media_id) {
            if let Err(error) = storage::remove_file(&path) {
                tracing::warn!(%error, media_id, "failed to remove url cache media");
                continue;
            }
            storage::remove_empty_parents(root, &storage::url_cache_dirs_to_delete(root, media_id));
        }
        if let Ok(dir) = storage::url_cache_thumbnail_dir(root, media_id) {
            let _ = storage::remove_dir_all(&dir);
        }
        // The preview image rows live in `local_media_repository` and are
        // fetched from `local_content`; remove both spellings of the file.
        if let Ok(path) = storage::local_media_path(root, media_id) {
            let _ = storage::remove_file(&path);
        }
        if let Ok(dir) = storage::local_thumbnail_dir(root, media_id) {
            let _ = storage::remove_dir_all(&dir);
        }
        removed.push(media_id.clone());
    }
    media_repo::delete_url_cache_media(database, &removed).await?;
    Ok(())
}

/// Synapse `MediaRepository._apply_media_retention_rules`: purge media past
/// the configured lifetimes. The remote half is a no-op in this tree — remote
/// media is a 404 seam and `remote_media_cache*` is never written — but the
/// pass runs so a future federation seam inherits the loop.
async fn apply_media_retention_rules(
    config: &Config,
    database: &DatabaseConnection,
) -> Result<(), shitpost_data::sea_orm::DbErr> {
    let root = &config.media.media_store_path;
    let now = now_ms();

    if let Some(lifetime) = config.media.remote_media_lifetime {
        let before = now - i64::try_from(lifetime.as_millis()).unwrap_or(0);
        for (origin, media_id, _filesystem_id) in
            media_repo::get_remote_media_ids(database, before, false).await?
        {
            media_repo::delete_remote_media(database, &origin, &media_id).await?;
        }
    }

    if let Some(lifetime) = config.media.local_media_lifetime {
        let before = now - i64::try_from(lifetime.as_millis()).unwrap_or(0);
        let ids = media_repo::get_local_media_ids(
            database,
            config.server_name.as_str(),
            before,
            0,
            true,
            false,
            false,
        )
        .await?;
        for media_id in ids {
            if let Ok(path) = storage::local_media_path(root, &media_id)
                && storage::remove_file(&path).is_err()
            {
                continue;
            }
            if let Ok(dir) = storage::local_thumbnail_dir(root, &media_id) {
                let _ = storage::remove_dir_all(&dir);
            }
            // Synapse `_remove_local_media_from_disk` clears both the
            // url-cache row and the `local_media_repository` row through
            // `delete_url_cache` / `delete_url_cache_media`.
            media_repo::delete_url_cache(database, std::slice::from_ref(&media_id)).await?;
            media_repo::delete_url_cache_media(database, std::slice::from_ref(&media_id)).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods_match_synapse() {
        assert_eq!(URL_CACHE_EXPIRY_PERIOD, Duration::from_secs(10));
        assert_eq!(MEDIA_RETENTION_PERIOD, Duration::from_secs(3600));
        assert_eq!(IMAGE_CACHE_EXPIRY_MS, 2 * 24 * 60 * 60 * 1000);
    }
}
