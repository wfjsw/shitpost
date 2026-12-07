//! Repository free functions for the `media` domain.
//!
//! Tables: `local_media_repository`, `local_media_repository_thumbnails`,
//! `local_media_repository_url_cache`, `remote_media_cache`,
//! `remote_media_cache_thumbnails`, `quarantined_media_changes`.
//!
//! The cut matches `synapse/storage/databases/main/media_repository.py`
//! (`MediaRepositoryStore`) plus the quarantine transactions in
//! `synapse/storage/databases/main/room.py` (`_quarantine_local_media_txn`,
//! `_quarantine_remote_media_txn`, `_insert_quarantine_changes_txn`,
//! `get_quarantined_media_changes`). No repository struct, no `&self`, no
//! cached handles: every function is a pure function of its connection and
//! arguments (the stateless contract).
//!
//! Stream ids for `quarantined_media_changes` are allocated inside the
//! caller's transaction from the `quarantined_media_id_seq` row of
//! `stream_sequences` (see `migrations/1200_media.sql` and
//! `docs/design/RESOLVED.md` multiwriter-gap-skip) — never from process
//! memory, never from a Postgres SEQUENCE (non-rollbackable). The bump is the
//! same statement `repo/streams.rs::stream_id_alloc::allocate_stream_ids`
//! uses; it is written out here so this domain's tests do not depend on
//! another domain's in-flight implementation, and the gate may collapse the
//! two into the shared helper.

#![allow(clippy::too_many_arguments)] // signatures match the design

use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, DbErr,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, Statement, Update, Value,
};
use shitpost_core::Result;
use shitpost_core::types::{
    LocalMedia, QuarantinedMediaUpdate, RemoteMedia, ThumbnailInfo, UrlCache,
};

use crate::entity::local_media_repository as lmr;
use crate::entity::local_media_repository_thumbnails as lmt;
use crate::entity::local_media_repository_url_cache as lmc;
use crate::entity::quarantined_media_changes as qmc;
use crate::entity::remote_media_cache as rmr;
use crate::entity::remote_media_cache_thumbnails as rmt;

use super::streams::stream_positions::advance_stream_position;

/// Synapse's `MultiWriterIdGenerator` sequence for this stream
/// (`delta/94/03_quarantined_media_tracking_seq.sql.postgres`). The row lives
/// in `stream_sequences` (0700_streams.sql) and is seeded by
/// `migrations/1200_media.sql`.
pub const QUARANTINED_MEDIA_SEQUENCE: &str = "quarantined_media_id_seq";

/// Synapse's `QuarantinedMediaStream.NAME` — the `stream_positions.stream_name`
/// for this stream (distinct from the sequence name above).
pub const QUARANTINED_MEDIA_STREAM_NAME: &str = "quarantined_media";

/// Synapse's default writer instance name. The four-argument quarantine
/// functions carry no writer identity (the design signatures do not take
/// one); multi-writer deployments use the `*_with_instance` variants.
const DEFAULT_WRITER_INSTANCE: &str = "master";

// ---------------------------------------------------------------------------
// Row shapes that the shared `shitpost_core::types` structs do not cover.
// ---------------------------------------------------------------------------

/// Full `local_media_repository` row, including `url_cache` (provenance for
/// URL-preview images) which [`LocalMedia`] does not carry.
#[derive(Clone, Debug, PartialEq)]
pub struct LocalMediaRow {
    pub media_id: String,
    pub media_type: Option<String>,
    pub media_length: Option<i64>,
    pub created_ts: Option<i64>,
    pub upload_name: Option<String>,
    pub user_id: Option<String>,
    pub quarantined_by: Option<String>,
    pub url_cache: Option<String>,
    pub last_access_ts: Option<i64>,
    pub safe_from_quarantine: bool,
    pub authenticated: bool,
    pub sha256: Option<String>,
}

/// Full `remote_media_cache` row, including `sha256` which [`RemoteMedia`]
/// does not carry.
#[derive(Clone, Debug, PartialEq)]
pub struct RemoteMediaRow {
    pub media_origin: String,
    pub media_id: String,
    pub media_type: Option<String>,
    pub created_ts: Option<i64>,
    pub upload_name: Option<String>,
    pub media_length: Option<i64>,
    pub filesystem_id: String,
    pub last_access_ts: Option<i64>,
    pub quarantined_by: Option<String>,
    pub authenticated: bool,
    pub sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// Conversion helpers.
// ---------------------------------------------------------------------------

fn local_to_media(m: &lmr::Model) -> LocalMedia {
    LocalMedia {
        media_id: m.media_id.clone(),
        media_type: m.media_type.clone(),
        media_length: m.media_length.map(i64::from),
        created_ts: m.created_ts,
        upload_name: m.upload_name.clone(),
        user_id: m.user_id.clone(),
        quarantined_by: m.quarantined_by.clone(),
        last_access_ts: m.last_access_ts,
        safe_from_quarantine: m.safe_from_quarantine,
        authenticated: m.authenticated,
        sha256: m.sha256.clone(),
    }
}

fn local_to_row(m: lmr::Model) -> LocalMediaRow {
    LocalMediaRow {
        media_id: m.media_id,
        media_type: m.media_type,
        media_length: m.media_length.map(i64::from),
        created_ts: m.created_ts,
        upload_name: m.upload_name,
        user_id: m.user_id,
        quarantined_by: m.quarantined_by,
        url_cache: m.url_cache,
        last_access_ts: m.last_access_ts,
        safe_from_quarantine: m.safe_from_quarantine,
        authenticated: m.authenticated,
        sha256: m.sha256,
    }
}

fn remote_to_media(m: &rmr::Model) -> RemoteMedia {
    RemoteMedia {
        media_origin: m.media_origin.clone(),
        media_id: m.media_id.clone(),
        media_type: m.media_type.clone(),
        created_ts: m.created_ts,
        upload_name: m.upload_name.clone(),
        media_length: m.media_length.map(i64::from),
        filesystem_id: m.filesystem_id.clone(),
        last_access_ts: m.last_access_ts,
        quarantined_by: m.quarantined_by.clone(),
        authenticated: m.authenticated,
    }
}

fn remote_to_row(m: rmr::Model) -> RemoteMediaRow {
    RemoteMediaRow {
        media_origin: m.media_origin,
        media_id: m.media_id,
        media_type: m.media_type,
        created_ts: m.created_ts,
        upload_name: m.upload_name,
        media_length: m.media_length.map(i64::from),
        filesystem_id: m.filesystem_id,
        last_access_ts: m.last_access_ts,
        quarantined_by: m.quarantined_by,
        authenticated: m.authenticated,
        sha256: m.sha256,
    }
}

fn thumb_to_info<T: ThumbFields>(m: &T) -> ThumbnailInfo {
    ThumbnailInfo {
        width: m.width(),
        height: m.height(),
        thumbnail_type: m.thumb_type(),
        method: m.method(),
        length: m.length(),
    }
}

/// Minimal projection of the two thumbnail tables onto [`ThumbnailInfo`].
trait ThumbFields {
    fn width(&self) -> i32;
    fn height(&self) -> i32;
    fn thumb_type(&self) -> String;
    fn method(&self) -> String;
    fn length(&self) -> Option<i64>;
}

impl ThumbFields for lmt::Model {
    fn width(&self) -> i32 {
        self.thumbnail_width
    }
    fn height(&self) -> i32 {
        self.thumbnail_height
    }
    fn thumb_type(&self) -> String {
        self.thumbnail_type.clone()
    }
    fn method(&self) -> String {
        self.thumbnail_method.clone()
    }
    fn length(&self) -> Option<i64> {
        self.thumbnail_length.map(i64::from)
    }
}

impl ThumbFields for rmt::Model {
    fn width(&self) -> i32 {
        self.thumbnail_width
    }
    fn height(&self) -> i32 {
        self.thumbnail_height
    }
    fn thumb_type(&self) -> String {
        self.thumbnail_type.clone()
    }
    fn method(&self) -> String {
        self.thumbnail_method.clone()
    }
    fn length(&self) -> Option<i64> {
        self.thumbnail_length.map(i64::from)
    }
}

// ---------------------------------------------------------------------------
// Raw-statement helper: `?` placeholders on SQLite/MySQL, `$n` on PostgreSQL
// (sea_orm::Statement requires backend-specific placeholder style).
// ---------------------------------------------------------------------------

fn raw(backend: DbBackend, sql: &str, values: Vec<Value>) -> Statement {
    let sql = match backend {
        DbBackend::Postgres => {
            let mut out = String::with_capacity(sql.len() + values.len());
            let mut n = 0usize;
            for ch in sql.chars() {
                if ch == '?' {
                    n += 1;
                    out.push('$');
                    out.push_str(&n.to_string());
                } else {
                    out.push(ch);
                }
            }
            out
        }
        _ => sql.to_owned(),
    };
    crate::repo::sql_stmt(backend, sql, values)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Stream id allocation (durable MultiWriterIdGenerator substitute).
// ---------------------------------------------------------------------------

/// Allocate `n` consecutive ids from the `stream_sequences` row named
/// `QUARANTINED_MEDIA_SEQUENCE`, inside the caller's transaction.
///
/// One statement, rollback-safe: the row lock on the allocator row
/// serialises concurrent allocators for the duration of the transaction, ids
/// commit in allocation order, and a rollback gives the ids back (no holes,
/// no reservation table, no process-local counter). This is
/// `docs/design/RESOLVED.md` multiwriter-gap-skip verbatim; the row is seeded
/// at 0 by `migrations/1200_media.sql` so the first id is 1 and the
/// empty-stream token is 0.
///
/// Returns the allocated ids in ascending order.
async fn allocate_quarantined_ids(txn: &DatabaseTransaction, n: u32) -> Result<Vec<i64>, DbErr> {
    let sql = "INSERT INTO stream_sequences (stream_name, last_id) VALUES (?, ?) \
               ON CONFLICT (stream_name) DO UPDATE SET last_id = last_id + excluded.last_id \
               RETURNING last_id";
    let backend = txn.get_database_backend();
    let stmt = raw(
        backend,
        sql,
        vec![
            Value::from(QUARANTINED_MEDIA_SEQUENCE),
            Value::from(n as i64),
        ],
    );
    let row = txn
        .query_one_raw(stmt)
        .await?
        .ok_or_else(|| DbErr::Custom("stream_sequences allocation returned no row".to_owned()))?;
    let total: i64 = row.try_get_by_index(0)?;
    let start = total - i64::from(n) + 1;
    Ok((start..=total).collect())
}

/// Advance the quarantined-media writer watermark in `stream_positions`.
///
/// Call this in the SAME transaction as a quarantine write when running more
/// than one writer instance (`StreamToken.quarantined_media_key` moves to a
/// multi-writer form); the single-writer path forms its token from
/// [`get_current_quarantined_media_stream_id`] and needs no watermark.
pub async fn advance_quarantined_media_position(
    txn: &DatabaseTransaction,
    writer_instance: &str,
    stream_id: i64,
) -> Result<u64, DbErr> {
    advance_stream_position(
        txn,
        QUARANTINED_MEDIA_STREAM_NAME,
        writer_instance,
        stream_id,
        true,
    )
    .await
}

// ---------------------------------------------------------------------------
// local_media_repository
// ---------------------------------------------------------------------------

/// Read local media metadata by media_id. Used by getContent* / createContent
/// / uploadContentToMXC. Synapse `MediaRepositoryStore.get_local_media`.
pub async fn get_local_media(
    db: &impl ConnectionTrait,
    media_id: &str,
) -> Result<Option<LocalMedia>, DbErr> {
    let row = lmr::Entity::find()
        .filter(lmr::Column::MediaId.eq(media_id))
        .one(db)
        .await?;
    Ok(row.as_ref().map(local_to_media))
}

/// Read the full local media row, including `url_cache` provenance (dropped
/// by the shared [`LocalMedia`] shape). Extra helper for the URL-preview and
/// expiry paths.
pub async fn get_local_media_row(
    db: &impl ConnectionTrait,
    media_id: &str,
) -> Result<Option<LocalMediaRow>, DbErr> {
    let row = lmr::Entity::find()
        .filter(lmr::Column::MediaId.eq(media_id))
        .one(db)
        .await?;
    Ok(row.map(local_to_row))
}

/// Create a pending local media row (createContent). media_type /
/// media_length / upload_name stay NULL until content is stored. Synapse
/// `store_local_media_id` (plain insert; a duplicate media_id errors).
pub async fn store_local_media_id(
    db: &impl ConnectionTrait,
    media_id: &str,
    time_now_ms: i64,
    user_id: &str,
    authenticated: bool,
) -> Result<(), DbErr> {
    lmr::Entity::insert(lmr::ActiveModel {
        media_id: Set(media_id.to_owned()),
        created_ts: Set(Some(time_now_ms)),
        user_id: Set(Some(user_id.to_owned())),
        authenticated: Set(authenticated),
        ..Default::default()
    })
    .exec(db)
    .await?;
    Ok(())
}

/// Insert a fully populated local media row (uploadContent, URL-preview image
/// store). Synapse `store_local_media` (plain insert; sets created_ts but NOT
/// last_access_ts).
pub async fn store_local_media(
    db: &impl ConnectionTrait,
    media_id: &str,
    media_type: &str,
    time_now_ms: i64,
    upload_name: Option<&str>,
    media_length: i32,
    user_id: &str,
    url_cache: Option<&str>,
    sha256: Option<&str>,
    quarantined_by: Option<&str>,
    authenticated: bool,
) -> Result<(), DbErr> {
    lmr::Entity::insert(lmr::ActiveModel {
        media_id: Set(media_id.to_owned()),
        media_type: Set(Some(media_type.to_owned())),
        created_ts: Set(Some(time_now_ms)),
        upload_name: Set(upload_name.map(str::to_owned)),
        media_length: Set(Some(media_length)),
        user_id: Set(Some(user_id.to_owned())),
        url_cache: Set(url_cache.map(str::to_owned)),
        sha256: Set(sha256.map(str::to_owned)),
        quarantined_by: Set(quarantined_by.map(str::to_owned)),
        authenticated: Set(authenticated),
        ..Default::default()
    })
    .exec(db)
    .await?;
    Ok(())
}

/// Fill content fields onto a pending local media row (uploadContentToMXC).
/// Synapse `update_local_media`: `media_type`, `upload_name`, `media_length`,
/// `url_cache`, `sha256` are written; `quarantined_by` is only ever SET (a
/// `None` never un-quarantines); `user_id` is accepted for signature parity
/// and is NOT written (Synapse does not write it either — the pending row
/// already carries the uploader). Errors like Synapse's
/// `simple_update_one` when no row matches (DbErr::RecordNotUpdated).
pub async fn update_local_media(
    db: &impl ConnectionTrait,
    media_id: &str,
    media_type: &str,
    upload_name: Option<&str>,
    media_length: i32,
    _user_id: &str,
    sha256: &str,
    url_cache: Option<&str>,
    quarantined_by: Option<&str>,
) -> Result<(), DbErr> {
    let mut am = lmr::ActiveModel {
        media_id: Set(media_id.to_owned()),
        media_type: Set(Some(media_type.to_owned())),
        upload_name: Set(upload_name.map(str::to_owned)),
        media_length: Set(Some(media_length)),
        url_cache: Set(url_cache.map(str::to_owned)),
        sha256: Set(Some(sha256.to_owned())),
        ..Default::default()
    };
    if let Some(by) = quarantined_by {
        am.quarantined_by = Set(Some(by.to_owned()));
    }
    am.update_without_returning(db).await?;
    Ok(())
}

/// Set safe_from_quarantine on a local media row (quarantine protection).
/// Synapse `mark_local_media_as_safe`; errors when no row matches.
pub async fn mark_local_media_as_safe(
    db: &impl ConnectionTrait,
    media_id: &str,
    safe: bool,
) -> Result<(), DbErr> {
    let am = lmr::ActiveModel {
        media_id: Set(media_id.to_owned()),
        safe_from_quarantine: Set(safe),
        ..Default::default()
    };
    am.update_without_returning(db).await?;
    Ok(())
}

/// Count pending (media_length IS NULL) local media for createContent's
/// pending-upload limit. Returns (count, earliest_expiration_ts).
/// Synapse `count_pending_media`, which reads the clock for the cutoff; this
/// variant takes the cutoff's reference time explicitly so it is testable and
/// deterministic across processes.
pub async fn count_pending_media_at(
    db: &impl ConnectionTrait,
    user_id: &str,
    now_ms: i64,
    unused_expiration_time_ms: i64,
) -> Result<(i64, i64), DbErr> {
    let cutoff = now_ms - unused_expiration_time_ms;
    let sql = "SELECT COUNT(*), MIN(created_ts) FROM local_media_repository \
               WHERE user_id = ? AND created_ts > ? AND media_length IS NULL";
    let stmt = raw(
        db.get_database_backend(),
        sql,
        vec![Value::from(user_id), Value::from(cutoff)],
    );
    let row = db
        .query_one_raw(stmt)
        .await?
        .ok_or_else(|| DbErr::Custom("count_pending_media returned no row".to_owned()))?;
    let count: i64 = row.try_get_by_index(0)?;
    let earliest: Option<i64> = row.try_get_by_index(1)?;
    // Synapse: (count, min(created_ts) + unused_expiration_time or 0).
    let expires = earliest.map_or(0, |ts| ts + unused_expiration_time_ms);
    Ok((count, expires))
}

/// Count pending local media; `now` is read from the wall clock (Synapse
/// `clock.time_msec()`). See [`count_pending_media_at`].
pub async fn count_pending_media(
    db: &impl ConnectionTrait,
    user_id: &str,
    unused_expiration_time_ms: i64,
) -> Result<(i64, i64), DbErr> {
    count_pending_media_at(db, user_id, now_ms(), unused_expiration_time_ms).await
}

/// SUM(media_length) for upload limits (on_media_upload_limit_exceeded path).
/// Synapse `get_media_uploaded_size_for_user` (`created_ts > since_ts`).
pub async fn get_media_uploaded_size_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    since_ts: i64,
) -> Result<i64, DbErr> {
    let sql = "SELECT COALESCE(SUM(media_length), 0) FROM local_media_repository \
               WHERE user_id = ? AND created_ts > ?";
    let stmt = raw(
        db.get_database_backend(),
        sql,
        vec![Value::from(user_id), Value::from(since_ts)],
    );
    let row = db.query_one_raw(stmt).await?.ok_or_else(|| {
        DbErr::Custom("get_media_uploaded_size_for_user returned no row".to_owned())
    })?;
    let total: i64 = row.try_get_by_index(0)?;
    Ok(total)
}

/// Local media ids uploaded by `user_id`, oldest first. Used by user
/// migration to fence the uploader's media placements before the source rows
/// are collected.
pub async fn get_local_media_ids_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT media_id FROM local_media_repository WHERE user_id = ? \
               ORDER BY created_ts, media_id";
    let rows = db
        .query_all_raw(raw(
            db.get_database_backend(),
            sql,
            vec![Value::from(user_id)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Thumbnails (local)
// ---------------------------------------------------------------------------

/// List stored thumbnails for a local media_id. Synapse
/// `get_local_media_thumbnails` (no ORDER BY; callers treat the list as a
/// set).
pub async fn get_local_media_thumbnails(
    db: &impl ConnectionTrait,
    media_id: &str,
) -> Result<Vec<ThumbnailInfo>, DbErr> {
    let rows = lmt::Entity::find()
        .filter(lmt::Column::MediaId.eq(media_id))
        .all(db)
        .await?;
    Ok(rows.iter().map(thumb_to_info).collect())
}

/// Upsert one local thumbnail row (Synapse `store_local_thumbnail`,
/// simple_upsert on the 5-column unique key; only thumbnail_length is
/// updated on conflict).
pub async fn store_local_thumbnail(
    db: &impl ConnectionTrait,
    media_id: &str,
    thumbnail_width: i32,
    thumbnail_height: i32,
    thumbnail_type: &str,
    thumbnail_method: &str,
    thumbnail_length: i32,
) -> Result<(), DbErr> {
    lmt::Entity::insert(lmt::ActiveModel {
        media_id: Set(media_id.to_owned()),
        thumbnail_width: Set(thumbnail_width),
        thumbnail_height: Set(thumbnail_height),
        thumbnail_type: Set(thumbnail_type.to_owned()),
        thumbnail_method: Set(thumbnail_method.to_owned()),
        thumbnail_length: Set(Some(thumbnail_length)),
    })
    .on_conflict(
        OnConflict::columns([
            lmt::Column::MediaId,
            lmt::Column::ThumbnailWidth,
            lmt::Column::ThumbnailHeight,
            lmt::Column::ThumbnailType,
            lmt::Column::ThumbnailMethod,
        ])
        .update_columns([lmt::Column::ThumbnailLength])
        .to_owned(),
    )
    .exec(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// URL-preview cache
// ---------------------------------------------------------------------------

/// History-aware URL-preview lookup: the most recent generation with
/// download_ts <= ts, else the oldest generation after ts. Synapse
/// `get_url_cache`. (`etag` is stored but Synapse never selects it back; we
/// fill it here because the shared [`UrlCache`] shape carries it.)
pub async fn get_url_cache(
    db: &impl ConnectionTrait,
    url: &str,
    ts: i64,
) -> Result<Option<UrlCache>, DbErr> {
    let mut row = lmc::Entity::find()
        .filter(lmc::Column::Url.eq(url))
        .filter(lmc::Column::DownloadTs.lte(ts))
        .order_by_desc(lmc::Column::DownloadTs)
        .limit(1)
        .one(db)
        .await?;
    if row.is_none() {
        // ...or if we've requested a timestamp older than the oldest copy in
        // the cache, return the oldest copy (if any).
        row = lmc::Entity::find()
            .filter(lmc::Column::Url.eq(url))
            .filter(lmc::Column::DownloadTs.gt(ts))
            .order_by_asc(lmc::Column::DownloadTs)
            .limit(1)
            .one(db)
            .await?;
    }
    Ok(row.map(|r| UrlCache {
        url: r.url,
        response_code: r.response_code,
        etag: r.etag,
        expires_ts: r.expires_ts,
        og: r.og.map(|og| {
            serde_json::from_str::<serde_json::Value>(&og).unwrap_or(serde_json::Value::String(og))
        }),
        media_id: r.media_id,
        download_ts: Some(r.download_ts),
    }))
}

/// Insert one URL-preview cache generation (Synapse `store_url_cache`, plain
/// insert — generations accumulate).
pub async fn store_url_cache(
    db: &impl ConnectionTrait,
    url: &str,
    response_code: i32,
    etag: Option<&str>,
    expires_ts: i64,
    og: &str,
    media_id: &str,
    download_ts: i64,
) -> Result<(), DbErr> {
    lmc::Entity::insert(lmc::ActiveModel {
        url: Set(url.to_owned()),
        response_code: Set(Some(response_code)),
        etag: Set(etag.map(str::to_owned)),
        expires_ts: Set(Some(expires_ts)),
        og: Set(Some(og.to_owned())),
        media_id: Set(Some(media_id.to_owned())),
        download_ts: Set(download_ts),
    })
    .exec(db)
    .await?;
    Ok(())
}

/// media_ids of URL-cache rows past expires_ts (batch 500, oldest first).
/// Synapse `get_expired_url_cache`.
pub async fn get_expired_url_cache(
    db: &impl ConnectionTrait,
    now_ts: i64,
) -> Result<Vec<String>, DbErr> {
    let rows = lmc::Entity::find()
        .filter(lmc::Column::ExpiresTs.lt(now_ts))
        .order_by_asc(lmc::Column::ExpiresTs)
        .limit(500)
        .all(db)
        .await?;
    Ok(rows.into_iter().filter_map(|r| r.media_id).collect())
}

/// Delete URL-cache rows by media_id after files are removed. Synapse
/// `delete_url_cache` (no-op on an empty list).
pub async fn delete_url_cache(
    db: &impl ConnectionTrait,
    media_ids: &[String],
) -> Result<(), DbErr> {
    if media_ids.is_empty() {
        return Ok(());
    }
    lmc::Entity::delete_many()
        .filter(lmc::Column::MediaId.is_in(media_ids.iter().cloned()))
        .exec(db)
        .await?;
    Ok(())
}

/// media_ids whose local media was created before cutoff and has url_cache IS
/// NOT NULL (image-expiry job). Synapse `get_url_cache_media_before` (batch
/// 500, oldest first).
pub async fn get_url_cache_media_before(
    db: &impl ConnectionTrait,
    before_ts: i64,
) -> Result<Vec<String>, DbErr> {
    let rows = lmr::Entity::find()
        .filter(lmr::Column::CreatedTs.lt(before_ts))
        .filter(lmr::Column::UrlCache.is_not_null())
        .order_by_asc(lmr::Column::CreatedTs)
        .limit(500)
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|r| r.media_id).collect())
}

/// Delete local media + thumbnails for expired URL-preview images. Synapse
/// `delete_url_cache_media` — deletes the `local_media_repository` rows and
/// their `local_media_repository_thumbnails` rows (NOT the url_cache rows).
/// Atomic when the caller passes its own transaction (DatabaseTransaction
/// implements ConnectionTrait).
pub async fn delete_url_cache_media(
    db: &impl ConnectionTrait,
    media_ids: &[String],
) -> Result<(), DbErr> {
    if media_ids.is_empty() {
        return Ok(());
    }
    lmr::Entity::delete_many()
        .filter(lmr::Column::MediaId.is_in(media_ids.iter().cloned()))
        .exec(db)
        .await?;
    lmt::Entity::delete_many()
        .filter(lmt::Column::MediaId.is_in(media_ids.iter().cloned()))
        .exec(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// remote_media_cache (kept as empty schema — see migrations/1200_media.sql)
// ---------------------------------------------------------------------------

/// Read a remote media cache entry. Synapse `get_cached_remote_media`.
pub async fn get_cached_remote_media(
    db: &impl ConnectionTrait,
    origin: &str,
    media_id: &str,
) -> Result<Option<RemoteMedia>, DbErr> {
    let row = rmr::Entity::find()
        .filter(rmr::Column::MediaOrigin.eq(origin))
        .filter(rmr::Column::MediaId.eq(media_id))
        .one(db)
        .await?;
    Ok(row.as_ref().map(remote_to_media))
}

/// Full remote cache row including `sha256` (dropped by the shared
/// [`RemoteMedia`] shape).
pub async fn get_cached_remote_media_row(
    db: &impl ConnectionTrait,
    origin: &str,
    media_id: &str,
) -> Result<Option<RemoteMediaRow>, DbErr> {
    let row = rmr::Entity::find()
        .filter(rmr::Column::MediaOrigin.eq(origin))
        .filter(rmr::Column::MediaId.eq(media_id))
        .one(db)
        .await?;
    Ok(row.map(remote_to_row))
}

/// Find a remote cache row by id alone, newest first. Inbound federation media
/// has no origin in its path, so the id is all there is to go on.
pub async fn get_cached_remote_media_by_id(
    db: &impl ConnectionTrait,
    media_id: &str,
) -> Result<Option<RemoteMediaRow>, DbErr> {
    let row = rmr::Entity::find()
        .filter(rmr::Column::MediaId.eq(media_id))
        .order_by_desc(rmr::Column::LastAccessTs)
        .limit(1)
        .one(db)
        .await?;
    Ok(row.map(remote_to_row))
}

/// Insert a remote media cache entry after fetch. Synapse
/// `store_cached_remote_media` (plain insert; sets created_ts AND
/// last_access_ts to time_now_ms).
pub async fn store_cached_remote_media(
    db: &impl ConnectionTrait,
    origin: &str,
    media_id: &str,
    media_type: &str,
    media_length: i32,
    time_now_ms: i64,
    upload_name: Option<&str>,
    filesystem_id: &str,
    sha256: Option<&str>,
    authenticated: bool,
) -> Result<(), DbErr> {
    rmr::Entity::insert(rmr::ActiveModel {
        media_origin: Set(origin.to_owned()),
        media_id: Set(media_id.to_owned()),
        media_type: Set(Some(media_type.to_owned())),
        media_length: Set(Some(media_length)),
        created_ts: Set(Some(time_now_ms)),
        last_access_ts: Set(Some(time_now_ms)),
        upload_name: Set(upload_name.map(str::to_owned)),
        filesystem_id: Set(filesystem_id.to_owned()),
        sha256: Set(sha256.map(str::to_owned)),
        authenticated: Set(authenticated),
        ..Default::default()
    })
    .exec(db)
    .await?;
    Ok(())
}

/// Refresh last_access_ts for served media. Synapse
/// `update_cached_last_access_time` (per-row UPDATEs; missing rows are
/// silently skipped).
pub async fn update_cached_last_access_time(
    db: &impl ConnectionTrait,
    local_media: &[String],
    remote_media: &[(String, String)],
    time_ms: i64,
) -> Result<(), DbErr> {
    for media_id in local_media {
        Update::many(lmr::Entity)
            .col_expr(
                lmr::Column::LastAccessTs,
                sea_orm::sea_query::Expr::value(time_ms),
            )
            .filter(lmr::Column::MediaId.eq(media_id))
            .exec(db)
            .await?;
    }
    for (origin, media_id) in remote_media {
        Update::many(rmr::Entity)
            .col_expr(
                rmr::Column::LastAccessTs,
                sea_orm::sea_query::Expr::value(time_ms),
            )
            .filter(rmr::Column::MediaOrigin.eq(origin))
            .filter(rmr::Column::MediaId.eq(media_id))
            .exec(db)
            .await?;
    }
    Ok(())
}

/// List thumbnails for a remote cache entry. Synapse
/// `get_remote_media_thumbnails`.
pub async fn get_remote_media_thumbnails(
    db: &impl ConnectionTrait,
    origin: &str,
    media_id: &str,
) -> Result<Vec<ThumbnailInfo>, DbErr> {
    let rows = rmt::Entity::find()
        .filter(rmt::Column::MediaOrigin.eq(origin))
        .filter(rmt::Column::MediaId.eq(media_id))
        .all(db)
        .await?;
    Ok(rows.iter().map(thumb_to_info).collect())
}

/// Fetch one remote thumbnail by geometry + type — Synapse
/// `get_remote_media_thumbnail` does not put thumbnail_method in the lookup
/// key. Synapse's `simple_select_one` raises "More than one row matched" when
/// two methods share a geometry; we deterministically take the first by
/// method instead of failing the request.
pub async fn get_remote_media_thumbnail(
    db: &impl ConnectionTrait,
    origin: &str,
    media_id: &str,
    thumbnail_width: i32,
    thumbnail_height: i32,
    thumbnail_type: &str,
) -> Result<Option<ThumbnailInfo>, DbErr> {
    let row = rmt::Entity::find()
        .filter(rmt::Column::MediaOrigin.eq(origin))
        .filter(rmt::Column::MediaId.eq(media_id))
        .filter(rmt::Column::ThumbnailWidth.eq(thumbnail_width))
        .filter(rmt::Column::ThumbnailHeight.eq(thumbnail_height))
        .filter(rmt::Column::ThumbnailType.eq(thumbnail_type))
        .order_by_asc(rmt::Column::ThumbnailMethod)
        .limit(1)
        .one(db)
        .await?;
    Ok(row.as_ref().map(thumb_to_info))
}

/// Upsert one remote thumbnail row (Synapse `store_remote_media_thumbnail`,
/// simple_upsert on the 6-column unique key: only thumbnail_length is
/// updated on conflict; filesystem_id is insertion-only).
pub async fn store_remote_media_thumbnail(
    db: &impl ConnectionTrait,
    origin: &str,
    media_id: &str,
    filesystem_id: &str,
    thumbnail_width: i32,
    thumbnail_height: i32,
    thumbnail_type: &str,
    thumbnail_method: &str,
    thumbnail_length: i32,
) -> Result<(), DbErr> {
    rmt::Entity::insert(rmt::ActiveModel {
        media_origin: Set(origin.to_owned()),
        media_id: Set(media_id.to_owned()),
        thumbnail_width: Set(thumbnail_width),
        thumbnail_height: Set(thumbnail_height),
        thumbnail_type: Set(thumbnail_type.to_owned()),
        thumbnail_method: Set(thumbnail_method.to_owned()),
        thumbnail_length: Set(Some(thumbnail_length)),
        filesystem_id: Set(filesystem_id.to_owned()),
    })
    .on_conflict(
        OnConflict::columns([
            rmt::Column::MediaOrigin,
            rmt::Column::MediaId,
            rmt::Column::ThumbnailWidth,
            rmt::Column::ThumbnailHeight,
            rmt::Column::ThumbnailType,
            rmt::Column::ThumbnailMethod,
        ])
        .update_columns([rmt::Column::ThumbnailLength])
        .to_owned(),
    )
    .exec(db)
    .await?;
    Ok(())
}

/// Delete a remote cache entry and its thumbnails (retention job). Synapse
/// `delete_remote_media`. Atomic when the caller passes its own transaction.
pub async fn delete_remote_media(
    db: &impl ConnectionTrait,
    media_origin: &str,
    media_id: &str,
) -> Result<(), DbErr> {
    rmr::Entity::delete_many()
        .filter(rmr::Column::MediaOrigin.eq(media_origin))
        .filter(rmr::Column::MediaId.eq(media_id))
        .exec(db)
        .await?;
    rmt::Entity::delete_many()
        .filter(rmt::Column::MediaOrigin.eq(media_origin))
        .filter(rmt::Column::MediaId.eq(media_id))
        .exec(db)
        .await?;
    Ok(())
}

/// (media_origin, media_id, filesystem_id) of remote cache entries whose
/// last_access_ts is older than before_ts (remote_media_cache purge loop;
/// Synapse `get_remote_media_ids`). Pass include_quarantined_media = false to
/// skip quarantined rows.
pub async fn get_remote_media_ids(
    db: &impl ConnectionTrait,
    before_ts: i64,
    include_quarantined_media: bool,
) -> Result<Vec<(String, String, String)>, DbErr> {
    let mut query = rmr::Entity::find().filter(rmr::Column::LastAccessTs.lt(before_ts));
    if !include_quarantined_media {
        query = query.filter(rmr::Column::QuarantinedBy.is_null());
    }
    let rows = query.all(db).await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.media_origin, r.media_id, r.filesystem_id))
        .collect())
}

// ---------------------------------------------------------------------------
// Hash quarantine + the quarantined-media stream
// ---------------------------------------------------------------------------

/// True if any local or remote media with this sha256 is quarantined. Read on
/// uploadContent / uploadContentToMXC and URL-preview store to auto-quarantine.
/// Synapse `get_is_hash_quarantined` (its background-index check is dropped:
/// we create the final indexes directly).
pub async fn get_is_hash_quarantined(
    db: &impl ConnectionTrait,
    sha256: &str,
) -> Result<bool, DbErr> {
    let sql = "SELECT 1 FROM local_media_repository \
               WHERE sha256 = ? AND quarantined_by IS NOT NULL \
               UNION ALL \
               SELECT 1 FROM remote_media_cache \
               WHERE sha256 = ? AND quarantined_by IS NOT NULL \
               LIMIT 1";
    let stmt = raw(
        db.get_database_backend(),
        sql,
        vec![Value::from(sha256), Value::from(sha256)],
    );
    Ok(db.query_one_raw(stmt).await?.is_some())
}

/// One statement: UPDATE ... SET quarantined_by = <by> WHERE <key> IN (...)
/// [AND safe_from_quarantine = FALSE] RETURNING media_id — the local half of
/// Synapse `_quarantine_local_media_txn`. The RETURNING set (not the input
/// set) drives the stream rows, matching Synapse, including its tolerance
/// for duplicate rows and its "UPDATE touches a row even when the value does
/// not change" count. When quarantining (`quarantined_by` is Some) protected
/// media (`safe_from_quarantine`) is skipped; unquarantining is never
/// skipped.
///
/// Returns the media_id of every row the UPDATE touched.
async fn quarantine_local_update_returning(
    txn: &DatabaseTransaction,
    key_col: &str,
    keys: &[String],
    quarantined_by: Option<&str>,
) -> Result<Vec<String>, DbErr> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; keys.len()].join(", ");
    let mut values: Vec<Value> = Vec::with_capacity(keys.len() + 1);
    let set_clause = match quarantined_by {
        Some(by) => {
            values.push(Value::from(by));
            "quarantined_by = ?".to_owned()
        }
        None => "quarantined_by = NULL".to_owned(),
    };
    let safe_clause = if quarantined_by.is_some() {
        " AND safe_from_quarantine = FALSE"
    } else {
        ""
    };
    let sql = format!(
        "UPDATE local_media_repository SET {set_clause} \
         WHERE {key_col} IN ({placeholders}){safe_clause} RETURNING media_id"
    );
    for k in keys {
        values.push(Value::from(k.clone()));
    }
    let rows = txn
        .query_all_raw(raw(txn.get_database_backend(), &sql, values))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

/// One UPDATE...RETURNING per (media_origin, media_id) pair — Synapse
/// `_quarantine_remote_media_txn`'s tuple-IN form. `remote_media_cache` has
/// no `safe_from_quarantine` column (Synapse parity). Returns the pair of
/// every row the UPDATE touched.
async fn quarantine_remote_update_returning(
    txn: &DatabaseTransaction,
    remote: &[(String, String)],
    quarantined_by: Option<&str>,
) -> Result<Vec<(Option<String>, String)>, DbErr> {
    let mut out = Vec::with_capacity(remote.len());
    for (origin, media_id) in remote {
        let set_clause = match quarantined_by {
            Some(_) => "quarantined_by = ?".to_owned(),
            None => "quarantined_by = NULL".to_owned(),
        };
        let mut values: Vec<Value> = Vec::with_capacity(3);
        if let Some(by) = quarantined_by {
            values.push(Value::from(by));
        }
        values.push(Value::from(origin.clone()));
        values.push(Value::from(media_id.clone()));
        let sql = format!(
            "UPDATE remote_media_cache SET {set_clause} \
             WHERE media_origin = ? AND media_id = ? RETURNING media_origin, media_id"
        );
        let rows = txn
            .query_all_raw(raw(txn.get_database_backend(), &sql, values))
            .await?;
        for row in rows {
            let got_origin: Option<String> = row.try_get_by_index(0)?;
            let got_id: String = row.try_get_by_index(1)?;
            out.push((got_origin.or_else(|| Some(origin.clone())), got_id));
        }
    }
    Ok(out)
}

/// One UPDATE...RETURNING per hash over remote_media_cache (Synapse's
/// remote-by-hash pass). Returns (media_origin, media_id) of every row
/// touched.
async fn quarantine_remote_hash_update_returning(
    txn: &DatabaseTransaction,
    sha256s: &[String],
    quarantined_by: Option<&str>,
) -> Result<Vec<(Option<String>, String)>, DbErr> {
    if sha256s.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; sha256s.len()].join(", ");
    let mut values: Vec<Value> = Vec::with_capacity(sha256s.len() + 1);
    let set_clause = match quarantined_by {
        Some(by) => {
            values.push(Value::from(by));
            "quarantined_by = ?".to_owned()
        }
        None => "quarantined_by = NULL".to_owned(),
    };
    for k in sha256s {
        values.push(Value::from(k.clone()));
    }
    let sql = format!(
        "UPDATE remote_media_cache SET {set_clause} \
         WHERE sha256 IN ({placeholders}) RETURNING media_origin, media_id"
    );
    let rows = txn
        .query_all_raw(raw(txn.get_database_backend(), &sql, values))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let origin: Option<String> = row.try_get_by_index(0)?;
        let media_id: String = row.try_get_by_index(1)?;
        out.push((origin, media_id));
    }
    Ok(out)
}

/// Append the quarantined-media stream rows for (un)quarantine transitions,
/// with stream ids allocated inside this transaction. Synapse
/// `_insert_quarantine_changes_txn`.
async fn insert_quarantine_changes(
    txn: &DatabaseTransaction,
    origins_and_media_ids: &[(Option<String>, String)],
    instance_name: &str,
    quarantined: bool,
) -> Result<(), DbErr> {
    if origins_and_media_ids.is_empty() {
        return Ok(());
    }
    let ids = allocate_quarantined_ids(txn, origins_and_media_ids.len() as u32).await?;
    let rows: Vec<qmc::ActiveModel> = origins_and_media_ids
        .iter()
        .zip(ids)
        .map(|((origin, media_id), stream_id)| qmc::ActiveModel {
            stream_id: Set(stream_id),
            instance_name: Set(instance_name.to_owned()),
            origin: Set(origin.clone()),
            media_id: Set(media_id.clone()),
            quarantined: Set(quarantined),
        })
        .collect();
    qmc::Entity::insert_many(rows).exec(txn).await?;
    Ok(())
}

/// Quarantine / unquarantine local media items. Synapse
/// `_quarantine_local_media_txn`: media identified by id and by sha256 hash
/// are updated in two UPDATE...RETURNING passes; `quarantined_by = None` means
/// release. Returns the number of media items whose row the UPDATE touched.
/// Stream rows are appended and ids allocated inside `txn` (roll back with
/// the caller's transaction).
pub async fn quarantine_local_media_txn(
    txn: &DatabaseTransaction,
    media_ids: &[String],
    sha256s: &[String],
    quarantined_by: Option<&str>,
) -> Result<u64, DbErr> {
    quarantine_local_media_txn_with_instance(
        txn,
        media_ids,
        sha256s,
        quarantined_by,
        DEFAULT_WRITER_INSTANCE,
    )
    .await
}

/// [`quarantine_local_media_txn`] with the writer's stream instance name (the
/// `quarantined_media_changes.instance_name` label used for multi-writer
/// token bookkeeping). Multi-writer deployments should also call
/// [`advance_quarantined_media_position`] in the same transaction.
pub async fn quarantine_local_media_txn_with_instance(
    txn: &DatabaseTransaction,
    media_ids: &[String],
    sha256s: &[String],
    quarantined_by: Option<&str>,
    writer_instance: &str,
) -> Result<u64, DbErr> {
    let mut affected: Vec<(Option<String>, String)> = Vec::new();
    for id in quarantine_local_update_returning(txn, "media_id", media_ids, quarantined_by).await? {
        affected.push((None, id));
    }
    for id in quarantine_local_update_returning(txn, "sha256", sha256s, quarantined_by).await? {
        affected.push((None, id));
    }
    let count = affected.len() as u64;
    insert_quarantine_changes(txn, &affected, writer_instance, quarantined_by.is_some()).await?;
    Ok(count)
}

/// Quarantine / unquarantine remote cache items. Synapse
/// `_quarantine_remote_media_txn`. `remote` holds (media_origin, media_id)
/// pairs. Returns the number of media items whose row the UPDATE touched.
pub async fn quarantine_remote_media_txn(
    txn: &DatabaseTransaction,
    remote: &[(String, String)],
    sha256s: &[String],
    quarantined_by: Option<&str>,
) -> Result<u64, DbErr> {
    quarantine_remote_media_txn_with_instance(
        txn,
        remote,
        sha256s,
        quarantined_by,
        DEFAULT_WRITER_INSTANCE,
    )
    .await
}

/// [`quarantine_remote_media_txn`] with the writer's stream instance name.
pub async fn quarantine_remote_media_txn_with_instance(
    txn: &DatabaseTransaction,
    remote: &[(String, String)],
    sha256s: &[String],
    quarantined_by: Option<&str>,
    writer_instance: &str,
) -> Result<u64, DbErr> {
    let mut affected: Vec<(Option<String>, String)> = Vec::new();
    affected.extend(quarantine_remote_update_returning(txn, remote, quarantined_by).await?);
    affected.extend(quarantine_remote_hash_update_returning(txn, sha256s, quarantined_by).await?);
    let count = affected.len() as u64;
    insert_quarantine_changes(txn, &affected, writer_instance, quarantined_by.is_some()).await?;
    Ok(count)
}

/// Page the quarantined-media stream (from_id exclusive, to_id inclusive,
/// ascending). Synapse `get_quarantined_media_changes` — the SQL pages the
/// GLOBAL stream (every writer); `instance_name` is accepted for signature
/// symmetry with the other multi-writer stream readers and is not a filter
/// (a /sync reader must see every writer's rows).
pub async fn get_quarantined_media_changes(
    db: &impl ConnectionTrait,
    instance_name: &str,
    last_id: i64,
    current_id: i64,
    limit: usize,
) -> Result<Vec<QuarantinedMediaUpdate>, DbErr> {
    let _ = instance_name;
    if current_id < last_id {
        return Ok(Vec::new());
    }
    let rows = qmc::Entity::find()
        .filter(qmc::Column::StreamId.gt(last_id))
        .filter(qmc::Column::StreamId.lte(current_id))
        .order_by_asc(qmc::Column::StreamId)
        .limit(limit as u64)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| QuarantinedMediaUpdate {
            stream_id: r.stream_id,
            instance_name: r.instance_name,
            origin: r.origin,
            media_id: r.media_id,
            quarantined: r.quarantined,
        })
        .collect())
}

/// Max persisted quarantined_media_changes.stream_id (0 on an empty stream).
/// This is the /sync token for StreamToken.quarantined_media_key; Synapse's
/// `get_current_quarantined_media_stream_id` returns the id generator's
/// persisted-upto position, which for our gapless allocator is exactly
/// MAX(stream_id).
pub async fn get_current_quarantined_media_stream_id(
    db: &impl ConnectionTrait,
) -> Result<i64, DbErr> {
    let sql = "SELECT COALESCE(MAX(stream_id), 0) FROM quarantined_media_changes";
    let row = db
        .query_one_raw(raw(db.get_database_backend(), sql, Vec::new()))
        .await?
        .ok_or_else(|| {
            DbErr::Custom("get_current_quarantined_media_stream_id returned no row".to_owned())
        })?;
    let max: i64 = row.try_get_by_index(0)?;
    Ok(max)
}

/// Max allocated (not necessarily persisted outside its transaction) stream
/// id — Synapse `MultiWriterIdGenerator.get_max_allocated_token`. Durable
/// form: the `stream_sequences` allocator row, falling back to the max
/// persisted id when the row has not been seeded yet.
pub async fn get_max_allocated_quarantined_media_stream_id(
    db: &impl ConnectionTrait,
) -> Result<i64, DbErr> {
    let sql = "SELECT last_id FROM stream_sequences WHERE stream_name = ?";
    let stmt = raw(
        db.get_database_backend(),
        sql,
        vec![Value::from(QUARANTINED_MEDIA_SEQUENCE)],
    );
    if let Some(row) = db.query_one_raw(stmt).await? {
        let last: i64 = row.try_get_by_index(0)?;
        return Ok(last);
    }
    get_current_quarantined_media_stream_id(db).await
}

// ---------------------------------------------------------------------------
// media retention (the `apply_media_retention_rules` background pass)
// ---------------------------------------------------------------------------

/// Local media ids eligible for retention deletion. Synapse
/// `get_local_media_ids`: never-accessed media compares against `created_ts`,
/// profile/avatar media is skipped when `keep_profiles`, and quarantined /
/// protected media is skipped unless asked for. `size_gt` is Synapse's
/// "larger than this many bytes" filter (its default is 0, i.e. every
/// non-empty file).
pub async fn get_local_media_ids(
    db: &impl ConnectionTrait,
    server_name: &str,
    before_ts: i64,
    size_gt: i64,
    keep_profiles: bool,
    include_quarantined_media: bool,
    include_protected_media: bool,
) -> Result<Vec<String>, DbErr> {
    // `mxc://<server_name>/` || media_id — string concat so the avatar probes
    // match the stored `avatar_url` values. PostgreSQL/SQLite use `||`, MySQL
    // CONCAT, and the two produce identical results here.
    let concat = match db.get_database_backend() {
        DbBackend::MySql => "CONCAT(?, lmr.media_id)",
        _ => "? || lmr.media_id",
    };
    let prefix = format!("mxc://{server_name}/");
    let mut sql = "SELECT lmr.media_id FROM local_media_repository AS lmr \
         WHERE ( lmr.last_access_ts < ? \
         OR ( lmr.created_ts < ? AND lmr.last_access_ts IS NULL ) ) \
         AND lmr.media_length > ?"
        .to_owned();
    if keep_profiles {
        sql.push_str(&format!(
            " AND ( \
             NOT EXISTS (SELECT 1 FROM profiles WHERE profiles.avatar_url = {concat}) \
             AND NOT EXISTS (SELECT 1 FROM room_memberships WHERE room_memberships.avatar_url = {concat}) \
             AND NOT EXISTS (SELECT 1 FROM user_directory WHERE user_directory.avatar_url = {concat}) \
             AND NOT EXISTS (SELECT 1 FROM room_stats_state WHERE room_stats_state.avatar = {concat}) \
             )"
        ));
    }
    if !include_quarantined_media {
        sql.push_str(" AND lmr.quarantined_by IS NULL");
    }
    if !include_protected_media {
        sql.push_str(" AND NOT lmr.safe_from_quarantine");
    }
    let mut values = vec![
        Value::from(before_ts),
        Value::from(before_ts),
        Value::from(size_gt),
    ];
    if keep_profiles {
        for _ in 0..4 {
            values.push(Value::from(prefix.clone()));
        }
    }
    let rows = db
        .query_all_raw(raw(db.get_database_backend(), &sql, values))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Admin media browser / quarantine
// ---------------------------------------------------------------------------

/// One page of local media for the console, newest first. `q` matches media
/// id, uploader or filename; `quarantined` restricts to one state.
pub async fn admin_media_page(
    db: &impl ConnectionTrait,
    q: &str,
    quarantined: Option<bool>,
    offset: u64,
    limit: u64,
) -> Result<(Vec<serde_json::Value>, u64), DbErr> {
    let pattern = format!("%{}%", q.to_lowercase());
    let state = match quarantined {
        Some(true) => "AND quarantined_by IS NOT NULL",
        Some(false) => "AND quarantined_by IS NULL",
        None => "",
    };
    let count_sql = format!(
        "SELECT COUNT(*) AS total FROM local_media_repository \
         WHERE (lower(media_id) LIKE ? OR lower(COALESCE(user_id, '')) LIKE ? OR \
                lower(COALESCE(upload_name, '')) LIKE ?) {state}"
    );
    let sql = format!(
        "SELECT media_id, media_type, media_length, created_ts, upload_name, user_id, \
                quarantined_by, safe_from_quarantine \
         FROM local_media_repository \
         WHERE (lower(media_id) LIKE ? OR lower(COALESCE(user_id, '')) LIKE ? OR \
                lower(COALESCE(upload_name, '')) LIKE ?) {state} \
         ORDER BY created_ts DESC, media_id DESC LIMIT ? OFFSET ?"
    );
    let values = vec![
        Value::from(pattern.clone()),
        Value::from(pattern.clone()),
        Value::from(pattern),
    ];
    let backend = db.get_database_backend();
    let count = db
        .query_one_raw(crate::repo::sql_stmt(backend, count_sql, values.clone()))
        .await?
        .and_then(|row| row.try_get::<i64>("", "total").ok())
        .unwrap_or(0) as u64;
    let mut values = values;
    values.push(Value::from(limit as i64));
    values.push(Value::from(offset as i64));
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(backend, sql, values))
        .await?;
    let items = rows
        .into_iter()
        .map(|row| {
            let media_id: String = row.try_get("", "media_id")?;
            let media_type: Option<String> = row.try_get("", "media_type")?;
            let media_length: Option<i32> = row.try_get("", "media_length")?;
            let created_ts: Option<i64> = row.try_get("", "created_ts")?;
            let upload_name: Option<String> = row.try_get("", "upload_name")?;
            let user_id: Option<String> = row.try_get("", "user_id")?;
            let quarantined_by: Option<String> = row.try_get("", "quarantined_by")?;
            let safe_from_quarantine: bool = row.try_get("", "safe_from_quarantine")?;
            Ok(serde_json::json!({
                "media_id": media_id,
                "media_type": media_type,
                "media_length": media_length,
                "created_ts": created_ts,
                "upload_name": upload_name,
                "user_id": user_id,
                "quarantined": quarantined_by.is_some(),
                "quarantined_by": quarantined_by,
                "safe_from_quarantine": safe_from_quarantine,
            }))
        })
        .collect::<std::result::Result<Vec<_>, DbErr>>()?;
    Ok((items, count))
}

/// Quarantine or release one local media item, optionally toggling the
/// "safe from quarantine" flag, in one transaction that also advances the
/// quarantined-media stream.
pub async fn admin_set_quarantine(
    db: &sea_orm::DatabaseConnection,
    media_id: &str,
    by: &str,
    quarantined: bool,
    safe: Option<bool>,
) -> Result<bool, DbErr> {
    use sea_orm::TransactionTrait;
    let tx = db.begin().await?;
    let affected =
        quarantine_local_media_txn(&tx, &[media_id.to_owned()], &[], quarantined.then_some(by))
            .await?;
    if let Some(safe) = safe
        && get_local_media_row(&tx, media_id).await?.is_some()
    {
        mark_local_media_as_safe(&tx, media_id, safe).await?;
    }
    tx.commit().await?;
    Ok(affected > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        sea_orm::sqlx::test_block_on(f)
    }

    /// Strip full-line `--` comments FIRST, then split on `;`. The migration
    /// file keeps every comment on its own line and no `;` inside literals;
    /// stripping before the split matters because the comments contain `;`.
    fn split_statements(sql: &str) -> Vec<String> {
        let stripped: String = sql
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        stripped
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_db() -> DatabaseConnection {
        // sqlite::memory: is per-connection: hold the pool at one connection.
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        // 0700_streams.sql owns this table; create it here so the media
        // migration's allocator seed can land without the streams migration.
        db.execute_unprepared(
            "CREATE TABLE IF NOT EXISTS stream_sequences (
                 stream_name TEXT PRIMARY KEY,
                 last_id BIGINT NOT NULL
             )",
        )
        .await
        .expect("stream_sequences");
        let ddl = include_str!("../migrations/1200_media.sql");
        for stmt in split_statements(ddl) {
            db.execute_unprepared(&stmt).await.expect("media ddl");
        }
        db
    }

    fn ms(base: i64) -> i64 {
        1_700_000_000_000 + base
    }

    #[test]
    fn local_media_pending_round_trip() {
        block_on(async {
            let db = test_db().await;
            store_local_media_id(&db, "media-pending", ms(0), "@a:example.org", true)
                .await
                .unwrap();
            let m = get_local_media(&db, "media-pending")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(m.media_id, "media-pending");
            assert_eq!(m.media_type, None);
            assert_eq!(m.media_length, None);
            assert_eq!(m.created_ts, Some(ms(0)));
            assert_eq!(m.user_id.as_deref(), Some("@a:example.org"));
            assert!(m.authenticated);
            assert!(!m.safe_from_quarantine);
            assert_eq!(m.sha256, None);

            update_local_media(
                &db,
                "media-pending",
                "image/png",
                Some("cat.png"),
                1234,
                "@a:example.org",
                "ab".repeat(32).as_str(),
                None,
                None,
            )
            .await
            .unwrap();
            let m = get_local_media(&db, "media-pending")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(m.media_type.as_deref(), Some("image/png"));
            assert_eq!(m.upload_name.as_deref(), Some("cat.png"));
            assert_eq!(m.media_length, Some(1234));
            assert_eq!(m.sha256.as_deref(), Some("ab".repeat(32).as_str()));
            // user_id is not rewritten by update_local_media (Synapse parity).
            assert_eq!(m.user_id.as_deref(), Some("@a:example.org"));

            let row = get_local_media_row(&db, "media-pending")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.url_cache, None);

            // Updating a missing row errors, like Synapse simple_update_one.
            let err =
                update_local_media(&db, "nope", "x", None, 1, "@a:example.org", "s", None, None)
                    .await;
            assert!(err.is_err());

            assert!(get_local_media(&db, "absent").await.unwrap().is_none());
        });
    }

    #[test]
    fn local_media_full_round_trip() {
        block_on(async {
            let db = test_db().await;
            store_local_media(
                &db,
                "media-full",
                "image/jpeg",
                ms(10),
                Some("dog.jpg"),
                42,
                "@b:example.org",
                Some("https://example.org/pic"),
                Some("cd".repeat(32).as_str()),
                Some("system"),
                false,
            )
            .await
            .unwrap();
            let row = get_local_media_row(&db, "media-full")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.media_type.as_deref(), Some("image/jpeg"));
            assert_eq!(row.media_length, Some(42));
            assert_eq!(row.created_ts, Some(ms(10)));
            assert_eq!(row.upload_name.as_deref(), Some("dog.jpg"));
            assert_eq!(row.user_id.as_deref(), Some("@b:example.org"));
            assert_eq!(row.url_cache.as_deref(), Some("https://example.org/pic"));
            assert_eq!(row.quarantined_by.as_deref(), Some("system"));
            assert_eq!(row.sha256.as_deref(), Some("cd".repeat(32).as_str()));
            assert!(!row.authenticated);
        });
    }

    #[test]
    fn pending_counts_and_upload_size() {
        block_on(async {
            let db = test_db().await;
            store_local_media_id(&db, "p1", ms(100), "@u:example.org", false)
                .await
                .unwrap();
            store_local_media_id(&db, "p2", ms(200), "@u:example.org", false)
                .await
                .unwrap();
            store_local_media(
                &db,
                "done",
                "text/plain",
                ms(300),
                None,
                1000,
                "@u:example.org",
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap();

            // At ms(400) with a 500ms unused window, cutoff = ms(-100): both
            // pending rows count; the earliest expires at ms(100)+500.
            let (count, earliest) = count_pending_media_at(&db, "@u:example.org", ms(400), 500)
                .await
                .unwrap();
            assert_eq!(count, 2);
            assert_eq!(earliest, ms(100) + 500);

            // A narrower window excludes the older pending row: cutoff is
            // ms(400) - 250 = ms(150), so only p2 (created ms(200)) counts.
            let (count, _) = count_pending_media_at(&db, "@u:example.org", ms(400), 250)
                .await
                .unwrap();
            assert_eq!(count, 1);

            let (count, _) = count_pending_media_at(&db, "@other:example.org", ms(400), 500)
                .await
                .unwrap();
            assert_eq!(count, 0);

            // Synapse's variant reads the wall clock; the seeded rows are
            // "now"-relative only through created_ts, so assert the tuple
            // shape with a generous window instead of an exact count.
            let (count, expires) = count_pending_media(&db, "@u:example.org", i64::MAX / 4)
                .await
                .unwrap();
            assert_eq!(count, 2);
            assert!(expires >= ms(100));

            let size = get_media_uploaded_size_for_user(&db, "@u:example.org", ms(0))
                .await
                .unwrap();
            assert_eq!(size, 1000);
            let size = get_media_uploaded_size_for_user(&db, "@u:example.org", ms(300))
                .await
                .unwrap();
            assert_eq!(size, 0);
        });
    }

    #[test]
    fn local_thumbnails_upsert() {
        block_on(async {
            let db = test_db().await;
            store_local_thumbnail(&db, "m1", 96, 96, "image/jpeg", "crop", 10)
                .await
                .unwrap();
            store_local_thumbnail(&db, "m1", 96, 96, "image/jpeg", "scale", 20)
                .await
                .unwrap();
            // Same key again: length is updated, not duplicated.
            store_local_thumbnail(&db, "m1", 96, 96, "image/jpeg", "crop", 11)
                .await
                .unwrap();

            let mut thumbs = get_local_media_thumbnails(&db, "m1").await.unwrap();
            thumbs.sort_by(|a, b| a.method.cmp(&b.method));
            assert_eq!(thumbs.len(), 2);
            assert_eq!(thumbs[0].method, "crop");
            assert_eq!(thumbs[0].length, Some(11));
            assert_eq!(thumbs[1].method, "scale");
            assert_eq!(thumbs[1].length, Some(20));
            assert!(
                get_local_media_thumbnails(&db, "m2")
                    .await
                    .unwrap()
                    .is_empty()
            );
        });
    }

    #[test]
    fn url_cache_history_and_expiry() {
        block_on(async {
            let db = test_db().await;
            store_url_cache(
                &db,
                "https://example.org/a",
                200,
                Some("e1"),
                ms(2000),
                "{\"og\":1}",
                "img-old",
                ms(100),
            )
            .await
            .unwrap();
            store_url_cache(
                &db,
                "https://example.org/a",
                200,
                None,
                ms(3000),
                "{\"og\":2}",
                "img-new",
                ms(500),
            )
            .await
            .unwrap();

            // Most recent generation at or before ts.
            let hit = get_url_cache(&db, "https://example.org/a", ms(500))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(hit.media_id.as_deref(), Some("img-new"));
            assert_eq!(hit.response_code, Some(200));
            assert_eq!(hit.og.as_ref().unwrap()["og"], 2);

            // ts older than the oldest copy: return the oldest.
            let hit = get_url_cache(&db, "https://example.org/a", ms(0))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(hit.media_id.as_deref(), Some("img-old"));
            assert_eq!(hit.download_ts, Some(ms(100)));

            assert!(
                get_url_cache(&db, "https://example.org/b", ms(500))
                    .await
                    .unwrap()
                    .is_none()
            );

            // Expired generations (expires_ts < now).
            let expired = get_expired_url_cache(&db, ms(2500)).await.unwrap();
            assert_eq!(expired, vec!["img-old".to_owned()]);
            delete_url_cache(&db, &expired).await.unwrap();
            // The old generation is gone. A lookup at ts older than every
            // remaining copy falls back to the oldest remaining one (Synapse
            // get_url_cache) — which is now img-new.
            let hit = get_url_cache(&db, "https://example.org/a", ms(100))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(hit.media_id.as_deref(), Some("img-new"));
            // The newer generation survives at its own timestamp.
            assert!(
                get_url_cache(&db, "https://example.org/a", ms(500))
                    .await
                    .unwrap()
                    .is_some()
            );

            // Image-expiry job: local media rows with url_cache set, created
            // before the cutoff.
            store_local_media(
                &db,
                "img-old",
                "image/png",
                ms(100),
                None,
                10,
                "@u:example.org",
                Some("https://example.org/a"),
                None,
                None,
                false,
            )
            .await
            .unwrap();
            store_local_media(
                &db,
                "img-new",
                "image/png",
                ms(500),
                None,
                10,
                "@u:example.org",
                Some("https://example.org/a"),
                None,
                None,
                false,
            )
            .await
            .unwrap();
            store_local_thumbnail(&db, "img-old", 32, 32, "image/png", "scale", 5)
                .await
                .unwrap();
            store_local_media(
                &db,
                "plain",
                "image/png",
                ms(1),
                None,
                10,
                "@u:example.org",
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap();

            let before = get_url_cache_media_before(&db, ms(300)).await.unwrap();
            assert_eq!(before, vec!["img-old".to_owned()]);
            delete_url_cache_media(&db, &before).await.unwrap();
            assert!(get_local_media(&db, "img-old").await.unwrap().is_none());
            assert!(
                get_local_media_thumbnails(&db, "img-old")
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(get_local_media(&db, "img-new").await.unwrap().is_some());
            assert!(get_local_media(&db, "plain").await.unwrap().is_some());

            delete_url_cache_media(&db, &[]).await.unwrap();
            delete_url_cache(&db, &[]).await.unwrap();
        });
    }

    #[test]
    fn remote_media_round_trip() {
        block_on(async {
            let db = test_db().await;
            store_cached_remote_media(
                &db,
                "remote.example.org",
                "rid1",
                "image/png",
                77,
                ms(10),
                Some("r.png"),
                "fs-1",
                Some("ee".repeat(32).as_str()),
                true,
            )
            .await
            .unwrap();
            let m = get_cached_remote_media(&db, "remote.example.org", "rid1")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(m.media_type.as_deref(), Some("image/png"));
            assert_eq!(m.media_length, Some(77));
            assert_eq!(m.created_ts, Some(ms(10)));
            assert_eq!(m.last_access_ts, Some(ms(10)));
            assert_eq!(m.upload_name.as_deref(), Some("r.png"));
            assert_eq!(m.filesystem_id, "fs-1");
            assert!(m.authenticated);

            let row = get_cached_remote_media_row(&db, "remote.example.org", "rid1")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.sha256.as_deref(), Some("ee".repeat(32).as_str()));
            assert!(
                get_cached_remote_media(&db, "remote.example.org", "rid2")
                    .await
                    .unwrap()
                    .is_none()
            );

            store_remote_media_thumbnail(
                &db,
                "remote.example.org",
                "rid1",
                "fs-t1",
                96,
                96,
                "image/jpeg",
                "crop",
                10,
            )
            .await
            .unwrap();
            // Upsert: length updated, filesystem_id kept (insertion-only).
            store_remote_media_thumbnail(
                &db,
                "remote.example.org",
                "rid1",
                "fs-t2",
                96,
                96,
                "image/jpeg",
                "crop",
                12,
            )
            .await
            .unwrap();
            store_remote_media_thumbnail(
                &db,
                "remote.example.org",
                "rid1",
                "fs-t3",
                96,
                96,
                "image/jpeg",
                "animated",
                13,
            )
            .await
            .unwrap();

            let thumbs = get_remote_media_thumbnails(&db, "remote.example.org", "rid1")
                .await
                .unwrap();
            assert_eq!(thumbs.len(), 2);
            let one =
                get_remote_media_thumbnail(&db, "remote.example.org", "rid1", 96, 96, "image/jpeg")
                    .await
                    .unwrap()
                    .unwrap();
            // Deterministic pick when methods share a geometry: first by
            // method order ("animated" < "crop").
            assert_eq!(one.method, "animated");
            assert_eq!(one.length, Some(13));

            update_cached_last_access_time(
                &db,
                &["missing".to_owned(), "gone".to_owned()],
                &[("remote.example.org".to_owned(), "rid1".to_owned())],
                ms(99),
            )
            .await
            .unwrap();
            let m = get_cached_remote_media(&db, "remote.example.org", "rid1")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(m.last_access_ts, Some(ms(99)));

            let ids = get_remote_media_ids(&db, ms(50), true).await.unwrap();
            assert!(ids.is_empty()); // last_access now ms(99)
            let ids = get_remote_media_ids(&db, ms(200), true).await.unwrap();
            assert_eq!(
                ids,
                vec![(
                    "remote.example.org".to_owned(),
                    "rid1".to_owned(),
                    "fs-1".to_owned()
                )]
            );

            delete_remote_media(&db, "remote.example.org", "rid1")
                .await
                .unwrap();
            assert!(
                get_cached_remote_media(&db, "remote.example.org", "rid1")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                get_remote_media_thumbnails(&db, "remote.example.org", "rid1")
                    .await
                    .unwrap()
                    .is_empty()
            );
        });
    }

    #[test]
    fn hash_quarantine_detection() {
        block_on(async {
            let db = test_db().await;
            assert!(!get_is_hash_quarantined(&db, "aa").await.unwrap());
            store_local_media(
                &db,
                "q1",
                "image/png",
                ms(0),
                None,
                1,
                "@u:example.org",
                None,
                Some("aa"),
                Some("system"),
                false,
            )
            .await
            .unwrap();
            assert!(get_is_hash_quarantined(&db, "aa").await.unwrap());
            // Same hash on a non-quarantined row does not matter.
            store_local_media(
                &db,
                "q2",
                "image/png",
                ms(0),
                None,
                1,
                "@u:example.org",
                None,
                Some("bb"),
                None,
                false,
            )
            .await
            .unwrap();
            assert!(!get_is_hash_quarantined(&db, "bb").await.unwrap());
            store_cached_remote_media(
                &db,
                "remote.example.org",
                "rq",
                "image/png",
                1,
                ms(0),
                None,
                "fs",
                Some("cc"),
                false,
            )
            .await
            .unwrap();
            assert!(!get_is_hash_quarantined(&db, "cc").await.unwrap());
        });
    }

    #[test]
    fn quarantine_local_txn_stream_and_safe_guard() {
        block_on(async {
            let db = test_db().await;
            for (id, safe, hash) in [
                ("m1", false, Some("h1")),
                ("m2", true, Some("h2")),
                ("m3", false, None),
            ] {
                store_local_media(
                    &db,
                    id,
                    "image/png",
                    ms(0),
                    None,
                    1,
                    "@u:example.org",
                    None,
                    hash,
                    None,
                    false,
                )
                .await
                .unwrap();
                if safe {
                    mark_local_media_as_safe(&db, id, true).await.unwrap();
                }
            }

            let txn = db.begin().await.unwrap();
            // Quarantine by id: m2 is protected and skipped.
            let n = quarantine_local_media_txn(
                &txn,
                &["m1".to_owned(), "m2".to_owned()],
                &[],
                Some("@admin:example.org"),
            )
            .await
            .unwrap();
            assert_eq!(n, 1);
            txn.commit().await.unwrap();

            let m1 = get_local_media(&db, "m1").await.unwrap().unwrap();
            assert_eq!(m1.quarantined_by.as_deref(), Some("@admin:example.org"));
            let m2 = get_local_media(&db, "m2").await.unwrap().unwrap();
            assert_eq!(m2.quarantined_by, None);
            assert!(m2.safe_from_quarantine);

            // Stream: one row at stream_id 1 (seeded allocator starts at 0).
            let current = get_current_quarantined_media_stream_id(&db).await.unwrap();
            assert_eq!(current, 1);
            let changes = get_quarantined_media_changes(&db, "master", 0, current, 10)
                .await
                .unwrap();
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].stream_id, 1);
            assert_eq!(changes[0].origin, None);
            assert_eq!(changes[0].media_id, "m1");
            assert!(changes[0].quarantined);
            assert_eq!(changes[0].instance_name, "master");

            // Hash quarantine: m3 has no hash so it is not touched by the
            // hash pass; m1's hash hits m1 again (duplicate stream row is
            // allowed, Synapse comment on quarantined_media_changes).
            let txn = db.begin().await.unwrap();
            let n = quarantine_local_media_txn(&txn, &[], &["h1".to_owned()], Some("system"))
                .await
                .unwrap();
            // m1 already quarantined: the UPDATE still touches it (PG/SQLite
            // UPDATE matches), mirroring Synapse's RETURNING-driven count.
            assert_eq!(n, 1);
            txn.commit().await.unwrap();

            // Unquarantine by id (never blocked by safe_from_quarantine).
            let txn = db.begin().await.unwrap();
            let n =
                quarantine_local_media_txn(&txn, &["m1".to_owned(), "m2".to_owned()], &[], None)
                    .await
                    .unwrap();
            assert_eq!(n, 2);
            txn.commit().await.unwrap();
            let m1 = get_local_media(&db, "m1").await.unwrap().unwrap();
            assert_eq!(m1.quarantined_by, None);

            let current = get_current_quarantined_media_stream_id(&db).await.unwrap();
            // ids: 1 = quarantine m1, 2 = hash-h1 pass (m1 again), 3..4 =
            // unquarantine m1 + m2 (RETURNING order decides which is which).
            assert_eq!(current, 4);
            let changes = get_quarantined_media_changes(&db, "master", 1, current, 10)
                .await
                .unwrap();
            assert_eq!(changes.len(), 3);
            assert_eq!(changes[0].stream_id, 2);
            assert_eq!(changes[0].media_id, "m1");
            assert!(changes[0].quarantined);
            let mut tail: Vec<(String, bool)> = changes[1..]
                .iter()
                .map(|c| (c.media_id.clone(), c.quarantined))
                .collect();
            tail.sort();
            assert_eq!(
                tail,
                vec![("m1".to_owned(), false), ("m2".to_owned(), false),]
            );

            // Paging: (from_id, to_id] semantics.
            let changes = get_quarantined_media_changes(&db, "master", 1, 2, 10)
                .await
                .unwrap();
            assert_eq!(changes.len(), 1);
            let changes = get_quarantined_media_changes(&db, "master", 2, 1, 10)
                .await
                .unwrap();
            assert!(changes.is_empty());
            let changes = get_quarantined_media_changes(&db, "master", 0, current, 2)
                .await
                .unwrap();
            assert_eq!(changes.len(), 2);

            // Allocator: max allocated tracks the seeded row.
            let allocated = get_max_allocated_quarantined_media_stream_id(&db)
                .await
                .unwrap();
            assert_eq!(allocated, 4);
        });
    }

    #[test]
    fn quarantine_remote_txn_stream() {
        block_on(async {
            let db = test_db().await;
            store_cached_remote_media(
                &db,
                "origin.example.org",
                "r1",
                "image/png",
                1,
                ms(0),
                None,
                "f1",
                Some("hash-r"),
                false,
            )
            .await
            .unwrap();
            store_cached_remote_media(
                &db,
                "origin.example.org",
                "r2",
                "image/png",
                1,
                ms(0),
                None,
                "f2",
                None,
                false,
            )
            .await
            .unwrap();

            let txn = db.begin().await.unwrap();
            let n = quarantine_remote_media_txn(
                &txn,
                &[("origin.example.org".to_owned(), "r2".to_owned())],
                &["hash-r".to_owned()],
                Some("@admin:example.org"),
            )
            .await
            .unwrap();
            assert_eq!(n, 2); // r2 by id + r1 by hash
            txn.commit().await.unwrap();

            let r1 = get_cached_remote_media(&db, "origin.example.org", "r1")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r1.quarantined_by.as_deref(), Some("@admin:example.org"));
            let r2 = get_cached_remote_media(&db, "origin.example.org", "r2")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r2.quarantined_by.as_deref(), Some("@admin:example.org"));

            let changes = get_quarantined_media_changes(&db, "master", 0, 2, 10)
                .await
                .unwrap();
            assert_eq!(changes.len(), 2);
            assert_eq!(changes[0].origin.as_deref(), Some("origin.example.org"));
            // Stream order follows the UPDATE passes: r2 by id first, then
            // r1 by hash.
            assert_eq!(changes[0].media_id, "r2");
            assert_eq!(changes[1].media_id, "r1");

            // Unquarantine.
            let txn = db.begin().await.unwrap();
            let n = quarantine_remote_media_txn(
                &txn,
                &[("origin.example.org".to_owned(), "r1".to_owned())],
                &[],
                None,
            )
            .await
            .unwrap();
            assert_eq!(n, 1);
            txn.commit().await.unwrap();
            assert_eq!(
                get_current_quarantined_media_stream_id(&db).await.unwrap(),
                3
            );
        });
    }

    #[test]
    fn quarantine_txn_rolls_back_with_the_caller() {
        block_on(async {
            let db = test_db().await;
            store_local_media(
                &db,
                "m1",
                "image/png",
                ms(0),
                None,
                1,
                "@u:example.org",
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap();

            let txn = db.begin().await.unwrap();
            let n = quarantine_local_media_txn(&txn, &["m1".to_owned()], &[], Some("system"))
                .await
                .unwrap();
            assert_eq!(n, 1);
            drop(txn); // rollback: quarantine AND allocator bump are lost

            let m1 = get_local_media(&db, "m1").await.unwrap().unwrap();
            assert_eq!(m1.quarantined_by, None);
            assert_eq!(
                get_current_quarantined_media_stream_id(&db).await.unwrap(),
                0
            );
            assert_eq!(
                get_max_allocated_quarantined_media_stream_id(&db)
                    .await
                    .unwrap(),
                0
            );

            // The next allocation is id 1 again — a rollback gives ids back.
            let txn = db.begin().await.unwrap();
            quarantine_local_media_txn(&txn, &["m1".to_owned()], &[], Some("system"))
                .await
                .unwrap();
            txn.commit().await.unwrap();
            assert_eq!(
                get_current_quarantined_media_stream_id(&db).await.unwrap(),
                1
            );
        });
    }

    #[test]
    fn stream_ids_are_gapless_across_transactions() {
        block_on(async {
            let db = test_db().await;
            store_local_media(
                &db,
                "a",
                "t",
                ms(0),
                None,
                1,
                "@u:example.org",
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap();
            store_local_media(
                &db,
                "b",
                "t",
                ms(0),
                None,
                1,
                "@u:example.org",
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap();
            let txn = db.begin().await.unwrap();
            let n = quarantine_local_media_txn_with_instance(
                &txn,
                &["a".to_owned(), "b".to_owned()],
                &[],
                Some("system"),
                "writer-2",
            )
            .await
            .unwrap();
            assert_eq!(n, 2);
            txn.commit().await.unwrap();

            let changes = get_quarantined_media_changes(&db, "writer-2", 0, 2, 10)
                .await
                .unwrap();
            assert_eq!(
                changes.iter().map(|c| c.stream_id).collect::<Vec<_>>(),
                vec![1, 2]
            );
            assert!(changes.iter().all(|c| c.instance_name == "writer-2"));
        });
    }

    #[test]
    fn local_media_ids_skip_profiles_and_recent_media() {
        block_on(async {
            let db = test_db().await;
            // Old, never accessed, plain: eligible.
            store_local_media(
                &db,
                "old-plain",
                "image/png",
                ms(1_000),
                None,
                10,
                "@a:example.org",
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap();
            // Recently accessed: not eligible even though old.
            store_local_media(
                &db,
                "recent",
                "image/png",
                ms(1_000),
                None,
                10,
                "@a:example.org",
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap();
            // Quarantined: skipped unless asked for.
            store_local_media(
                &db,
                "quarantined",
                "image/png",
                ms(1_000),
                None,
                10,
                "@a:example.org",
                None,
                None,
                Some("admin"),
                false,
            )
            .await
            .unwrap();

            // `keep_profiles` probes avatar_url = 'mxc://example.org/' || id.
            db.execute_unprepared(
                "CREATE TABLE IF NOT EXISTS profiles (
                     user_id TEXT, displayname TEXT, avatar_url TEXT
                 )",
            )
            .await
            .unwrap();
            db.execute_unprepared(
                "CREATE TABLE IF NOT EXISTS room_memberships (
                     room_id TEXT, user_id TEXT, membership TEXT, avatar_url TEXT
                 )",
            )
            .await
            .unwrap();
            db.execute_unprepared(
                "CREATE TABLE IF NOT EXISTS user_directory (
                     user_id TEXT, displayname TEXT, avatar_url TEXT
                 )",
            )
            .await
            .unwrap();
            db.execute_unprepared(
                "CREATE TABLE IF NOT EXISTS room_stats_state (
                     room_id TEXT, avatar TEXT
                 )",
            )
            .await
            .unwrap();
            db.execute_unprepared(
                "INSERT INTO profiles (user_id, displayname, avatar_url)
                 VALUES ('@a:example.org', NULL, 'mxc://example.org/old-plain')",
            )
            .await
            .unwrap();
            db.execute_unprepared("UPDATE local_media_repository SET last_access_ts = 1700000009000 WHERE media_id = 'recent'")
                .await
                .unwrap();

            let eligible =
                get_local_media_ids(&db, "example.org", ms(5_000), 0, true, false, false)
                    .await
                    .unwrap();
            // `old-plain` is a profile avatar, `recent` was accessed after the
            // cutoff, `quarantined` is quarantined: nothing qualifies.
            assert!(eligible.is_empty(), "{eligible:?}");

            let mut eligible =
                get_local_media_ids(&db, "example.org", ms(5_000), 0, false, true, false)
                    .await
                    .unwrap();
            eligible.sort();
            // Without the profile / quarantine guards the two never-accessed
            // rows qualify; `recent` is past the cutoff on last_access_ts.
            assert_eq!(
                eligible,
                vec!["old-plain".to_owned(), "quarantined".to_owned()]
            );
        });
    }
}
