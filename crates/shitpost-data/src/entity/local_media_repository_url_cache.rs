//! `local_media_repository_url_cache` — see
//! `docs/design/schema-media.json` and `synapse/storage/schema/main`.
//!
//! Primary key: (url, download_ts) — the history-aware URL-preview cache
//! generation key. Synapse declares no PRIMARY KEY and only a plain
//! `local_media_repository_url_cache_by_url_download_ts` index (a second
//! store with the same download_ts is a plain insert, not an upsert); the
//! entity still marks the pair as its key so the model has an identity.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

use super::Ts;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "local_media_repository_url_cache")]
pub struct Model {
    /// URL being previewed (query string as given after allow-list checks).
    #[sea_orm(primary_key)]
    pub url: String,
    /// HTTP response code of the preview download; 2xx is a cache hit.
    pub response_code: Option<i32>,
    /// ETag header of the preview response. Written by `store_url_cache`.
    pub etag: Option<String>,
    /// Absolute Unix-ms expiry; indexed for the expire-url-cache job.
    pub expires_ts: Option<Ts>,
    /// JSON-encoded Open Graph payload returned to the client (TEXT on every
    /// backend, matching Synapse).
    pub og: Option<String>,
    /// `local_media_repository.media_id` of the cached preview image.
    pub media_id: Option<String>,
    /// Unix ms when the preview was fetched; part of the history key.
    /// Required here (it is half of the entity's identity key); the DDL
    /// column stays nullable like Synapse and `store_url_cache` always
    /// writes it.
    #[sea_orm(primary_key)]
    pub download_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
