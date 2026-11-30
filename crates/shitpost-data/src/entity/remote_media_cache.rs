//! `remote_media_cache` — see `docs/design/schema-media.json` and
//! `synapse/storage/schema/main`.
//!
//! Primary key: (media_origin, media_id) — Synapse's
//! `remote_media_cache_media_origin_media_id_key` UNIQUE constraint.
//!
//! Kept as EMPTY schema (docs/design/RESOLVED.md overbuilt-surfaces): no CS
//! path writes it today — remote mxc is a M_NOT_FOUND seam. The entity and
//! repository exist for the future fetch path and the purge loop.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

use super::Ts;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "remote_media_cache")]
pub struct Model {
    /// Origin homeserver name (mxc://<origin>/<id>).
    #[sea_orm(primary_key)]
    pub media_origin: String,
    /// Media id at the origin.
    #[sea_orm(primary_key)]
    pub media_id: String,
    /// Content-Type as reported by the origin.
    pub media_type: Option<String>,
    /// Unix ms when the cache entry was written.
    pub created_ts: Option<Ts>,
    /// Filename as reported by the origin.
    pub upload_name: Option<String>,
    /// Byte length of the cached content.
    pub media_length: Option<i64>,
    /// On-disk object id (unlike local media this is NOT the media_id).
    pub filesystem_id: String,
    /// Unix ms of last served access (Synapse delta 33).
    pub last_access_ts: Option<Ts>,
    /// NULL = not quarantined; otherwise the quarantining user or `system`.
    pub quarantined_by: Option<String>,
    /// Authenticated-media flag mirrored from fetch policy (delta 86).
    pub authenticated: bool,
    /// Hex SHA-256 of the content (delta 91).
    pub sha256: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
