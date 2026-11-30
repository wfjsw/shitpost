//! `local_media_repository` — see `docs/design/schema-media.json` and
//! `synapse/storage/schema/main`.
//!
//! Primary key: `media_id` — Synapse's `local_media_repository_media_id_key`
//! UNIQUE constraint (the table has no PRIMARY KEY in Synapse; the unique
//! spelling is the identity key and the ON CONFLICT target).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

use super::Ts;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "local_media_repository")]
pub struct Model {
    /// Opaque 24-char media id (Synapse `random_string(24)`); the local
    /// filesystem path is derived from it.
    #[sea_orm(primary_key)]
    pub media_id: String,
    /// Content-Type. NULL while a createContent upload is still pending.
    pub media_type: Option<String>,
    /// Byte length. NULL means pending upload.
    pub media_length: Option<i64>,
    /// Unix ms at create/store.
    pub created_ts: Option<Ts>,
    /// Client-supplied filename (Content-Disposition override on download).
    pub upload_name: Option<String>,
    /// Uploader MXID.
    pub user_id: Option<String>,
    /// NULL = not quarantined; otherwise the quarantining user or `system`.
    pub quarantined_by: Option<String>,
    /// Previewed URL when this row came from the URL-preview cache.
    pub url_cache: Option<String>,
    /// Unix ms of last served access; NULL means never accessed.
    pub last_access_ts: Option<Ts>,
    /// Protects the media from quarantine (Synapse delta 58).
    pub safe_from_quarantine: bool,
    /// Requires the authenticated-media endpoints (Synapse delta 86).
    pub authenticated: bool,
    /// Hex SHA-256 of the content (Synapse delta 91).
    pub sha256: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
