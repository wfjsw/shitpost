//! `remote_media_cache_thumbnails` — see
//! `docs/design/schema-media.json` and `synapse/storage/schema/main`.
//!
//! Primary key: (media_origin, media_id, thumbnail_width, thumbnail_height,
//! thumbnail_type, thumbnail_method) — Synapse's
//! `remote_media_repository_thumbn_media_origin_id_width_height_met` UNIQUE
//! constraint (method is part of the key, delta/58/07).
//!
//! Kept as EMPTY schema (docs/design/RESOLVED.md overbuilt-surfaces). Synapse
//! dropped the media_id index in delta/32; the composite unique key serves
//! the delete-by-media lookups.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "remote_media_cache_thumbnails")]
pub struct Model {
    /// Origin homeserver name.
    #[sea_orm(primary_key)]
    pub media_origin: String,
    /// Media id at the origin.
    #[sea_orm(primary_key)]
    pub media_id: String,
    /// Requested width.
    #[sea_orm(primary_key)]
    pub thumbnail_width: i32,
    /// Requested height.
    #[sea_orm(primary_key)]
    pub thumbnail_height: i32,
    /// MIME type of the thumbnail.
    #[sea_orm(primary_key)]
    pub thumbnail_type: String,
    /// `crop` | `scale` | `animated`.
    #[sea_orm(primary_key)]
    pub thumbnail_method: String,
    /// Byte length of the thumbnail file.
    pub thumbnail_length: Option<i32>,
    /// On-disk object id for this thumbnail (NOT NULL; Synapse always
    /// stores one — insertion-only via upsert `insertion_values`).
    pub filesystem_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
