//! `local_media_repository_thumbnails` — see
//! `docs/design/schema-media.json` and `synapse/storage/schema/main`.
//!
//! Primary key: (media_id, thumbnail_width, thumbnail_height, thumbnail_type,
//! thumbnail_method) — Synapse's
//! `local_media_repository_thumbn_media_id_width_height_method_key` UNIQUE
//! constraint (added by delta/58/07 so two methods of the same geometry cannot
//! overwrite one another).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "local_media_repository_thumbnails")]
pub struct Model {
    /// FK-less reference to `local_media_repository.media_id`.
    #[sea_orm(primary_key)]
    pub media_id: String,
    /// Requested width.
    #[sea_orm(primary_key)]
    pub thumbnail_width: i32,
    /// Requested height.
    #[sea_orm(primary_key)]
    pub thumbnail_height: i32,
    /// MIME type of the thumbnail (e.g. `image/jpeg`).
    #[sea_orm(primary_key)]
    pub thumbnail_type: String,
    /// `crop` | `scale` | `animated`.
    #[sea_orm(primary_key)]
    pub thumbnail_method: String,
    /// Byte length of the thumbnail file.
    pub thumbnail_length: Option<i64>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
