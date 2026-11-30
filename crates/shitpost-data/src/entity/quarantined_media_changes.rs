//! `quarantined_media_changes` — see `docs/design/schema-media.json` and
//! `synapse/storage/schema/main/delta/94/03_quarantined_media_tracking.sql`.
//!
//! Primary key: `stream_id` — Synapse's real `PRIMARY KEY` (the one table in
//! this domain with one). Ids come from the `quarantined_media_id_seq` row of
//! `stream_sequences`, allocated inside the quarantine transaction; never a
//! process-local counter. Duplicate (origin, media_id, quarantined) rows are
//! possible and harmless (Synapse's own comment on the table).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

use super::Idx;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "quarantined_media_changes")]
pub struct Model {
    /// Position in the quarantined-media stream.
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    /// Name of the writer that sent this (multi-writer stream bookkeeping).
    pub instance_name: String,
    /// Media origin. NULL if local media.
    pub origin: Option<String>,
    /// Media ID at the origin (or the local media_id).
    pub media_id: String,
    /// True if quarantined at this position, false if released.
    pub quarantined: bool,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
