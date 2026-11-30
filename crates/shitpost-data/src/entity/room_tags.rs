//! `room_tags` — see `docs/design/schema-account_data.json` and
//! `synapse/storage/schema/main`.
//!
//! Primary key: (user_id, room_id, tag) — Synapse's `room_tag_uniqueness`
//! UNIQUE constraint. The table has no stream_id column; tag mutations bump
//! `room_tags_revisions.stream_id` so the account_data stream can report
//! `m.tag` changes.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_tags")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Room tagged.
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Tag name (e.g. `m.favourite`).
    #[sea_orm(primary_key)]
    pub tag: String,
    /// JSON object, typically `{"order": <float>}`, as JSON text.
    pub content: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
