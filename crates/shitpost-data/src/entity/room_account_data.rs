//! `room_account_data` — see `docs/design/schema-account_data.json` and
//! `synapse/storage/schema/main`.
//!
//! Primary key: (user_id, room_id, account_data_type) — Synapse's
//! `room_account_data_uniqueness` UNIQUE constraint; the table has no
//! surrogate id. `m.tag` account data is NOT stored here (tags live in
//! `room_tags`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_account_data")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Room this data is scoped to.
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// e.g. `m.fully_read`.
    #[sea_orm(primary_key)]
    pub account_data_type: String,
    /// Account-data stream id (multi-writer allocator).
    pub stream_id: Idx,
    /// JSON object content, stored as JSON text (Synapse TEXT).
    pub content: String,
    /// MultiWriterIdGenerator writer label. Nullable like Synapse.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
