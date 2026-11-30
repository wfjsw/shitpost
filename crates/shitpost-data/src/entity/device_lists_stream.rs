//! `device_lists_stream` — see `docs/design/schema-devices.json` and
//! `synapse/storage/schema/main`.
//!
//! Synapse has NO primary key and NO unique constraint on this table (rows are
//! `(stream_id, user_id, device_id, instance_name)` pokes; older rows for the
//! same `(user_id, device_id)` are deleted when superseded). The entity
//! declares `(stream_id, user_id, device_id)` as a composite primary key so
//! rows are addressable through SeaORM — an ORM-level identity only; the DDL
//! emits Synapse's two non-unique btree indexes and nothing more.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "device_lists_stream")]
pub struct Model {
    /// Allocated by `streams::allocate_stream_ids` (MultiWriterIdGenerator).
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub device_id: String,
    /// MultiWriterIdGenerator writer name (Synapse delta 85/02). Nullable only
    /// for historical rows; writers must always populate it on insert.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
