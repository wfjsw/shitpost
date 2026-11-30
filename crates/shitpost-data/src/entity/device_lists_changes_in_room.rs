//! `device_lists_changes_in_room` — see `docs/design/schema-devices.json` and
//! `synapse/storage/schema/main`.
//!
//! Natural key: `UNIQUE (stream_id, room_id)` (Synapse unique index
//! `device_lists_changes_in_stream_id`). Synapse has no PRIMARY KEY; the
//! entity declares the unique pair as a composite primary key so rows are
//! addressable through SeaORM.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "device_lists_changes_in_room")]
pub struct Model {
    pub user_id: String,
    pub device_id: String,
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Matches the corresponding `device_lists_stream.stream_id` for the same
    /// device update (all rooms for one update share the stream_id).
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    /// MultiWriterIdGenerator writer name (Synapse delta 85/02).
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
