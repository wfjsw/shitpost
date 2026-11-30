//! `device_lists_remote_resync` — see `docs/design/schema-devices.json` and
//! `synapse/storage/schema/main`.
//!
//! Natural key: `UNIQUE (user_id)` (Synapse unique index
//! `device_lists_remote_resync_idx`). Synapse has no PRIMARY KEY; the entity
//! declares `user_id` as the primary key so rows are addressable through
//! SeaORM.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "device_lists_remote_resync")]
pub struct Model {
    /// Remote MXID whose cached device list is stale.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// When the cache was marked stale (unix milliseconds).
    pub added_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
