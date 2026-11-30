//! `device_lists_remote_cache` — see `docs/design/schema-devices.json` and
//! `synapse/storage/schema/main`.
//!
//! Natural key: `UNIQUE (user_id, device_id)` (Synapse unique index
//! `device_lists_remote_cache_unique_id`). Synapse has no PRIMARY KEY; the
//! entity declares the unique pair as a composite primary key so rows are
//! addressable through SeaORM.
//!
//! Federation is out of scope: nothing CS-visible writes this table today. The
//! seam is carried whole (schema + repo) rather than half-present — see
//! `docs/design/impl-plan.json`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "device_lists_remote_cache")]
pub struct Model {
    /// Remote MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub device_id: String,
    /// JSON-encoded device dict (device_keys-shaped), stored as TEXT like
    /// Synapse (`content text NOT NULL`).
    pub content: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
