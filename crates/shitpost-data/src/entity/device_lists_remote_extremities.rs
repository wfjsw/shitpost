//! `device_lists_remote_extremeties` — see `docs/design/schema-devices.json`
//! and `synapse/storage/schema/main`.
//!
//! The SQL table keeps Synapse's spelling ("extremeties") so storage SQL stays
//! comparable with the reference; the module name is the corrected spelling
//! declared by `entity/mod.rs`. `table_name` below maps them.
//!
//! Natural key: `UNIQUE (user_id)` (Synapse unique index
//! `device_lists_remote_extremeties_unique_idx`). Synapse has no PRIMARY KEY;
//! the entity declares `user_id` as the primary key so rows are addressable
//! through SeaORM.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "device_lists_remote_extremeties")]
pub struct Model {
    /// Remote MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Remote device-list stream id. TEXT on purpose: remote stream ids are
    /// not local integers (Synapse coerces int -> str when writing). The type
    /// is load-bearing; do not "fix" it to BIGINT.
    pub stream_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
