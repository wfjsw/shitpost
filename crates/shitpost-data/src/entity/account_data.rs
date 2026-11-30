//! `account_data` — see `docs/design/schema-account_data.json` and
//! `synapse/storage/schema/main`.
//!
//! Primary key: (user_id, account_data_type) — Synapse's
//! `account_data_uniqueness` UNIQUE constraint; the table has no surrogate id.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "account_data")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// e.g. `m.direct`, `m.push_rules`, `m.ignored_user_list`.
    #[sea_orm(primary_key)]
    pub account_data_type: String,
    /// Account-data stream id (multi-writer allocator).
    pub stream_id: Idx,
    /// JSON object content, stored as canonical JSON text (Synapse TEXT).
    pub content: String,
    /// MultiWriterIdGenerator writer label. Nullable like Synapse.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
