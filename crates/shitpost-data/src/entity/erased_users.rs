//! `erased_users` — marker rows for accounts that requested erasure on
//! deactivate (CS: `deactivateAccount` body `erase=true`).
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `delta/50/erasure_store.sql:36-40` (also `full.sql.postgres:270-272`).
//! Read by every path that would otherwise resurrect erased profile/3pid
//! data.
//!
//! Primary key: (user_id) — Synapse's `erased_users_user` UNIQUE index.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "erased_users")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
