//! `user_threepids` — third-party identifiers bound to a local account.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `storage/schema/main/full_schemas/72/full.sql.postgres:935-941` plus
//! deltas `17/user_threepids`, `22/user_threepids_unique`,
//! `37/user_threepids` (email addresses stored lowercased).
//!
//! Primary key: (medium, address) — Synapse's `CONSTRAINT medium_address
//! UNIQUE`. A 3pid maps to at most one account; `user_id` is the mapped MXID.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_threepids")]
pub struct Model {
    /// Full MXID the 3pid is bound to.
    pub user_id: String,
    /// `'email' | 'msisdn'`.
    #[sea_orm(primary_key)]
    pub medium: String,
    /// Normalized address (email lowercased).
    #[sea_orm(primary_key)]
    pub address: String,
    /// Unix ms.
    pub validated_at: Ts,
    /// Unix ms.
    pub added_at: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
