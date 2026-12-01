//! `idp_group_sync` — last completed group reconciliation per account.
//!
//! Schema: `docs/design/identity-federation.md`, migration `0230_identity.sql`.
//! Login refreshes group memberships only when this row is missing or older
//! than `IdpConfig::group_sync_ttl`, so group writes amortise across sessions.
//!
//! Primary key: (user_id, provider). No foreign keys.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "idp_group_sync")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Provider namespace.
    #[sea_orm(primary_key)]
    pub provider: String,
    /// Unix ms of the last reconciliation.
    pub synced_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
