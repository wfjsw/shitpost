//! `idp_groups` — catalogue of groups reported by an identity provider.
//!
//! Schema: `docs/design/identity-federation.md`, migration
//! `0230_identity.sql`. One row per `(provider, group_id)`; the row exists so a
//! group can carry a display name and the ACL rows have a target that survives
//! users leaving and rejoining.
//!
//! Primary key: (provider, group_id). No foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "idp_groups")]
pub struct Model {
    /// Provider namespace, e.g. `oidc:https://idp.example.org`.
    #[sea_orm(primary_key)]
    pub provider: String,
    /// Group value exactly as the IdP reports it.
    #[sea_orm(primary_key)]
    pub group_id: String,
    /// Human-readable label (falls back to `group_id`).
    pub display_name: String,
    /// Unix ms.
    pub created_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
