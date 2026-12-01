//! `user_idp_groups` — group memberships an account currently holds from an
//! identity provider.
//!
//! Schema: `docs/design/identity-federation.md`, migration
//! `0230_identity.sql`. Reconciled (replaced) on every login with the groups
//! the IdP reports, so a group removed at the IdP is gone on the next login.
//!
//! Primary key: (user_id, provider, group_id). No foreign keys (Synapse
//! parity); the account-deletion cascade is repository-level.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "user_idp_groups")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Provider namespace.
    #[sea_orm(primary_key)]
    pub provider: String,
    /// Group value as the IdP reports it.
    #[sea_orm(primary_key)]
    pub group_id: String,
    /// When the membership was last granted, Unix ms.
    pub granted_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// Reverse of the composite join in `group_permissions`: memberships point at
/// the ACL rows their provider and group select.
impl Related<super::group_permissions::Entity> for Entity {
    fn to() -> RelationDef {
        <super::group_permissions::Entity as Related<Entity>>::to().rev()
    }
}
