//! `group_permissions` — the ACL: which group grants which permission.
//!
//! Schema: `docs/design/identity-federation.md`, migration
//! `0230_identity.sql`. The permission names are the
//! [`shitpost_core::types::Permission`] strings; the column is TEXT so the
//! table stays portable.
//!
//! Primary key: (provider, group_id, permission). No foreign keys.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "group_permissions")]
pub struct Model {
    /// Provider namespace.
    #[sea_orm(primary_key)]
    pub provider: String,
    /// Group value.
    #[sea_orm(primary_key)]
    pub group_id: String,
    /// Permission string (see `Permission::as_str`).
    #[sea_orm(primary_key)]
    pub permission: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// Composite join to the memberships granting this permission. The schema has
/// no foreign keys, so the relation is spelled out by hand.
impl Related<super::user_idp_groups::Entity> for Entity {
    fn to() -> RelationDef {
        use sea_orm::entity::{Identity, RelationType};
        use sea_orm::sea_query::{Alias, ConditionType, IntoIden, TableName, TableRef};

        RelationDef {
            rel_type: RelationType::HasMany,
            from_tbl: TableRef::Table(
                TableName(None, Alias::new(Entity.table_name()).into_iden()),
                None,
            ),
            to_tbl: TableRef::Table(
                TableName(
                    None,
                    Alias::new(super::user_idp_groups::Entity.table_name()).into_iden(),
                ),
                None,
            ),
            from_col: Identity::Binary(Column::Provider.into_iden(), Column::GroupId.into_iden()),
            to_col: Identity::Binary(
                super::user_idp_groups::Column::Provider.into_iden(),
                super::user_idp_groups::Column::GroupId.into_iden(),
            ),
            is_owner: true,
            skip_fk: true,
            on_delete: None,
            on_update: None,
            on_condition: None,
            fk_name: None,
            condition_type: ConditionType::All,
        }
    }
}
