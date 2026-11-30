//! `user_external_ids` — SSO / identity-provider subject to local MXID.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `delta/56/user_external_ids.sql:38-43` (also
//! `full.sql.postgres:895-899`). Written at SSO login/register and by
//! external-id replace.
//!
//! Primary key: (auth_provider, external_id) — Synapse's
//! `UNIQUE (auth_provider, external_id)`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_external_ids")]
pub struct Model {
    /// IdP identifier (Synapse auth provider id).
    #[sea_orm(primary_key)]
    pub auth_provider: String,
    /// Subject as seen by the IdP.
    #[sea_orm(primary_key)]
    pub external_id: String,
    /// Full MXID.
    pub user_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
