//! `user_threepid_id_server` — identity-server bind records for 3pids.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `delta/53/user_threepid_id.sql:36-43`. One row per
//! (user, medium, address, id_server).
//!
//! Primary key: (user_id, medium, address, id_server) — Synapse's
//! `user_threepid_id_server_idx` UNIQUE index.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_threepid_id_server")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub medium: String,
    #[sea_orm(primary_key)]
    pub address: String,
    /// Hostname of the identity server the 3pid is published on.
    #[sea_orm(primary_key)]
    pub id_server: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
