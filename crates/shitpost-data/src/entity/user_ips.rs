//! `user_ips` — per-user client connection metadata.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `storage/schema/main/full_schemas/72/full.sql.postgres:911-918` plus
//! deltas `16/users`, `33/user_ips_index`, `48`, `49`, `53`.
//!
//! Primary key: (user_id, access_token, ip) — Synapse's
//! `user_ips_user_token_ip_unique_index`. `access_token` is the raw opaque
//! token string (Synapse shape; NOT an FK to `access_tokens.id`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_ips")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Opaque token string used for the request.
    #[sea_orm(primary_key)]
    pub access_token: String,
    pub device_id: Option<String>,
    #[sea_orm(primary_key)]
    pub ip: String,
    pub user_agent: String,
    /// Unix ms.
    pub last_seen: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
