//! `devices` — see `docs/design/schema-devices.json` and
//! `synapse/storage/schema/main`.
//!
//! Natural key: `UNIQUE (user_id, device_id)` (Synapse `device_uniqueness`).
//! Synapse has no PRIMARY KEY on this table; the entity declares the unique
//! pair as a composite primary key so rows are addressable through SeaORM.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "devices")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub device_id: String,
    pub display_name: Option<String>,
    /// Denormalized from `user_ips`; CS `last_seen_ts` is merged from
    /// `user_ips` by the handler, this column backs device expiry.
    pub last_seen: Option<Ts>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// Reserved device ids (cross-signing public keys / appservice /
    /// soft-deactivation). Excluded from every CS read.
    pub hidden: bool,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
