//! `users_pending_deactivation` — queue of accounts whose rooms/devices must
//! still be cleaned up after `deactivateAccount`.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `delta/48/deactivated_users.sql:42` (also
//! `full.sql.postgres:961-963`). Durable form of Synapse's user-parter work
//! list (the parter loop itself is a process, not in-process state).
//!
//! Synapse has NO primary key and NO unique on this table (its own comment
//! on `del_user_pending_deactivation` records that duplicate rows have ended
//! up in it). The DDL matches: no PK, no unique. The entity marks
//! `user_id` as the natural key for SeaORM's row model only; the repository
//! never relies on uniqueness here — `add_*` is a plain insert and `del_*`
//! deletes every matching row.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "users_pending_deactivation")]
pub struct Model {
    /// Full MXID. Natural key for the row model only — the table itself is
    /// intentionally non-unique (Synapse parity).
    #[sea_orm(primary_key)]
    pub user_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
