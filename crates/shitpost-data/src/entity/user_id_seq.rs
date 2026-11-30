//! `user_id_seq` — durable monotonic allocator for numeric MXC localparts
//! (`generate_user_id`).
//!
//! Divergence: Synapse uses a bare PostgreSQL SEQUENCE
//! (`full.sql.postgres:905-910`, `delta/58/11user_id_seq.py`); we use a
//! one-row counter so the same allocation works on PostgreSQL, MySQL and
//! SQLite. Allocation happens inside the registering transaction (an atomic
//! `last_allocated = last_allocated + 1` bump — the rollback-safe form of
//! Synapse's `IdGenerator`).
//!
//! Primary key: (id) — the singleton row is `id = 0`; `last_allocated`
//! holds the last value handed out.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_id_seq")]
pub struct Model {
    /// Singleton row: always 0.
    #[sea_orm(primary_key)]
    pub id: Idx,
    /// Last value handed out by [`crate::repo::accounts::generate_user_id`].
    #[sea_orm(default_value = 0)]
    pub last_allocated: Idx,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
