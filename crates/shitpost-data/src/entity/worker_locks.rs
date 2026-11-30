//! `worker_locks` — see `docs/design/schema-streams.json` and
//! `synapse/storage/schema/main/delta/59/15locks.sql`.
//!
//! Best-effort distributed mutex across the 16 binaries
//! (storage/databases/main/lock.py). A lock is identified by
//! (lock_name, lock_key); the holder is (instance_name, token) with a
//! `last_renewed_ts` lease. Advisory ONLY: correctness always comes from
//! in-transaction row locks and unique constraints. Never CS-visible.
//!
//! Primary key: (lock_name, lock_key) — Synapse keys this table by
//! `worker_locks_key UNIQUE (lock_name, lock_key)` alone.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "worker_locks")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub lock_name: String,
    #[sea_orm(primary_key)]
    pub lock_key: String,
    /// Debug only; Synapse never reads it. Not unique across restarts.
    pub instance_name: String,
    /// Random string minted per acquire; used to detect theft after timeout.
    pub token: String,
    /// Unix ms of last renewal. Stale when older than the 2 minute timeout.
    pub last_renewed_ts: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
