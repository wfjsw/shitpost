//! `worker_read_write_locks` — see `docs/design/schema-streams.json` and
//! `synapse/storage/schema/main/delta/79/03_read_write_locks_triggers.sql`.
//!
//! Holders of a read/write distributed lock: many readers xor one writer per
//! (lock_name, lock_key). Synapse enforces the xor with mutual FKs against
//! `worker_read_write_locks_mode` plus a partial UNIQUE
//! (lock_name, lock_key) WHERE write_lock; we carry no FKs and no partial
//! index in the portable DDL, so `repo::streams::worker_read_write_locks`
//! maintains the mode row in the same transaction and makes its upsert the
//! acquire's serialization point. Advisory ONLY — see `worker_locks`.
//!
//! Primary key: (lock_name, lock_key, token) — Synapse keys this table by
//! `worker_read_write_locks_key UNIQUE (lock_name, lock_key, token)` alone.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "worker_read_write_locks")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub lock_name: String,
    #[sea_orm(primary_key)]
    pub lock_key: String,
    #[sea_orm(primary_key)]
    pub token: String,
    /// Debug only; Synapse never reads it. Not unique across restarts.
    pub instance_name: String,
    /// true = write lock, false = read lock.
    pub write_lock: bool,
    /// Unix ms of last renewal. Stale when older than the 2 minute timeout.
    pub last_renewed_ts: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
