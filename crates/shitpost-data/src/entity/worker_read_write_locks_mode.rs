//! `worker_read_write_locks_mode` — see `docs/design/schema-streams.json` and
//! `synapse/storage/schema/main/delta/79/03_read_write_locks_triggers.sql.postgres`.
//!
//! The mode a (lock_name, lock_key) is currently held in: read or write,
//! never both. Exactly one row per held lock (Synapse
//! `worker_read_write_locks_mode_key UNIQUE (lock_name, lock_key)`); the
//! redundant UNIQUE (lock_name, lock_key, write_lock) exists so the FK from
//! the holders table can be composite. We carry neither FK (no FOREIGN
//! KEYs): `repo::streams::worker_read_write_locks` writes this row in the
//! same transaction as the holder row, including the delete-time token
//! rematch of delta/80/04.
//!
//! Primary key: (lock_name, lock_key).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "worker_read_write_locks_mode")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub lock_name: String,
    #[sea_orm(primary_key)]
    pub lock_key: String,
    /// true = write mode, false = read mode.
    pub write_lock: bool,
    /// Token of a currently holding instance (see repo/streams.rs).
    pub token: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
