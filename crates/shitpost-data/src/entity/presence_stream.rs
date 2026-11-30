//! `presence_stream` — see `docs/design/schema-ephemeral.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:550`.
//!
//! Durable presence state for CS setPresence/getPresence and /sync presence.
//! Culled to the latest rows per user on write (old rows deleted per-user in
//! the same transaction). Liveness (online-timeout / currently-active ladders)
//! is Redis TTL and is not authoritative; `last_user_sync_ts` /
//! `last_active_ts` are persisted here so timeouts recompute after a process
//! restart.
//!
//! Primary key: Synapse creates NO primary key and NO unique constraint on
//! this table (old rows are culled best-effort on write). `stream_id` is
//! declared here as the SeaORM row identity only — one id is allocated per
//! insert — and must not be read as a Synapse constraint. `Relation` is empty:
//! the schema has no foreign keys (Synapse parity), and cascade deletes are
//! explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

use crate::entity::{Idx, Ts};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "presence_stream")]
pub struct Model {
    /// Presence stream position. The SeaORM row identity (Synapse adds no
    /// constraint).
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    /// Observed user. Not UNIQUE — Synapse culls old rows per user and never
    /// added the constraint.
    pub user_id: String,
    /// `online` | `offline` | `unavailable` | `unknown` (CS PresenceState).
    pub state: String,
    /// Msec. CS `last_active_ago = now - last_active_ts`.
    pub last_active_ts: Ts,
    /// Msec. Written when the user is /sync'ing; offline-timeout recomputation.
    pub last_user_sync_ts: Ts,
    pub status_msg: Option<String>,
    /// True while the user is actively syncing (CS `currently_active`).
    pub currently_active: bool,
    /// Multi-writer stream position bookkeeping (writer instance).
    /// NULL = historic master. Same shape as Synapse 59/12.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
