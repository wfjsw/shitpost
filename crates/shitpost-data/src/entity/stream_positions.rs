//! `stream_positions` — see `docs/design/schema-streams.json` and
//! `synapse/storage/schema/main/delta/58/18stream_positions.sql`.
//!
//! Durable multi-writer stream bookkeeping: one row per
//! (stream_name, instance_name) recording the highest stream id that writer
//! has committed. Updated in the same transaction as the stream's rows so
//! the position never advances past a hole the writer still owns
//! (MultiWriterIdGenerator._update_stream_positions_table_txn).
//!
//! Primary key: (stream_name, instance_name) — Synapse keys this table by
//! `stream_positions_idx UNIQUE (stream_name, instance_name)` alone.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "stream_positions")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub stream_name: String,
    #[sea_orm(primary_key)]
    pub instance_name: String,
    /// Monotonic in the direction of the stream (downward for backfill).
    pub stream_id: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
