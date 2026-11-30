//! `stream_sequences` — the per-stream id allocator rows.
//!
//! Extra table (impl-plan `streams` entry; not a Synapse table name): our
//! portable replacement for the Postgres SEQUENCE objects that back
//! MultiWriterIdGenerator (`events_stream_seq`, `cache_invalidation_stream_seq`,
//! ...). Allocation is an `UPDATE ... SET last_id = last_id + n` inside the
//! caller's persist transaction — the row lock serialises allocation per
//! stream, ids commit in allocation order, and a rollback gives the ids back
//! (docs/design/RESOLVED.md `multiwriter-gap-skip`). Backfill allocates
//! downward with the same row lock.
//!
//! Primary key: `stream_name` (the sequence name).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "stream_sequences")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub stream_name: String,
    /// Highest id handed out so far (lowest, for downward streams).
    pub last_id: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
