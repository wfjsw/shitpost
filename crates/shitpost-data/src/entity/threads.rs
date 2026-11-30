//! `threads` — see `docs/design/schema-threads.json` and
//! `synapse/storage/schema/main/delta/73/09threads_table.sql:35-48`.
//!
//! Per-room thread tip index: one row per thread root (`thread_id`), holding
//! the latest reply (`latest_event_id`) and its
//! (`topological_ordering`, `stream_ordering`). Written on m.thread relation
//! persist (`EventsStore._handle_event_relations`) and repaired/deleted on
//! redaction of thread replies (`_handle_redact_relations`). Read by
//! `RelationsWorkerStore.get_threads` for GET /rooms/{roomId}/threads
//! recency ordering and pagination. Distinct from `event_relations` (relation
//! DAG, events domain) and from `thread_subscriptions` (out of scope).
//!
//! Primary key: Synapse enforces the natural key with the table-level UNIQUE
//! constraint `threads_uniqueness (room_id, thread_id)` and no PRIMARY KEY;
//! the composite parts are declared `primary_key` here so SeaORM's identity
//! and upsert conflict target are the natural key (the DDL's UNIQUE serves as
//! the conflict target on every backend).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

use crate::entity::Idx;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "threads")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Thread root event ID (`m.thread` `relates_to_id`).
    #[sea_orm(primary_key)]
    pub thread_id: String,
    /// Denormalized ID of the tip reply, ordered by
    /// (topological_ordering, stream_ordering). Written on insert, conflict
    /// update, and redaction repair.
    pub latest_event_id: String,
    /// `events.topological_ordering` of the tip (= event.depth at persist).
    /// Primary recency key for /threads ordering.
    pub topological_ordering: Idx,
    /// `events.stream_ordering` of the tip. Recency tie-breaker.
    pub stream_ordering: Idx,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
