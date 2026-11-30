//! `events` — see `docs/design/schema-events.json` and
//! `synapse/storage/schema/main`.
//!
//! One row per persisted PDUs' index entry; the PDU body lives in
//! [`super::event_json`]. Local persist always writes `outlier = false` and
//! `rejection_reason = NULL` (RESOLVED.md `events-rejection-outlier`); both
//! columns are kept for Synapse stream-SQL parity
//! (`NOT outlier AND rejection_reason IS NULL` ports verbatim).
//!
//! Synapse's `content`, `unrecognized_keys`, `processed` columns are dropped
//! (local-only cut, schema-events.json): content lives only in
//! `event_json.json`. `stream_ordering` is allocated from the
//! `events_stream_seq` row of `stream_sequences` (or the backfill sequence's
//! negatives) inside the persist transaction — never a process-local counter.
//!
//! Primary key: `event_id` (Synapse `events_event_id_key` UNIQUE). SeaORM
//! wants one PK column; `stream_ordering` carries its own UNIQUE index.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "events")]
pub struct Model {
    /// Synapse order (depth-then-persist order within the DAG).
    pub topological_ordering: i64,
    /// Event id. PK.
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// `m.room.*` type. The SQL column is the reserved word `type`
    /// (Synapse's name); the Rust field avoids the raw identifier.
    #[sea_orm(column_name = "type")]
    pub event_type: String,
    /// Room id.
    pub room_id: String,
    /// Kept for Synapse stream-SQL parity; local persist writes `false`.
    pub outlier: bool,
    /// DAG depth.
    pub depth: i64,
    /// `origin_server_ts` of the event (unix ms).
    pub origin_server_ts: Option<Ts>,
    /// Local receive time (unix ms).
    pub received_ts: Option<Ts>,
    /// Sender MXID.
    pub sender: Option<String>,
    /// Whether `content` had a url (the partial index predicate).
    pub contains_url: Option<bool>,
    /// MultiWriter writer label (Synapse delta/59-era), nullable like
    /// Synapse's DDL; writers always set it. Nothing CS-visible reads it.
    pub instance_name: Option<String>,
    /// Position on the events stream (backfill is negative). UNIQUE.
    pub stream_ordering: Option<Idx>,
    /// Set only for state events.
    pub state_key: Option<String>,
    /// Kept for Synapse stream-SQL parity; local persist writes `NULL` and
    /// `mark_event_rejected_txn` is the only writer of a non-NULL value.
    pub rejection_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
