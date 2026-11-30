//! `current_state_events` — see `docs/design/schema-state.json` and
//! `synapse/storage/schema/main` (`full.sql.postgres:106-112`).
//!
//! The room's current state: one row per (room_id, type, state_key).
//! [`crate::repo::state::update_current_state`] is the ONLY writer (persist
//! applies the state delta in its transaction). `membership` is denormalized
//! from member-event content like Synapse for the membership scans.
//! `event_stream_ordering` is a SOFT reference to `events.stream_ordering`
//! (placement.json: no FK, no `event_stream_ordering2`).
//!
//! Primary key: `event_id` (Synapse `current_state_events_event_id_key`
//! UNIQUE); the natural key (room_id, type, state_key) carries its own UNIQUE
//! index. SeaORM marks the single-column key as PK so upsert conflict targets
//! resolve — an ORM-level mapping only.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "current_state_events")]
pub struct Model {
    /// Current state event id. PK (Synapse UNIQUE).
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// Room id.
    pub room_id: String,
    /// State event type. SQL column is the reserved word `type`.
    #[sea_orm(column_name = "type")]
    pub event_type: String,
    /// State key ("" for non-member state events).
    pub state_key: String,
    /// Denormalized membership for member events; NULL otherwise.
    pub membership: Option<String>,
    /// Soft reference to `events.stream_ordering` (no FK).
    pub event_stream_ordering: Option<Idx>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
