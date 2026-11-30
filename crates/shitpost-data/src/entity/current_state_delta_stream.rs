//! `current_state_delta_stream` — see `docs/design/schema-state.json` and
//! `synapse/storage/schema/main` (`full.sql.postgres:97-104`).
//!
//! The current-state change stream, one row per (stream_id, type, state_key)
//! change. Rows are appended by [`crate::repo::state::update_current_state`]
//! inside the persist transaction and consumed by /sync's state-delta
//! computation. `event_id` is NULL for deletions; `prev_event_id` is the
//! event being replaced (NULL when there was none).
//!
//! Primary key: `(stream_id, type, state_key)` — ORM identity only (Synapse
//! has NO PRIMARY KEY and NO UNIQUE here; one persist batch shares one
//! stream_id across the several keys it changed). Lookup indexes:
//! (stream_id), (room_id, stream_id).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "current_state_delta_stream")]
pub struct Model {
    /// Current-state stream position of the change (batch shares one id).
    /// PK part.
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    /// Room id.
    pub room_id: String,
    /// State event type. SQL column is the reserved word `type`. PK part.
    #[sea_orm(primary_key, column_name = "type")]
    pub event_type: String,
    /// State key. PK part.
    #[sea_orm(primary_key)]
    pub state_key: String,
    /// New state event id; NULL when the key was deleted.
    pub event_id: Option<String>,
    /// Event being replaced; NULL when the key did not exist.
    pub prev_event_id: Option<String>,
    /// MultiWriter writer label (Synapse parity); writers always set it.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
