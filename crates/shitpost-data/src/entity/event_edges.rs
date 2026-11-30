//! `event_edges` — room DAG prev-event edges (`is_state` marks state-graph
//! edges). Written on persist; walked by state res and pagination.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:305-310`
//! (`CREATE UNIQUE INDEX event_edges_event_id_prev_event_id_idx ON event_edges
//! (event_id, prev_event_id)`; no PRIMARY KEY is declared). `room_id` is
//! nullable in Synapse.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity). The
//! postgres full schema's `event_edges_event_id_fkey` is deliberately not
//! carried — see `migrations/0400_rooms.sql`.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_edges")]
pub struct Model {
    /// Child event.
    #[sea_orm(primary_key)]
    pub event_id: String,
    /// Parent event.
    #[sea_orm(primary_key)]
    pub prev_event_id: String,
    /// Nullable in Synapse.
    pub room_id: Option<String>,
    /// State-graph edge marker (default false).
    pub is_state: bool,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
