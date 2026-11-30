//! `event_to_state_groups` — see `docs/design/schema-state.json` and
//! `synapse/storage/schema/main` (`full.sql.postgres:397-400`).
//!
//! Maps a persisted event to the state group that describes the state at that
//! event. The STATE domain is the sole owner (placement.json); persist calls
//! `state::upsert_event_to_state_group` inside its transaction.
//!
//! Primary key: `event_id` (Synapse `event_to_state_groups` UNIQUE event_id).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_to_state_groups")]
pub struct Model {
    /// The event. PK.
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// State group at that event.
    pub state_group: Idx,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
