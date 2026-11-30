//! `state_groups_state` — see `docs/design/schema-state.json` and
//! `synapse/storage/schema/state` (`full_schemas/72/full.sql.postgres:16-22`).
//!
//! The state entries of a state group: full rows for a "full" group, or the
//! delta rows for a delta group (combined with the `state_group_edges`
//! chain). One row per (state_group, type, state_key).
//!
//! Primary key: `(state_group, type, state_key)` — ORM identity only (Synapse
//! declares NO PRIMARY KEY here; `state_groups_state_type_idx` is a plain
//! index). The insert shape makes the triple unique.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "state_groups_state")]
pub struct Model {
    /// State group id. PK part.
    #[sea_orm(primary_key)]
    pub state_group: Idx,
    /// Room id.
    pub room_id: String,
    /// State event type. SQL column is the reserved word `type`. PK part.
    #[sea_orm(primary_key, column_name = "type")]
    pub event_type: String,
    /// State key. PK part.
    #[sea_orm(primary_key)]
    pub state_key: String,
    /// The state event id at this entry (NULL never happens; the column is
    /// NOT NULL in Synapse — kept NOT NULL here too).
    pub event_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
