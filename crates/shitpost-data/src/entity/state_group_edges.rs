//! `state_group_edges` — see `docs/design/schema-state.json` and
//! `synapse/storage/schema/state` (`full_schemas/72/full.sql.postgres:1-4`).
//!
//! Delta chain of state groups: (state_group -> prev_state_group). A state
//! group with no edge row is a "full" group (its rows in
//! [`super::state_groups_state`] are the whole state).
//!
//! Primary key: `(state_group, prev_state_group)` — mirrors Synapse's
//! `state_group_edges_unique_idx` UNIQUE (Synapse declares no PRIMARY KEY).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "state_group_edges")]
pub struct Model {
    /// The delta state group. PK part.
    #[sea_orm(primary_key)]
    pub state_group: Idx,
    /// Its predecessor in the chain. PK part.
    #[sea_orm(primary_key)]
    pub prev_state_group: Idx,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
