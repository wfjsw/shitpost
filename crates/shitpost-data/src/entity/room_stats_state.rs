//! `room_stats_state` — derived current-state summary fields for room stats
//! (name, join_rules, topic, ...).
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:759-771`
//! (`CREATE UNIQUE INDEX room_stats_state_room ON room_stats_state (room_id)`;
//! no PRIMARY KEY is declared).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_stats_state")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    pub name: Option<String>,
    pub canonical_alias: Option<String>,
    pub join_rules: Option<String>,
    pub history_visibility: Option<String>,
    pub encryption: Option<String>,
    pub avatar: Option<String>,
    pub guest_access: Option<String>,
    /// From create event `m.federate`.
    pub is_federatable: Option<bool>,
    pub topic: Option<String>,
    pub room_type: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
