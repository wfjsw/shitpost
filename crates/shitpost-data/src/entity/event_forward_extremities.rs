//! `event_forward_extremities` — forward extremities (tips) of each room's
//! DAG. Replaced wholesale on persist.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:315-318`
//! (`CONSTRAINT event_forward_extremities_event_id_room_id_key UNIQUE
//! (event_id, room_id)`; no PRIMARY KEY is declared), plus indexes `ev_extrem_id`
//! (event_id) and `ev_extrem_room` (room_id).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_forward_extremities")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub event_id: String,
    #[sea_orm(primary_key)]
    pub room_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
