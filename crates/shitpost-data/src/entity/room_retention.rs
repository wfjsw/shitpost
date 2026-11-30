//! `room_retention` — per-room retention policy rows (`m.room.retention`
//! state). Joined to `current_state_events` to pick the live policy.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:738-743`
//! (`CONSTRAINT room_retention_pkey PRIMARY KEY (room_id, event_id)`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_retention")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Policy state event.
    #[sea_orm(primary_key)]
    pub event_id: String,
    /// Milliseconds.
    pub min_lifetime: Option<i64>,
    /// Milliseconds.
    pub max_lifetime: Option<i64>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
