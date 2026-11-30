//! `room_stats_current` — derived per-room member/state counters plus the
//! completed delta stream id. Feeds getRoomSummary / hierarchy / public rooms.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:744-754`
//! (`CONSTRAINT room_stats_current_pkey PRIMARY KEY (room_id)`); `knocked_members`
//! added by delta 59/11 (nullable).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_stats_current")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    pub current_state_events: i32,
    pub joined_members: i32,
    pub invited_members: i32,
    pub left_members: i32,
    pub banned_members: i32,
    pub local_users_in_room: i32,
    /// Max `current_state_delta_stream` position folded into this row.
    pub completed_delta_stream_id: i64,
    /// Added later for knock membership; nullable in Synapse.
    pub knocked_members: Option<i32>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
