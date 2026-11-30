//! `blocked_rooms` — admin room-block (moderation). One row per blocked room.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:80-83`
//! (`CREATE UNIQUE INDEX blocked_rooms_idx ON blocked_rooms (room_id)`; no
//! PRIMARY KEY is declared). `block_room` may be called repeatedly — the last
//! blocking admin wins (upsert).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "blocked_rooms")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Admin who blocked.
    pub user_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
