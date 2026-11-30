//! `room_stats_earliest_token` — earliest stream token taken into room stats;
//! used to bound incremental stats updates.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:755-758`
//! (`CREATE UNIQUE INDEX room_stats_earliest_token_idx ON
//! room_stats_earliest_token (room_id)`; no PRIMARY KEY is declared).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_stats_earliest_token")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    pub token: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
