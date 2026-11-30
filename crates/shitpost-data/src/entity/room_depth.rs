//! `room_depth` — minimum depth seen in a room (federation depth floor;
//! CS-reachable when persisting).
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:724-727`
//! (`CONSTRAINT room_depth_room_id_key UNIQUE (room_id)`; no PRIMARY KEY is
//! declared). `min_depth` is `bigint` nullable on the postgres 72 schema and
//! `INTEGER NOT NULL` on sqlite 72 — nullable is carried to match the
//! published postgres DDL.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_depth")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    pub min_depth: Option<i64>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
