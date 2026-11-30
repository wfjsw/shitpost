//! `room_aliases` — local room alias -> room_id mapping (directory). Supports
//! create/list/delete alias CS ops.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:719-723`
//! (`CONSTRAINT room_aliases_room_alias_key UNIQUE (room_alias)`; no PRIMARY
//! KEY is declared, the alias is the natural key used here).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_aliases")]
pub struct Model {
    /// Full alias (e.g. `#foo:example.org`).
    #[sea_orm(primary_key)]
    pub room_alias: String,
    /// Target room.
    pub room_id: String,
    /// Creator MXID for alias deletion rights.
    pub creator: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
