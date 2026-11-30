//! `instance_map` — see `docs/design/schema-streams.json` and
//! `synapse/storage/schema/main/delta/58/19instance_map.sql.postgres`.
//!
//! Immutable writer-name <-> numeric-id mapping. Multi-writer stream tokens
//! encode per-writer positions as `{instance_id}.{pos}`, so the mapping must
//! be readable by every process — it is never cached in memory. Synapse uses
//! `instance_id SERIAL PRIMARY KEY` + `instance_map_idx UNIQUE (instance_name)`;
//! ids are allocated here from the `instance_map_instance_id_seq` row of
//! `stream_sequences` (see repo/streams.rs) because one portable DDL file
//! cannot carry three autoincrement dialects. Ids are unique, immutable and
//! never reused; gaps are allowed (as with Postgres SERIAL).
//!
//! Primary key: `instance_id` (Synapse `instance_map_pkey`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "instance_map")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub instance_id: i64,
    /// Unique writer instance name.
    pub instance_name: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
