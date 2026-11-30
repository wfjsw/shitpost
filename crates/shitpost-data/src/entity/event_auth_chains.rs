//! `event_auth_chains` — auth-chain cover index: `(event_id -> chain_id,
//! sequence_number)`. Enables cheap auth-chain difference.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:296-300`
//! (`CONSTRAINT event_auth_chains_pkey PRIMARY KEY (event_id)` +
//! `CREATE UNIQUE INDEX event_auth_chains_c_seq_index ON event_auth_chains
//! (chain_id, sequence_number)`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_auth_chains")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub event_id: String,
    pub chain_id: i64,
    pub sequence_number: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
