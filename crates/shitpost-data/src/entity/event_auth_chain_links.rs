//! `event_auth_chain_links` — chain-to-chain link edges of the auth-chain
//! cover index (origin -> target).
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:284-289`
//! (NO primary key and no unique — only `event_auth_chain_links_idx`
//! (origin_chain_id, target_chain_id)). The 4-tuple is used as the SeaORM key
//! and the repository inserts `ON CONFLICT DO NOTHING` (the cover writer
//! already dedupes). See `migrations/0400_rooms.sql`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_auth_chain_links")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub origin_chain_id: i64,
    #[sea_orm(primary_key)]
    pub origin_sequence_number: i64,
    #[sea_orm(primary_key)]
    pub target_chain_id: i64,
    #[sea_orm(primary_key)]
    pub target_sequence_number: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
