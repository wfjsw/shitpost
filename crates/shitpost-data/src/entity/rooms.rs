//! `rooms` — canonical room row: identity, visibility flag, creator, room
//! version. Written at createRoom / first-seen membership; read by almost every
//! rooms-domain CS op.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:784-790`
//! (`CONSTRAINT rooms_pkey PRIMARY KEY (room_id)`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "rooms")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Public-room directory flag. Nullable in Synapse.
    pub is_public: Option<bool>,
    /// Creator MXID. Synapse left nullable and backfilled.
    pub creator: Option<String>,
    /// Room version identifier (e.g. "10").
    pub room_version: Option<String>,
    /// Whether the auth-chain cover index is complete for this room. Written
    /// `true` on `store_room`.
    pub has_auth_chain_index: Option<bool>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
