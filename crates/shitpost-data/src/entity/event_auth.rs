//! `event_auth` — raw auth-event edges. Source of truth for auth-chain walks
//! (state res v2 `get_auth_chain_difference`); `event_auth_chains` is the
//! cover index over this.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:273-277`
//! (NO primary key and no unique — only `evauth_edges_id` (event_id)). An
//! event's auth edges are a set in practice; `(event_id, auth_id)` is used as
//! the SeaORM key and the repository inserts `ON CONFLICT DO NOTHING` so a
//! re-persist of the same edge is a no-op. See `migrations/0400_rooms.sql`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_auth")]
pub struct Model {
    /// Event being authenticated.
    #[sea_orm(primary_key)]
    pub event_id: String,
    /// Auth event it depends on.
    #[sea_orm(primary_key)]
    pub auth_id: String,
    pub room_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
