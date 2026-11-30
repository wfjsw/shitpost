//! `state_groups` — see `docs/design/schema-state.json` and
//! `synapse/storage/schema/state` (`full_schemas/72/full.sql.postgres:11-15`).
//!
//! One row per state group: the state snapshot (or delta chain tip) at an
//! event. `id` is allocated by `streams::allocate_stream_ids` on the
//! `state_group_id_seq` row of `stream_sequences` inside the persist
//! transaction (the backend-neutral substitution for Synapse's
//! `state_group_id_seq` Postgres sequence). [`crate::repo::state::store_state_group`]
//! is the writer.
//!
//! Primary key: `id` (Synapse `state_groups_pkey`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "state_groups")]
pub struct Model {
    /// State group id. PK. Allocated from `stream_sequences.state_group_id_seq`.
    #[sea_orm(primary_key)]
    pub id: Idx,
    /// Room id.
    pub room_id: String,
    /// The event whose state this group is.
    pub event_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
