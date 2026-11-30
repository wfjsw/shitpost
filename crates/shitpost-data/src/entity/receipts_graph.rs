//! `receipts_graph` — see `docs/design/schema-ephemeral.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:626`.
//!
//! Durable multi-receipt (graph) form: `event_ids` JSON array for one
//! (room, type, user[, thread]) slot. Written on every `insert_receipt`
//! alongside `receipts_linearized`. No CS Client-Server read of the graph form
//! exists (postReceipt always has one event_id); the pair is kept because the
//! domain names it and `insert_receipt` writes it from CS. Graph->linear
//! conversion only happens for multi-id inserts (federation EDU path; out of
//! scope).
//!
//! Primary key: same natural-key story as `receipts_linearized` — Synapse has
//! the UNIQUE constraint `receipts_graph_uniqueness_thread` (72/07 + 73/08)
//! and no PRIMARY KEY; the composite parts are declared `primary_key` here for
//! SeaORM's upsert conflict target. `thread_id` '' sentinel: see
//! `receipts_linearized` module docs. `Relation` is empty (no FKs).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "receipts_graph")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    #[sea_orm(primary_key)]
    pub receipt_type: String,
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// `''` = unthreaded/main; otherwise the thread root event id.
    #[sea_orm(primary_key)]
    pub thread_id: String,
    /// JSON array of event IDs (CS path writes exactly one).
    pub event_ids: String,
    /// Canonical-JSON receipt data, same as `receipts_linearized.data`.
    pub data: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
