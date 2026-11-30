//! `user_reports` — see `docs/design/schema-moderation.json` and
//! `synapse/storage/schema/main/delta/92/07_add_user_reports.sql`.
//!
//! One row per `POST /user/{userId}/report` (reportUser). `id` is allocated
//! from the durable sequence row `user_reports_id_seq` of `stream_sequences`
//! inside the insert (the "IdGenerator -> DB sequence inside a transaction"
//! substitution). Lookup indexes match Synapse:
//! `user_reports_target_user_id`, `user_reports_user_id`.
//!
//! Primary key: `id` (Synapse `id BIGINT NOT NULL PRIMARY KEY`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_reports")]
pub struct Model {
    /// Report id. PK. Allocated from `stream_sequences.user_reports_id_seq`.
    #[sea_orm(primary_key)]
    pub id: Idx,
    /// When the report was received (unix ms).
    pub received_ts: Ts,
    /// Reported user.
    pub target_user_id: String,
    /// Reporting user.
    pub user_id: String,
    /// Free-text reason (NOT NULL, Synapse parity).
    pub reason: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
