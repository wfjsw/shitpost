//! `event_reports` — see `docs/design/schema-moderation.json` and
//! `synapse/storage/schema/main` (`full.sql.postgres:379-387`).
//!
//! One row per `POST /rooms/{roomId}/report/{eventId}` (reportEvent).
//! `id` is allocated from the durable sequence row `event_reports_id_seq` of
//! `stream_sequences` inside the insert (the "IdGenerator -> DB sequence
//! inside a transaction" substitution; Synapse's IdGenerator is process-local
//! and forbidden). `content` is the reported event's content snapshot as JSON
//! text (nullable).
//!
//! Primary key: `id` (Synapse `event_reports_pkey`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_reports")]
pub struct Model {
    /// Report id. PK. Allocated from `stream_sequences.event_reports_id_seq`.
    #[sea_orm(primary_key)]
    pub id: Idx,
    /// When the report was received (unix ms).
    pub received_ts: Ts,
    /// Reported room.
    pub room_id: String,
    /// Reported event.
    pub event_id: String,
    /// Reporting user.
    pub user_id: String,
    /// Free-text reason; nullable like Synapse (`content` may stand alone).
    pub reason: Option<String>,
    /// Reported event content snapshot, JSON as text. TEXT column like
    /// Synapse; the payload shape is `super::Json`.
    pub content: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
