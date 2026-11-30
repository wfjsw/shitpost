//! `event_labels` — see `docs/design/schema-events.json` and
//! `synapse/storage/schema/main` (`full.sql.postgres:326-331`).
//!
//! One row per (event, label) pair from `content.m.labels` (MSC2326-style
//! labels used by the pin/labelled-threads surfaces). `topological_ordering`
//! is denormalized like Synapse for the
//! `event_labels_room_id_label_idx` scan.
//!
//! Primary key: `(event_id, label)` — Synapse `event_labels_pkey`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_labels")]
pub struct Model {
    /// Event id. PK part.
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// Label string. PK part.
    #[sea_orm(primary_key, auto_increment = false)]
    pub label: String,
    /// Room id (denormalized like Synapse).
    pub room_id: String,
    /// Synapse order (denormalized like Synapse).
    pub topological_ordering: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
