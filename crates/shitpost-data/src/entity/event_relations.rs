//! `event_relations` — see `docs/design/schema-events.json` and
//! `synapse/storage/schema/main` (`full.sql.postgres:373-378`).
//!
//! One row per relation (`m.relates_to`): `event_id` is the child,
//! `relates_to_id` the parent. `relation_type` is `m.annotation`,
//! `m.replace`, `m.thread`, ... (TEXT, Synapse parity); `aggregation_key`
//! carries the annotation key (nullable).
//!
//! Primary key: `event_id` (Synapse `event_relations_id` UNIQUE — one parent
//! per event). The `event_relations_relates` index serves aggregation.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_relations")]
pub struct Model {
    /// The relating (child) event id. PK.
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// The related (parent) event id.
    pub relates_to_id: String,
    /// Relation type (`m.thread`, `m.replace`, `m.annotation`, ...).
    pub relation_type: String,
    /// Annotation key; nullable for non-annotation relations.
    pub aggregation_key: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
