//! `event_json` — see `docs/design/schema-events.json` and
//! `synapse/storage/schema/main`.
//!
//! The PDU body: `json` is the full serialized event as persisted by the
//! event-serialize cut, `internal_metadata` is Synapse's out-of-band record
//! (outlier/soft-fail bookkeeping keys — empty object for local-only
//! persist). `format_version` is the event format version (nullable like
//! Synapse's DDL).
//!
//! Primary key: `event_id` (Synapse `event_json_event_id_key` UNIQUE).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_json")]
pub struct Model {
    /// Event id. PK.
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// Room id (denormalized like Synapse).
    pub room_id: String,
    /// Out-of-band persist metadata, JSON object as text.
    pub internal_metadata: String,
    /// The serialized PDU, JSON object as text.
    pub json: String,
    /// Event format version; nullable like Synapse's DDL.
    pub format_version: Option<i32>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
