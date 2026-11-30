//! `redactions` — see `docs/design/schema-events.json` and
//! `synapse/storage/schema/main` (`full.sql.sqlite:34`).
//!
//! One row per redaction PDU: which event it redacts and whether the redacted
//! event has already been censored (redaction applied to its stored JSON).
//! The legacy `rejections` table is dropped (RESOLVED.md
//! `events-rejection-outlier`); rejection state lives on
//! [`super::events::Model::rejection_reason`].
//!
//! Primary key: `event_id` (Synapse `redactions_event_id_key` UNIQUE).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "redactions")]
pub struct Model {
    /// The redaction event's id. PK.
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// The event being redacted.
    pub redacts: String,
    /// Whether the redacted event's stored JSON has been censored yet.
    pub have_censored: bool,
    /// Local receive time of the redaction (unix ms); nullable like Synapse.
    pub received_ts: Option<Ts>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
