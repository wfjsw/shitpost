//! `application_services_state` — per-AS delivery bookkeeping.
//!
//! Synapse: `full.sql.postgres:46-53` (columns), `989-990` (PRIMARY KEY),
//! deltas `15/appservice_txns.sql`, `58/21as_device_stream.sql`,
//! `68/02_msc2409_add_device_id_appservice_stream_type.sql`,
//! `68/06_msc3202_add_device_list_appservice_stream_type.sql` (the per-type
//! cursors) and `72/04drop_column_application_services_state_last_txn.sql`
//! (drops the unused `last_txn`). Written by the AS scheduler / txn completer
//! (`storage/databases/main/appservice.py` `set_appservice_state`,
//! `set_appservice_stream_type_pos`); read by AS interest fan-out and
//! `get_type_stream_id_for_appservice`.
//!
//! Primary key: `as_id` (Synapse `application_services_state_pkey`).
//!
//! `state` is VARCHAR(5) in Synapse — `'up' | 'down' | NULL`. NULL means "we
//! have a row (stream positions recorded) but have not yet learned a state"
//! and is read back as `None` (`get_appservice_state`).
//!
//! The `*_stream_id` columns are the last id of each type delivered to the AS;
//! NULL = never sent. `get_type_stream_id_for_appservice` falls back to 1 when
//! the row or column is missing (Synapse: stream tokens start at 1).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "application_services_state")]
pub struct Model {
    /// Logical id of an application service.
    #[sea_orm(primary_key, auto_increment = false)]
    pub as_id: String,
    /// `'up' | 'down' | NULL` — Synapse `VARCHAR(5)`, no CHECK.
    pub state: Option<String>,
    /// Last `receipts_linearized` stream id delivered. NULL = never sent.
    pub read_receipt_stream_id: Option<Idx>,
    /// Last `presence_stream` id delivered. NULL = never sent.
    pub presence_stream_id: Option<Idx>,
    /// Last `device_inbox` stream id delivered. NULL = never sent (avoids a
    /// dump at startup; matrix-org/synapse#10836).
    pub to_device_stream_id: Option<Idx>,
    /// Last `device_lists_stream` id delivered. NULL = never sent.
    pub device_list_stream_id: Option<Idx>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
