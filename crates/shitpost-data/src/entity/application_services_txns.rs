//! `application_services_txns` — outstanding AS transactions (durable side).
//!
//! Synapse: `full.sql.postgres:54-64` (the `application_services_txn_id_seq`
//! SEQUENCE and the table), `991-992` (UNIQUE (as_id, txn_id)), `1145`
//! (INDEX (as_id)); written and cleared by
//! `storage/databases/main/appservice.py` `create_appservice_txn` /
//! `get_oldest_unsent_txn` / `complete_appservice_txn`.
//!
//! The event id list and — since `migrations/1510_appservice_ephemeral.sql` —
//! the ephemeral EDU payload are persisted. Synapse's to-device /
//! one-time-key / unused-fallback / device-list payloads are still not carried
//! (left empty on catch-up in Synapse too). Rows are deleted when the AS
//! accepts the transaction; the lowest `txn_id` per `as_id` is the retry head.
//!
//! Primary key: Synapse declares NO PRIMARY KEY — the natural key is the
//! unique index `application_services_txns_as_id_txn_id_key (as_id, txn_id)`.
//! Both parts are marked `primary_key` here so upsert conflict targets and
//! `find_by_id` resolve (mapping concern, not DDL — see
//! `migrations/1500_appservice.sql`). `txn_id` is allocated by
//! `repo::appservice::create_appservice_txn` (Synapse's
//! `application_services_txn_id_seq`, ported as max+1 inside the insert).
//!
//! `event_ids` is a JSON array of event id strings (Synapse
//! `json_encoder.encode` / `db_to_json`) held in a TEXT column (workspace
//! `sea-orm` has no `with-json`; same choice as `entity/ui_auth_sessions.rs`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "application_services_txns")]
pub struct Model {
    /// Target application service.
    #[sea_orm(primary_key, auto_increment = false)]
    pub as_id: String,
    /// Monotonic transaction id (Synapse `application_services_txn_id_seq`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub txn_id: Idx,
    /// JSON array of event_id strings.
    pub event_ids: String,
    /// JSON array of transaction `ephemeral` EDUs, NULL when none.
    pub ephemeral: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
