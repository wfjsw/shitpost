//! `event_txn_id_device_id` — see `docs/design/schema-events.json` and
//! `synapse/storage/schema/main/delta/74/05_events_txn_id_device_id.sql`.
//!
//! Durable send-idempotency map for MSC3970: (room_id, user_id, device_id,
//! txn_id) -> event_id. `PUT /rooms/{roomId}/send/{eventType}/{txnId}` looks
//! here before persisting; a replay returns the original event id. Replaces
//! Synapse's pre-MSC3970 `event_txn_id` table. `inserted_ts` is the local
//! insert time (unix ms) and drives the cleanup index.
//!
//! Synapse declares FKs (events, devices) with ON DELETE CASCADE; our schema
//! has NO FOREIGN KEYS (crate-wide rule), so cascades are explicit repository
//! calls in the same transaction (device delete / event purge).
//!
//! Primary key: `event_id` — ORM identity only. The real uniqueness is the
//! two Synapse UNIQUE indexes: one row per event_id and one row per
//! (room_id, user_id, device_id, txn_id).
//!
//! `Relation` is empty: the schema has no foreign keys, and cascade deletes
//! are explicit repository calls in one transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_txn_id_device_id")]
pub struct Model {
    /// The event produced by the original send. PK (Synapse's
    /// `event_txn_id_device_id_event_id` UNIQUE).
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// Room the send targeted.
    pub room_id: String,
    /// Sending user.
    pub user_id: String,
    /// Sending device. Synapse's table has `token_id` historically; MSC3970
    /// scopes idempotency to the device id (delta/74/05).
    pub device_id: String,
    /// Client transaction id from the send path.
    pub txn_id: String,
    /// Local insert time (unix ms); drives `event_txn_id_device_id_ts`.
    pub inserted_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
