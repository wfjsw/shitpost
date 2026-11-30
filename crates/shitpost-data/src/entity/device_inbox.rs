//! `device_inbox` — see `docs/design/schema-to_device.json` and
//! `synapse/storage/schema/main`.
//!
//! Durable to-device inbox: one row per (recipient user, recipient device,
//! send-batch `stream_id`). `PUT /sendToDevice` writes here; CS `/sync`
//! `to_device` reads and ack-deletes here. A send batch shares one
//! `stream_id` across every recipient row (Synapse
//! `add_local_messages_from_client_to_device_inbox`).
//!
//! In the DDL there is no PRIMARY KEY and no UNIQUE: Synapse has none
//! (`full.sql.postgres:155-161`). The design's proposed
//! `(user_id, device_id, stream_id)` unique is deliberately NOT applied —
//! the reconciled plan (docs/design/RESOLVED.md `http-txn-id`,
//! impl-plan.json `to_device`) keeps Synapse's plain indexes and puts
//! `PUT /sendToDevice/{txnId}` idempotency in the auth domain's
//! `http_txn_id` table instead. Lookup indexes, matching Synapse 72:
//!
//! * `device_inbox_user_stream_id (user_id, device_id, stream_id)`
//! * `device_inbox_stream_id_user_id (stream_id, user_id)`
//!
//! `message_json` is the to-device event object `{type, sender, content}`
//! as serialized by Synapse `_serialize_to_device_message`.
//! `instance_name` is the MultiWriter writer label (Synapse delta/59/02),
//! nullable like Synapse's DDL; writers always set it. Nothing CS-visible
//! reads it.
//!
//! The entity declares `(user_id, device_id, stream_id)` as a composite
//! primary key so rows are addressable through SeaORM — an ORM-level
//! identity only, matching `device_lists_stream`. The DDL (1000_to_device.sql)
//! emits Synapse's two non-unique btree indexes and nothing more: Synapse has
//! no PRIMARY KEY and no UNIQUE here, and the reconciled plan keeps it that
//! way (txnId idempotency lives in `http_txn_id`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "device_inbox")]
pub struct Model {
    /// Recipient MXID. No FK to `users` (Synapse has none).
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Recipient device id. The wildcard `"*"` is expanded to concrete
    /// non-hidden devices before insert (Synapse
    /// `_add_messages_to_local_device_inbox_txn`).
    #[sea_orm(primary_key)]
    pub device_id: String,
    /// Position on the to_device stream. One id per send batch; allocated
    /// from the shared `stream_sequences` row inside the insert transaction.
    #[sea_orm(primary_key)]
    pub stream_id: i64,
    /// JSON object `{type, sender, content}`.
    pub message_json: String,
    /// MultiWriter writer label that produced this row (Synapse
    /// delta/59/02 `instance_name`), always set by the writer.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
