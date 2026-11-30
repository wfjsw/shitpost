//! `receipts_linearized` — see `docs/design/schema-ephemeral.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:634`.
//!
//! Durable read / fully-read / private-read receipts in linearized (event_id)
//! form. Written by postReceipt and setReadMarker; read by /sync ephemeral
//! (ReceiptEventSource), getNotifications, and the push unread-count path
//! (`get_last_unthreaded_receipt_for_user_txn`). The CS body `thread_id` is the
//! unthreaded/threaded discriminator. Natural key is
//! (room_id, receipt_type, user_id, thread_id) — one row per slot, upserted.
//!
//! Primary key: Synapse enforces the natural key with the UNIQUE constraint
//! `receipts_linearized_uniqueness_thread` (72/07 + 73/08) and no PRIMARY KEY;
//! the composite parts are declared `primary_key` here so SeaORM's upsert
//! conflict target is the natural key (the DDL's UNIQUE serves as the
//! conflict target on every backend). `thread_id` uses '' as the unthreaded
//! sentinel (Synapse uses NULL + a partial unique index WHERE thread_id IS
//! NULL) so the unique is total on MySQL too. `Relation` is empty: no foreign
//! keys (Synapse parity).

use sea_orm::entity::prelude::*;

use crate::entity::Idx;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "receipts_linearized")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// `m.read` | `m.read.private` | `m.fully_read` (ReceiptTypes).
    #[sea_orm(primary_key)]
    pub receipt_type: String,
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// `''` = unthreaded/main; otherwise the thread root event id. NOT NULL
    /// sentinel divergence from Synapse's nullable column (see module docs).
    #[sea_orm(primary_key)]
    pub thread_id: String,
    /// Receipt stream position. Overwritten on upsert; not the row key.
    pub stream_id: Idx,
    /// Linearized receipt event.
    pub event_id: String,
    /// `events.stream_ordering` of `event_id`, when known. Used to refuse
    /// clobbering a newer receipt. NULL only if the event is not in the local
    /// `events` table (Synapse's remote-receipt case; CS always has a local
    /// event).
    pub event_stream_ordering: Option<Idx>,
    /// Canonical-JSON receipt data as sent/received (CS `data` object;
    /// includes `ts` and `thread_id` when present).
    pub data: String,
    /// Multi-writer stream position bookkeeping. NULL = historic master.
    /// Same shape as Synapse 83/03.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
