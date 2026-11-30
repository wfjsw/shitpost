//! `event_push_summary_last_receipt_stream_id` — singleton row lock.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:363-367`
//! (72/01event_push_summary_receipt.sql).
//!
//! Exactly one row (`lock = 'X'`, seeded by `1300_push.sql`).
//! `stream_id` is the highest receipts-stream id already folded into
//! `event_push_summary` by `handle_new_receipts_for_notifs`. The row doubles as
//! the mutex that serialises receipt-driven summary updates across processes:
//! writers take the row lock inside their transaction
//! (Synapse `_handle_new_receipts_for_notifs_txn`). Not a cache.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_push_summary_last_receipt_stream_id")]
pub struct Model {
    /// Always `'X'` (CHECK + UNIQUE: the table holds one row).
    #[sea_orm(primary_key)]
    pub lock: String,
    /// Highest receipts stream id already folded into summaries.
    pub stream_id: Idx,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
