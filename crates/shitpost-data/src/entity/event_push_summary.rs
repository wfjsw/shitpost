//! `event_push_summary` — rotated per-(user, room, thread) notification/unread
//! summary used by `/sync` `unread_notifications` and
//! `unread_thread_notifications`.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:354-362`
//! (plus 72/01 `last_receipt_stream_ordering`, 72/06 `thread_id`).
//!
//! Key: `UNIQUE (user_id, room_id, thread_id)`
//! (`event_push_summary_unique_index2`). Synapse 73/06 dropped the older
//! `(user_id, room_id)` unique so one row per thread exists; this migration
//! creates only the three-column unique. Updated by the notif rotator and by
//! receipt processing.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_push_summary")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub room_id: String,
    #[sea_orm(primary_key)]
    pub thread_id: String,
    pub notif_count: Idx,
    /// Highest `events.stream_ordering` folded into the counts.
    pub stream_ordering: Idx,
    pub unread_count: Option<Idx>,
    /// Receipt position the counts were last recomputed against. NULL means
    /// "up to date" for rows written by the synchronous-update path.
    pub last_receipt_stream_ordering: Option<Idx>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
