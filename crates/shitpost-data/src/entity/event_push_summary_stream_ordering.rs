//! `event_push_summary_stream_ordering` — singleton row lock.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:368-372`
//! (40/event_push_summary.sql).
//!
//! Exactly one row (`lock = 'X'`, seeded by `1300_push.sql`).
//! `stream_ordering` is the highest `events.stream_ordering` already rotated
//! into `event_push_summary`. The row doubles as the mutex that serialises
//! push-action rotation across processes (writers take the row lock inside
//! their transaction). Not a cache.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_push_summary_stream_ordering")]
pub struct Model {
    /// Always `'X'` (CHECK + UNIQUE: the table holds one row).
    #[sea_orm(primary_key)]
    pub lock: String,
    /// Highest `events.stream_ordering` already rotated into summaries.
    pub stream_ordering: Idx,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
