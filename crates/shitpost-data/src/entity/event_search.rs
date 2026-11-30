//! `event_search` — see `docs/design/schema-events.json` and
//! `synapse/storage/schema/main` (`full.sql.postgres:388-395`).
//!
//! One row per indexed (event, key) search entry: `key` is the indexed event
//! field (`content.body`, `content.name`, `content.topic`), `value` is the
//! searchable text. BACKEND-SPLIT in Synapse (PostgreSQL `vector tsvector` +
//! GIN / SQLite fts4); our portable DDL keeps one `value TEXT` column (the
//! same call as `user_directory_search`, 1400_directory.sql) and
//! `repo::events` matches it with portable word-prefix SQL. A future
//! backend-specific migration may add `vector` + GIN without changing the
//! repository API.
//!
//! Primary key: `event_id` — ORM identity only (Synapse
//! `event_search_event_id_idx` is UNIQUE, one searchable entry per event in
//! practice; multiple `key`s for one event are merged into `value` by the
//! persist writer).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_search")]
pub struct Model {
    /// Event id. PK (Synapse's UNIQUE index).
    #[sea_orm(primary_key, auto_increment = false)]
    pub event_id: String,
    /// Room id.
    pub room_id: Option<String>,
    /// Sender MXID.
    pub sender: Option<String>,
    /// Indexed event field name.
    pub key: Option<String>,
    /// Searchable text (portable stand-in for the FTS vector).
    pub value: Option<String>,
    /// `origin_server_ts` of the event (unix ms).
    pub origin_server_ts: Option<Ts>,
    /// The event's stream position.
    pub stream_ordering: Option<Idx>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
