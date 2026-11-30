//! `appservice_stream_position` — the appservice sender's events cursor.
//!
//! Synapse: `full.sql.postgres:70-74` (singleton `lock CHAR(1) DEFAULT 'X'`
//! with `CHECK (lock = 'X')`), `993-994` (UNIQUE (lock)), `1327`
//! (`INSERT INTO appservice_stream_position VALUES ('X', 0)`); delta
//! `34/appservice_stream.sql`. API:
//! `storage/databases/main/appservice.py` `get_appservice_last_pos` /
//! `set_appservice_last_pos`.
//!
//! Exactly one row. `stream_ordering` is the events `stream_ordering` the
//! appservice notifier has processed up to — a multi-writer cursor advanced as
//! events are drained and fanned out to AS transactions.
//!
//! Primary key: Synapse declares NO PRIMARY KEY — the natural key is the
//! unique index `appservice_stream_position_lock_key (lock)`. `lock` is marked
//! `primary_key` here so the singleton upsert conflict target resolves
//! (mapping concern, not DDL — see `migrations/1500_appservice.sql`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "appservice_stream_position")]
pub struct Model {
    /// Singleton key. Synapse `CHECK (lock = 'X')`; seeded to `'X'`.
    #[sea_orm(primary_key, auto_increment = false)]
    pub lock: String,
    /// Events `stream_ordering` processed up to. Seeded to 0.
    pub stream_ordering: Option<Idx>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
