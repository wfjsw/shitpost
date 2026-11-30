//! `cache_invalidation_stream_by_instance` — see
//! `docs/design/schema-streams.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:84-96`.
//!
//! Durable cache-invalidation stream (the DB form of Synapse's CachesStream):
//! writers append rows in the same transaction as the durable write that made
//! a memcached entry stale; readers drain by stream_id and evict. Rows are
//! cache hints only — recomputable, never truth. Retention ~7d.
//!
//! Primary key: `stream_id` — Synapse keys this table by
//! `cache_invalidation_stream_by_instance_id UNIQUE (stream_id)` alone.
//!
//! `keys` is `TEXT[]` in Synapse and a JSON array of strings in a TEXT column
//! here (MySQL/SQLite portability; see 0700_streams.sql). NULL means
//! "invalidate everything for cache_func". The repository does the serde
//! (`repo::streams::cache_invalidation`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "cache_invalidation_stream_by_instance")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub stream_id: i64,
    /// Writer that produced the invalidation; drains are per-writer.
    pub instance_name: String,
    /// Cache function name, plus Synapse's synthetic batch names.
    pub cache_func: String,
    /// JSON array of strings; NULL = invalidate all for `cache_func`.
    pub keys: Option<String>,
    /// Wall-clock ms at invalidation time. Retention only, never ordering.
    pub invalidation_ts: Option<i64>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
