//! `deleted_pushers` — tombstones for deleted pushers on the pushers stream.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:118-123`
//! (plus 85/02 `instance_name`). Synapse 46 dropped the unique on
//! (app_id, pushkey, user_id): duplicates are allowed. There is NO primary key
//! in Synapse — only `INDEX deleted_pushers_stream_id (stream_id)`; `stream_id`
//! is modelled as the SeaORM key because `DeriveEntityModel` requires one, and
//! the migration deliberately enforces no uniqueness (multi-writer races may
//! share an id window across `pushers` / `deleted_pushers`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "deleted_pushers")]
pub struct Model {
    /// Pushers-stream id from `stream_sequences.pushers_sequence`. NOT unique.
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    pub app_id: String,
    pub pushkey: String,
    pub user_id: String,
    /// Multi-writer stream writer name.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
