//! `room_tags_revisions` — see `docs/design/schema-account_data.json` and
//! `synapse/storage/schema/main`.
//!
//! Primary key: (user_id, room_id) — Synapse's `room_tag_revisions_uniqueness`
//! UNIQUE constraint. This row is the revision marker: every tag mutation for
//! (user, room) bumps `stream_id` to the account-data stream id of the
//! mutation (Synapse `_update_revision_txn`), so /sync can report `m.tag`
//! changes without a stream_id column on `room_tags`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_tags_revisions")]
pub struct Model {
    /// Full MXID.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Room the tags belong to.
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Account-data stream id of the last tag mutation for (user, room).
    pub stream_id: Idx,
    /// MultiWriterIdGenerator writer label. Nullable like Synapse.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
