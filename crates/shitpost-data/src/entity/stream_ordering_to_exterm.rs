//! `stream_ordering_to_exterm` — maps `(room_id, stream_ordering)` -> extremity
//! `event_id` for `/messages` pagination around tips. Written with
//! forward-extremity updates.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:825-829`
//! (NO primary key and no unique — only `stream_ordering_to_exterm_idx`
//! (stream_ordering) and `stream_ordering_to_exterm_rm_idx` (room_id,
//! stream_ordering)). SeaORM needs a key, so the natural triple is used here;
//! duplicates of the same triple are meaningless and the repository inserts
//! idempotently. See `migrations/0400_rooms.sql`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "stream_ordering_to_exterm")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub stream_ordering: i64,
    #[sea_orm(primary_key)]
    pub room_id: String,
    #[sea_orm(primary_key)]
    pub event_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
