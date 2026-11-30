//! `local_current_membership` — current membership of local users only (the
//! join/invite/knock filter). Denormalised from current-state `m.room.member`
//! events.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:489-494`
//! (`CREATE UNIQUE INDEX local_current_membership_idx ON
//! local_current_membership (user_id, room_id)` +
//! `CREATE INDEX local_current_membership_room_idx ON ... (room_id)`; no
//! PRIMARY KEY is declared). `event_stream_ordering` is the denormalised copy
//! of `events.stream_ordering` added by delta 74/03.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "local_current_membership")]
pub struct Model {
    /// Second half of Synapse's `UNIQUE (user_id, room_id)`.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// First half of Synapse's `UNIQUE (user_id, room_id)`.
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Current `m.room.member` event.
    pub event_id: String,
    /// `join|invite|leave|ban|knock`.
    pub membership: String,
    /// Denormalised `events.stream_ordering` of `event_id` (delta 74/03).
    pub event_stream_ordering: Option<i64>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
