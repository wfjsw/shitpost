//! `room_memberships` — historical membership rows keyed by membership event.
//! `forgotten` is the forget-room flag; `display_name` / `avatar_url` support
//! member lists.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:728-737`
//! (`CONSTRAINT room_memberships_event_id_key UNIQUE (event_id)`; no PRIMARY
//! KEY is declared), plus delta 27 (`forgotten`), delta 39 (`display_name` /
//! `avatar_url`) and delta 74/03 (`event_stream_ordering`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "room_memberships")]
pub struct Model {
    /// Membership event id.
    #[sea_orm(primary_key)]
    pub event_id: String,
    /// The user the membership event is about (`state_key`).
    pub user_id: String,
    /// The sender of the membership event.
    pub sender: String,
    pub room_id: String,
    /// `join|invite|leave|ban|knock`.
    pub membership: String,
    /// 0/1. INTEGER not bool, matching Synapse.
    pub forgotten: Option<i32>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    /// Denormalised `events.stream_ordering` of `event_id` (delta 74/03).
    pub event_stream_ordering: Option<i64>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
