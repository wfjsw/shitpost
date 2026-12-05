//! `membership_projection` — membership events copied from a room placement
//! to user homes. See `docs/design/adr-cs-multiregion.md`.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "membership_projection")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub event_id: String,
    pub room_id: String,
    pub user_id: String,
    pub membership: String,
    pub stream_ordering: i64,
    pub projection_position: i64,
    pub event_json: Option<String>,
    pub updated_ts: i64,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
