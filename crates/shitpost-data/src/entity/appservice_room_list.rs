//! `appservice_room_list` — appservice/network-scoped published room list.
//!
//! Synapse: `full.sql.postgres:65-69`, `full.sql.sqlite:87-88`,
//! `delta/39/appservice_room_list.sql`, and
//! `storage/databases/main/room.py` (`set_room_is_public_appservice`). Written
//! by PUT/DELETE /directory/list/appservice/{network_id}/{room_id}; read as one
//! arm of the published-room union behind GET/POST /publicRooms
//! (`count_public_rooms` / `get_largest_public_rooms`).
//!
//! `network_id` is the appservice-defined third-party network id ("a single
//! instance of a bridge").
//!
//! Primary key: Synapse declares no table `PRIMARY KEY`; the natural key is
//! the unique index `appservice_room_list_idx (appservice_id, network_id,
//! room_id)`, marked `primary_key` here on all three parts for upsert conflict
//! targets.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "appservice_room_list")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub appservice_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub network_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub room_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
