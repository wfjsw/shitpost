//! `users_in_public_rooms` — members of rooms on the published room list.
//!
//! Synapse: `full.sql.postgres:957-960`, `full.sql.sqlite:140-141,288`,
//! `storage/databases/main/user_directory.py` (`add_users_in_public_rooms`,
//! `remove_user_who_share_room`). Read by `search_user_dir` as the "user is in
//! a public room" visibility filter.
//!
//! Primary key: Synapse declares no table `PRIMARY KEY`; the natural key is
//! the unique index `users_in_public_rooms_u_idx (user_id, room_id)`, marked
//! `primary_key` here on both parts for upsert conflict targets.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "users_in_public_rooms")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub room_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
