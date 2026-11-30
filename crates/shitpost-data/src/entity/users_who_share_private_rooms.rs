//! `users_who_share_private_rooms` — local user -> other users sharing a
//! private room (one row per (local, other, room) triple).
//!
//! Synapse: `full.sql.postgres:968-972`, `full.sql.sqlite:134-137`,
//! `storage/databases/main/user_directory.py`
//! (`add_users_who_share_private_room`, `remove_user_who_share_room`,
//! `remove_from_user_dir`). The first element of each pair is a local user;
//! `other_user_id` may be remote. Read by `search_user_dir` as the private
//! room visibility filter.
//!
//! Primary key: Synapse declares no table `PRIMARY KEY`; the natural key is
//! the unique index `users_who_share_private_rooms_u_idx (user_id,
//! other_user_id, room_id)`, marked `primary_key` here on all three parts for
//! upsert conflict targets.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "users_who_share_private_rooms")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub other_user_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub room_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
