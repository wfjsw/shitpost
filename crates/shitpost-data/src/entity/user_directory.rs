//! `user_directory` — CS-visible user directory profile rows.
//!
//! Synapse: `storage/schema/main/full_schemas/72/full.sql.postgres:880-884`
//! (`user_id`, `room_id`, `display_name`, `avatar_url`) and
//! `storage/databases/main/user_directory.py` (`_get_user_in_directory`,
//! `_update_profiles_in_user_dir_txn`).
//!
//! Primary key: Synapse declares no table `PRIMARY KEY`; the natural key is
//! the unique index `user_directory_user_idx (user_id)`. It is marked
//! `primary_key` here so SeaORM upsert conflict targets and `find_by_id`
//! resolve. `room_id` is Synapse's legacy nullable column (delta/42-era "a
//! room we know the user is joined to"); current Synapse storage neither
//! writes nor reads it — it is carried for schema parity and stays NULL.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_directory")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: String,
    pub room_id: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
