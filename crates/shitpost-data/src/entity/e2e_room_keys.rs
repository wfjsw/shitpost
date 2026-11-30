//! `e2e_room_keys` — megolm session backup data (server-side key backup).
//!
//! One row per `(user_id, version, room_id, session_id)`. The merge policy
//! (`_should_replace_room_key`) lives in the handler, not in the table or the
//! repository: `add_e2e_room_keys` inserts, `update_e2e_room_key` replaces one
//! session's row. Synapse parity:
//! `storage/schema/main/full_schemas/72/full.sql.postgres:252-261` plus delta
//! 56/fix_room_keys_index.sql (the version is part of the key).
//!
//! Natural key (Synapse `e2e_room_keys_with_version_idx`):
//! `(user_id, version, room_id, session_id)`.
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "e2e_room_keys")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub room_id: String,
    /// Megolm session id.
    #[sea_orm(primary_key)]
    pub session_id: String,
    /// Backup version this session row belongs to.
    #[sea_orm(primary_key)]
    pub version: i64,
    /// From CS `key_backup_data`; Synapse allows NULL.
    pub first_message_index: Option<i32>,
    pub forwarded_count: Option<i32>,
    pub is_verified: Option<bool>,
    /// JSON text of `key_backup_data.session_data` (ciphertext etc.).
    pub session_data: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
