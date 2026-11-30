//! `e2e_room_keys_versions` — key-backup version metadata.
//!
//! `version` is per-user and allocated as `MAX(version) + 1` inside a
//! transaction (not a sequence). `deleted` is Synapse's smallint: `0` is a
//! live version, `1` is deleted — the current version is
//! `MAX(version) WHERE deleted = 0`. `etag` is bumped by the key-upload path
//! and is read as 0 when NULL (Synapse parity).
//! Synapse parity: `storage/schema/main/full_schemas/72/full.sql.postgres:262-269`,
//! deltas 56/room_key_etag.sql and 56/fix_room_keys_index.sql.
//!
//! Natural key (Synapse `e2e_room_keys_versions_idx`): `(user_id, version)`.
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "e2e_room_keys_versions")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Per-user monotonically increasing backup version.
    #[sea_orm(primary_key)]
    pub version: i64,
    /// Backup algorithm (e.g. `m.megolm_backup.v1.curve25519-aes-sha2`).
    pub algorithm: String,
    /// JSON text of `auth_data` (public key etc.).
    pub auth_data: String,
    /// 0 live / 1 deleted — kept as Synapse's smallint, not bool.
    pub deleted: i16,
    /// Backup etag; NULL reads as 0 (Synapse).
    pub etag: Option<i64>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
