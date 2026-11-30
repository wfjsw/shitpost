//! `e2e_one_time_keys_json` — one-time prekey inventory per device.
//!
//! `POST /keys/upload` inserts rows; `POST /keys/claim` deletes the oldest
//! rows first (`ORDER BY ts_added_ms`) and returns their `key_json`. A
//! duplicate `(user_id, device_id, algorithm, key_id)` upload is a no-op
//! (upload-suppression). Device deletion wipes rows through
//! `repo::keys::delete_e2e_keys_by_device`.
//! Synapse parity: `storage/schema/main/full_schemas/72/full.sql.postgres:244-251`,
//! delta 88/03 (FIFO index).
//!
//! Natural key (Synapse `e2e_one_time_keys_json_uniqueness`):
//! `(user_id, device_id, algorithm, key_id)`.
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "e2e_one_time_keys_json")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub device_id: String,
    /// e.g. `signed_curve25519`; claim partitions on this.
    #[sea_orm(primary_key)]
    pub algorithm: String,
    /// Client key id; claim returns `"{algorithm}:{key_id}"`.
    #[sea_orm(primary_key)]
    pub key_id: String,
    /// FIFO order for claim (`ORDER BY ts_added_ms`).
    pub ts_added_ms: Ts,
    /// JSON text of the one-time key.
    pub key_json: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
