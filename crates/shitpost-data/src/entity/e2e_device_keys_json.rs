//! `e2e_device_keys_json` — durable store of per-device identity keys.
//!
//! One row per (user, device). `key_json` is the canonical-JSON text of the
//! `device_keys` object uploaded on `POST /keys/upload`; a re-upload with
//! identical content is a no-op (see `repo::keys::set_e2e_device_keys`).
//! Synapse parity: `storage/schema/main/full_schemas/72/full.sql.postgres:230-236`.
//!
//! Natural key (Synapse `e2e_device_keys_json_uniqueness`): `(user_id, device_id)`.
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "e2e_device_keys_json")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub device_id: String,
    /// Unix ms of the last accepted write (Synapse `ts_added_ms`).
    pub ts_added_ms: Ts,
    /// JSON text of the `device_keys` object.
    pub key_json: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
