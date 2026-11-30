//! `e2e_fallback_keys_json` — fallback prekeys (MSC3077).
//!
//! At most one live fallback key per algorithm per device
//! (`e2e_fallback_keys_json_uniqueness`). `POST /keys/upload` replaces the
//! row per algorithm (no-op when the key content is unchanged, so a re-upload
//! never resurrects a used key); `POST /keys/claim` may set `used = true`.
//! Only unused fallbacks are counted in `one_time_key_counts`.
//! Synapse parity: `storage/schema/main/full_schemas/72/full.sql.postgres:236-243`,
//! delta 58/11fallback.sql.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "e2e_fallback_keys_json")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    #[sea_orm(primary_key)]
    pub device_id: String,
    /// One live fallback per algorithm per device.
    #[sea_orm(primary_key)]
    pub algorithm: String,
    /// Upload-suppression id (Synapse); not part of the uniqueness.
    pub key_id: String,
    /// JSON text of the fallback key.
    pub key_json: String,
    /// Set true when claimed; CS reports only unused fallbacks.
    pub used: bool,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
