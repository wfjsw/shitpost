//! `dehydrated_devices` — one dehydrated device per user (MSC3814).
//!
//! `device_id` points at the ordinary `devices` row (`hidden = false`), whose
//! keys, one-time keys, and fallback key live in the normal per-device `e2e_*`
//! tables. `device_data` is the opaque, algorithm-tagged JSON object the client
//! uploaded; the server never interprets it. `created_ts` is Unix ms.
//!
//! Natural key: `user_id` (one device per user); `device_id` is unique so a
//! later upload cannot silently steal a row with the same device id.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "dehydrated_devices")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    pub device_id: String,
    /// Opaque JSON text of the uploaded `device_data`.
    pub device_data: String,
    pub created_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
