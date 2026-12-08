//! `user_signature_stream` — cross-signing signature changes.
//!
//! One row per `(stream_id, signed user, signing user)` recorded when a
//! cross-signing signature over a user's master key is stored (and when a
//! user-signing key is uploaded); read by `GET /keys/changes` through
//! `get_users_whose_signatures_changed`. `stream_id` is a multi-writer
//! device-list stream id allocated inside the caller's transaction.
//!
//! Synapse parity: `storage/schema/main/full_schemas/72/full.sql.postgres`
//! (`user_signatures_changes`) and `DeviceHandler.notify_user_signature_update`.
//!
//! Natural key: the whole row `(stream_id, user_id, from_user_id)`.
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "user_signature_stream")]
pub struct Model {
    /// Device-list stream id.
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    /// User whose cross-signing key received (or dropped) signatures.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// User who made (or dropped) the signatures.
    #[sea_orm(primary_key)]
    pub from_user_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
