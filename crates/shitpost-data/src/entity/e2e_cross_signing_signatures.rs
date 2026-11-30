//! `e2e_cross_signing_signatures` — cross-signing signatures over devices or
//! users.
//!
//! `POST /keys/signatures/upload` upserts rows. `user_id` is the signer,
//! `key_id` its signing key id (e.g. `ed25519:...`); `target_device_id` is the
//! empty string when the signature is over a user-signing key (the CS-visible
//! shape). Synapse parity: `storage/schema/main/full_schemas/72/full.sql.postgres:223-229`
//! plus the 4-tuple uniqueness (delta 94/10 shape).
//!
//! Natural key (Synapse 94/10): `(user_id, target_user_id, target_device_id, key_id)`.
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "e2e_cross_signing_signatures")]
pub struct Model {
    /// Signer user id.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Signer public key id (e.g. `ed25519:...`).
    #[sea_orm(primary_key)]
    pub key_id: String,
    /// User whose key/device is signed.
    #[sea_orm(primary_key)]
    pub target_user_id: String,
    /// Device being signed; `''` when signing a user-signing key.
    #[sea_orm(primary_key)]
    pub target_device_id: String,
    /// The signature itself (base64).
    pub signature: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
