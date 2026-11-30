//! `e2e_cross_signing_keys` — cross-signing public keys (history rows).
//!
//! `master` / `self_signing` / `user_signing` keys are INSERTed (never
//! updated in place) so replacements keep history; readers take the row with
//! the highest `stream_id` per `(user_id, keytype)`. `stream_id` is a
//! multi-writer stream token allocated inside the caller's transaction via
//! `streams::allocate_stream_ids` — never from process memory.
//! Synapse parity: `storage/schema/main/full_schemas/72/full.sql.postgres:217-222`,
//! deltas 83/05 (`updatable_without_uia_before_ms`), 85/02 (`instance_name`),
//! 58/23 + 85/03 (the two unique indexes).
//!
//! Natural key (Synapse `e2e_cross_signing_keys_idx`): `(user_id, keytype, stream_id)`;
//! `stream_id` is also globally unique (`e2e_cross_signing_keys_stream_idx`).
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "e2e_cross_signing_keys")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// `'master' | 'self_signing' | 'user_signing'`.
    #[sea_orm(primary_key)]
    pub keytype: String,
    /// JSON text of the `CrossSigningKey` object.
    pub keydata: String,
    /// Multi-writer stream id (unique on its own).
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    /// UIAA grant for master-key replacement (83/05); NULL unless granted.
    pub updatable_without_uia_before_ms: Option<Ts>,
    /// Writer identity for the multi-writer stream machinery (85/02).
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
