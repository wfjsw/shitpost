//! `ignored_users` — see `docs/design/schema-account_data.json` (owned here as
//! the m.ignored_user_list denormalization) and
//! `synapse/storage/schema/main/delta/59/01ignored_user.py`.
//!
//! Primary key: (ignorer_user_id, ignored_user_id) — Synapse's
//! `ignored_users_uniqueness` UNIQUE index; the table has no surrogate id.
//! Written only by the account_data write path (add/remove of
//! `m.ignored_user_list`, including the content `'{}'` tombstone) and read in
//! bulk by filters/visibility and push.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "ignored_users")]
pub struct Model {
    /// The user who is ignoring (a local user).
    #[sea_orm(primary_key)]
    pub ignorer_user_id: String,
    /// The user being ignored (local or remote).
    #[sea_orm(primary_key)]
    pub ignored_user_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
