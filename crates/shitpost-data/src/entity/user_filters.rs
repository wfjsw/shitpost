//! `user_filters` — see `docs/design/schema-account_data.json` and
//! `synapse/storage/schema/main`.
//!
//! Primary key: (user_id, filter_id) — Synapse's `user_filters_unique` UNIQUE
//! index. `filter_id` is allocated per user as MAX(filter_id)+1 inside a
//! transaction (retry on unique violation); identical filter bodies are
//! reused. Keyed on the full MXID only (Synapse's post-76/02 `full_user_id`
//! rebuild history is not carried).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse
//! parity), and cascade deletes are explicit repository calls in one
//! transaction.

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_filters")]
pub struct Model {
    /// Full MXID (CS form).
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Per-user filter id starting at 0.
    #[sea_orm(primary_key)]
    pub filter_id: Idx,
    /// Canonical-JSON-encoded filter body. Synapse stores bytea; TEXT is the
    /// portable spelling (see 0900_account_data.sql header).
    pub filter_json: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
