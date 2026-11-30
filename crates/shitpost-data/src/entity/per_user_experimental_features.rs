//! `per_user_experimental_features` — per-user overlays for experimental
//! features (CS: the `/versions` unstable_features overlay).
//!
//! Synapse: `storage/schema/main/delta/76/03_per_user_experimental_features.sql`,
//! read/written by `storage/databases/main/experimental_features.py`
//! (`list_enabled_features`, `set_features_for_user`, `is_feature_enabled`).
//! See `migrations/0150_accounts_experimental.sql`.
//!
//! Primary key: `(user_id, feature)` — Synapse's `PRIMARY KEY (user_id,
//! feature)`.
//!
//! `Relation` is empty: the schema has no foreign keys (the project drops
//! Synapse's `REFERENCES users(name)`; cascade deletes are explicit
//! repository calls).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "per_user_experimental_features")]
pub struct Model {
    /// Full MXID. PK part.
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: String,
    /// Feature name (Synapse's `ExperimentalFeature` value). PK part.
    #[sea_orm(primary_key, auto_increment = false)]
    pub feature: String,
    /// Whether the feature is enabled for this user. Defaults false.
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
