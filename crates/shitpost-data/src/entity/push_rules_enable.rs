//! `push_rules_enable` — per-rule enabled/disabled override
//! (`setPushRuleEnabled` / `isPushRuleEnabled`).
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:581-586`.
//!
//! Primary key: `id`, allocated as `max(id) + 1` inside the writing
//! transaction (Synapse's in-memory `IdGenerator` is forbidden). An absent row
//! means the rule's baked-in default (enabled). `enabled` is NULLable to match
//! Synapse; readers treat NULL as enabled (`COALESCE(enabled, 1)`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "push_rules_enable")]
pub struct Model {
    /// Allocated as `max(id) + 1` inside the writing transaction.
    #[sea_orm(primary_key)]
    pub id: Idx,
    pub user_name: String,
    pub rule_id: String,
    /// 0 = disabled, 1 = enabled. NULL treated as enabled by readers.
    pub enabled: Option<i16>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
