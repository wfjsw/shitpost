//! `push_rules` — per-user push rules (user-defined, plus default-rule
//! overrides stored with `priority_class = -1`).
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:572-580`.
//!
//! Primary key: `id`. Synapse backed this with an in-memory `IdGenerator`
//! (`MAX(id)+1` cached in process memory) — forbidden by the stateless
//! contract; `repo::push` allocates `max(id) + 1` inside the caller's
//! transaction. DB-level `UNIQUE (user_name, rule_id)` is owned by the
//! migration (Synapse `push_rules_user_name_rule_id_key`).
//!
//! `priority_class` uses Synapse's numbering (`synapse/push/rulekinds.py`
//! `PRIORITY_CLASS_MAP`): underride=1, sender=2, room=3, content=4, override=5.
//! Higher class runs first; within a class higher `priority` runs first.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "push_rules")]
pub struct Model {
    /// Allocated as `max(id) + 1` inside the writing transaction.
    #[sea_orm(primary_key)]
    pub id: Idx,
    pub user_name: String,
    pub rule_id: String,
    /// Synapse `PRIORITY_CLASS_MAP`: underride=1 .. override=5; default-rule
    /// action overrides use -1.
    pub priority_class: i16,
    /// Higher runs first within `priority_class`. Renumbers on insert.
    pub priority: i32,
    /// JSON array of condition objects, as text.
    pub conditions: String,
    /// JSON array of action objects/strings, as text.
    pub actions: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
