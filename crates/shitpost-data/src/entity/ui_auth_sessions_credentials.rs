//! `ui_auth_sessions_credentials` — completed UIAA stage results.
//!
//! Synapse (`full.sql.postgres:864-868`, delta 58/03,
//! `databases/main/ui_auth.py:141-196`). One row per `(session_id,
//! stage_type)`; upserted so re-completing a stage is idempotent
//! (registration). Read when deciding which stages remain.
//!
//! Primary key: `(session_id, stage_type)` — Synapse declares
//! `UNIQUE (session_id, stage_type)` and no PRIMARY KEY; the unique key is
//! promoted so the upsert has a conflict target.
//!
//! Synapse's `ON DELETE`-less FK to `ui_auth_sessions(session_id)` is not
//! ported; `delete_old_ui_auth_sessions` removes these rows explicitly in the
//! same transaction as the parent session.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "ui_auth_sessions_credentials")]
pub struct Model {
    /// The corresponding UIA session.
    #[sea_orm(primary_key)]
    pub session_id: String,
    /// The stage type (`m.login.password`, `m.login.terms`, ...).
    #[sea_orm(primary_key)]
    pub stage_type: String,
    /// JSON-encoded stage verification result (TEXT, Synapse parity).
    pub result: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
