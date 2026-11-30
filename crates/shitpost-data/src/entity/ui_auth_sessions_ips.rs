//! `ui_auth_sessions_ips` — IPs and user agents seen during a UIAA session.
//!
//! Synapse (`full.sql.postgres:869-873`, delta 58/07,
//! `databases/main/ui_auth.py:288-319`). Written on every UIA attempt and
//! read back when building/replaying the session. Kept with
//! `ui_auth_sessions` so it is not a hidden process-local sidecar.
//!
//! Primary key: `(session_id, ip, user_agent)` — Synapse declares
//! `UNIQUE (session_id, ip, user_agent)` and no PRIMARY KEY; the unique key
//! is promoted so the insert-if-absent has a conflict target.
//!
//! Synapse's FK to `ui_auth_sessions(session_id)` is not ported;
//! `delete_old_ui_auth_sessions` removes these rows explicitly in the same
//! transaction as the parent session.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "ui_auth_sessions_ips")]
pub struct Model {
    /// The corresponding UIA session.
    #[sea_orm(primary_key)]
    pub session_id: String,
    /// Client IP recorded for this session.
    #[sea_orm(primary_key)]
    pub ip: String,
    /// Client user agent recorded for this session.
    #[sea_orm(primary_key)]
    pub user_agent: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
