//! `ui_auth_sessions` — user-interactive authentication sessions.
//!
//! Synapse (`full.sql.postgres:855-863`, deltas 58/03 and 58/07,
//! `databases/main/ui_auth.py:54-114`). One row per UIAA flow (registration,
//! password change, device delete, deactivate). The `(clientdict, uri,
//! method)` tuple is immutable for the session lifetime and is re-checked at
//! every stage. Persisted so UIAA spans processes without an in-memory
//! session map.
//!
//! Primary key: `session_id` — Synapse declares `UNIQUE (session_id)` and no
//! PRIMARY KEY; the unique key is promoted so `ActiveModel` updates can name
//! the row. `session_id` is client-facing (Synapse: `random_string(24)`) and
//! is generated with DB-side entropy, retrying on unique conflict.
//!
//! `serverdict` / `clientdict`: JSON dicts as TEXT (Synapse parity). The
//! repository boundary decodes them to `serde_json::Value`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "ui_auth_sessions")]
pub struct Model {
    /// Client-facing session id. Synapse's PK (via UNIQUE).
    #[sea_orm(primary_key)]
    pub session_id: String,
    /// Epoch ms of session creation.
    pub creation_time: Ts,
    /// JSON dict of server-side session data. Empty object initially.
    pub serverdict: String,
    /// JSON dict from the client request root (not the `auth` key).
    pub clientdict: String,
    /// URI the UIA session was initiated with (immutable).
    pub uri: String,
    /// HTTP method the UIA session was initiated with (immutable).
    pub method: String,
    /// Human-readable description of the operation being authorised.
    pub description: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
