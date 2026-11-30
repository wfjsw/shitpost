//! `sessions` — generic durable session key-value store.
//!
//! Synapse (`full.sql.postgres:807-812` + 1118,
//! `databases/main/session.py:61-151`). Used by SSO login continuations:
//! `(session_type, session_id)` -> JSON `value`, with `expiry_time_ms`.
//! Replaces the process-local session dicts; here it is only ever a durable
//! scratch row with an expiry. `get_session` treats a row past
//! `expiry_time_ms` as absent even before the reaper deletes it.
//!
//! Primary key: `(session_type, session_id)` — Synapse declares
//! `UNIQUE (session_type, session_id)` and no PRIMARY KEY; the unique key is
//! promoted so upserts have a conflict target.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "sessions")]
pub struct Model {
    /// Namespace of the session (e.g. SSO / UIAA continuation).
    #[sea_orm(primary_key)]
    pub session_type: String,
    /// Session key within the type.
    #[sea_orm(primary_key)]
    pub session_id: String,
    /// JSON payload stored by the caller (TEXT, Synapse parity).
    pub value: String,
    /// Epoch ms after which the row is invisible and may be deleted.
    pub expiry_time_ms: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
