//! `registration_tokens` — shared-secret tokens for
//! `m.login.registration_token` (MSC3282).
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `delta/63/01create_registration_tokens.sql:35-50` (also
//! `full.sql.postgres:674-680`). `pending` / `completed` counters let
//! concurrent registrations be guarded against overspending `uses_allowed`
//! without any process-local allocator.
//!
//! Primary key: (token) — Synapse's `UNIQUE (token)`. The token is a
//! client-visible secret.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "registration_tokens")]
pub struct Model {
    /// Client-visible secret. PK.
    #[sea_orm(primary_key)]
    pub token: String,
    /// NULL means unlimited uses.
    pub uses_allowed: Option<i32>,
    /// Registrations currently holding the token.
    #[sea_orm(default_value = 0)]
    pub pending: i32,
    /// Registrations that finished with the token.
    #[sea_orm(default_value = 0)]
    pub completed: i32,
    /// Unix ms, NULL means never expires.
    pub expiry_time: Option<Ts>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
