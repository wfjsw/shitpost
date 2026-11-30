//! `threepid_validation_token` — single-use tokens mailed/SMS'd during 3pid
//! validation.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `delta/55/track_threepid_validations.sql:43-50` (also
//! `full.sql.postgres:849-854`). One session can have several tokens;
//! lookup is by token, cull is by expires.
//!
//! Primary key: (token).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "threepid_validation_token")]
pub struct Model {
    /// Client-visible single-use token. PK.
    #[sea_orm(primary_key)]
    pub token: String,
    pub session_id: String,
    /// Optional redirect after validation (homeserver-side).
    pub next_link: Option<String>,
    /// Unix ms.
    pub expires: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
