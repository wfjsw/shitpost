//! `threepid_validation_session` — in-flight 3pid validation sessions
//! (email / msisdn requestToken).
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `delta/55/track_threepid_validations.sql:34-41` (also
//! `full.sql.postgres:841-848`). Tracks client_secret, send attempts, and
//! when the token was validated.
//!
//! Primary key: (session_id) — server-generated session id.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "threepid_validation_session")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub session_id: String,
    pub medium: String,
    pub address: String,
    pub client_secret: String,
    /// Unix ms. Rate-limits resends (Synapse: 1 per 1s per session).
    pub last_send_attempt: Ts,
    /// NULL until the client proves ownership.
    pub validated_at: Option<Ts>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
