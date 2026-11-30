//! `account_validity` — account-expiration (MSC3013-style) state.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `storage/schema/main/full_schemas/72/full.sql.postgres:39-45` plus
//! `delta/54/account_validity_with_renewal.sql` (renewal token) and
//! `59/12` (`token_used_ts_ms`).
//!
//! Primary key: (user_id). A row is absent when the user has no expiry
//! (the feature is optional; disabled means "never create rows", the same
//! as Synapse).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "account_validity")]
pub struct Model {
    /// Full MXID. PK.
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Unix ms.
    pub expiration_ts_ms: Ts,
    /// Whether the expiry warning mail has been sent.
    pub email_sent: bool,
    /// One-shot token for the account-validity renewal UI.
    pub renewal_token: Option<String>,
    /// Unix ms when the renewal token was consumed.
    pub token_used_ts_ms: Option<Ts>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
