//! `open_id_tokens` — OpenID tokens for `POST /user/{user_id}/openid/
//! request_token`.
//!
//! Synapse (`full.sql.postgres:528-532` + constraints 1048, 1239,
//! `databases/main/openid.py`). A separate credential family from
//! `access_tokens`: these do not authenticate Client-Server requests and are
//! never revoked by logout or password change — expiry only (Synapse
//! behaviour, carried as-is).
//!
//! Primary key: `token` (Synapse `open_id_tokens_pkey`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "open_id_tokens")]
pub struct Model {
    /// Opaque OpenID token. PRIMARY KEY (Synapse).
    #[sea_orm(primary_key)]
    pub token: String,
    /// Epoch ms after which the token is invalid.
    pub ts_valid_until_ms: Ts,
    /// User the token was issued for.
    pub user_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
