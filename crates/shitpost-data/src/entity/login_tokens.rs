//! `login_tokens` — short-lived `m.login.token` credentials (mainly SSO).
//!
//! Synapse delta `73/10login_tokens.sql` + `databases/main/registration.py`
//! (`add_login_token_to_user` 2122-2149, `_consume_login_token` 2154-2203,
//! `invalidate_login_tokens_by_session_id` 2227-2245,
//! `_delete_expired_login_tokens` 3012-3024).
//!
//! `generateLoginToken` mints a row; login consumes it (`used_ts`) and can
//! invalidate siblings by `auth_provider_session_id`. One-shot: a token with
//! `used_ts` set is never reusable. `expiry_ts` is absolute epoch ms
//! (Synapse: "Time after which the login token cannot be used").
//!
//! Primary key: `token` (Synapse `TEXT PRIMARY KEY`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "login_tokens")]
pub struct Model {
    /// Opaque login token. PRIMARY KEY (Synapse).
    #[sea_orm(primary_key)]
    pub token: String,
    /// User the token authenticates as.
    pub user_id: String,
    /// Epoch ms after which the token is invalid.
    pub expiry_ts: Ts,
    /// Epoch ms of first consume (or invalidation). NULL = unused.
    pub used_ts: Option<Ts>,
    /// SSO identity provider that issued the login, when applicable.
    pub auth_provider_id: Option<String>,
    /// IdP session id; used to invalidate sibling login tokens.
    pub auth_provider_session_id: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
