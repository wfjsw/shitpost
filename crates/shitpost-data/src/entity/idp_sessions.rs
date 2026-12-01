//! `idp_sessions` — one in-flight identity-provider authorization.
//!
//! Schema: `docs/design/identity-federation.md`, migration
//! `0230_identity.sql`. The stateless replacement for a process-local
//! discovery/session cache: `state`, `nonce` and the PKCE `code_verifier` live
//! here because the redirect and the callback can land on different processes.
//!
//! `state` is single-use: consumption flips `used_ts` in one conditional
//! UPDATE. `expiry_ts` bounds the whole flow.
//!
//! Primary key: `id`. Unique: `state`. No foreign keys.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "idp_sessions")]
pub struct Model {
    /// Opaque random id.
    #[sea_orm(primary_key)]
    pub id: String,
    /// Provider namespace.
    pub provider: String,
    /// CSRF state, echoed by the IdP.
    #[sea_orm(unique)]
    pub state: String,
    /// OIDC nonce, bound into the ID token.
    pub nonce: String,
    /// PKCE S256 verifier.
    pub code_verifier: String,
    /// Client return URL captured at redirect time.
    pub redirect_url: String,
    /// Unix ms.
    pub created_ts: Ts,
    /// Absolute expiry, Unix ms.
    pub expiry_ts: Ts,
    /// When the state was consumed, Unix ms.
    pub used_ts: Option<Ts>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
