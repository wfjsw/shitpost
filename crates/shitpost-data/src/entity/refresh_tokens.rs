//! `refresh_tokens` — MSC2918 refresh tokens.
//!
//! Synapse (`full.sql.postgres:665-673`, deltas 59/14, 65/10). Each refresh
//! mints a new refresh token and links it via `next_token_id`;
//! `access_tokens.refresh_token_id` points at the refresh that produced the
//! access token. `repo/auth.rs::lookup_refresh_token` returns the
//! `next_token_id` and the "already refreshed / already used" hints so the
//! rotation-reuse rule can be applied.
//!
//! `id` is allocated from the `auth_id_seq` row `'refresh_tokens'` inside the
//! inserting statement (Synapse's in-memory `IdGenerator` is forbidden).
//!
//! `next_token_id`: the refresh token that replaced this one. Synapse
//! declares `ON DELETE CASCADE` from `refresh_tokens(id)`; with no foreign
//! keys, `replace_refresh_token` deletes the old successor and the
//! predecessors explicitly in one transaction.
//!
//! `expiry_ts`: epoch ms after which this row is invalid (`NULL` = unlimited
//! until used). `ultimate_session_expiry_ts`: hard session end that cannot be
//! extended past (`NULL` = refreshable indefinitely).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "refresh_tokens")]
pub struct Model {
    /// Surrogate PK. Allocated from `auth_id_seq` (never DB-autoincrement:
    /// SeaORM must not read the rowid back as this value).
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Idx,
    /// User the refresh session belongs to.
    pub user_id: String,
    /// Device the refresh session belongs to. NOT NULL as in Synapse.
    pub device_id: String,
    /// Opaque random refresh token.
    #[sea_orm(unique)]
    pub token: String,
    /// The refresh token that replaced this one (rotation).
    pub next_token_id: Option<Idx>,
    /// Epoch ms after which this refresh token is invalid.
    pub expiry_ts: Option<Ts>,
    /// Hard session end; cannot be extended past this.
    pub ultimate_session_expiry_ts: Option<Ts>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
