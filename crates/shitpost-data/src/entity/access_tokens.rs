//! `access_tokens` — the authority on whether an access token is valid.
//!
//! Synapse's table, unchanged (`full.sql.postgres:15-25`). `token` is the
//! opaque string the client sends; a token is valid iff its row exists and is
//! not past `valid_until_ms`. `logout`, `logout/all`, device deletion, and
//! password change all revoke through this table. See `docs/ARCHITECTURE.md`,
//! "Authentication".
//!
//! `id` is allocated from the `auth_id_seq` row `'access_tokens'` inside the
//! inserting statement (Synapse's in-memory `IdGenerator` is forbidden by the
//! stateless contract — see `repo/auth.rs`).
//!
//! `puppets_user_id`: appservice puppet the request acts as. The auth
//! authority resolves the effective user as
//! `COALESCE(puppets_user_id, user_id)` (Synapse `_query_for_auth`).
//!
//! `refresh_token_id`: the refresh token that produced this access token.
//! Synapse declares `ON DELETE CASCADE` from `refresh_tokens(id)`; the schema
//! has no foreign keys, so `repo/auth.rs` deletes the linked rows explicitly
//! in the same transaction (`replace_refresh_token`, `user_delete_*`).
//!
//! `used`: set when a refresh-derived access token is presented, so a later
//! refresh of its parent token is recognised as reuse. Nullable like Synapse;
//! NULL reads as false.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "access_tokens")]
pub struct Model {
    /// Surrogate PK. Allocated from `auth_id_seq` (never DB-autoincrement:
    /// SeaORM must not read the rowid back as this value).
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Idx,
    /// The opaque token string the client sends as `Authorization: Bearer`.
    #[sea_orm(unique)]
    pub token: String,
    /// Token owner MXID (the appservice itself when `puppets_user_id` is set).
    pub user_id: String,
    /// Device the token belongs to. NULL for some appservice/guest cases
    /// (matches Synapse).
    pub device_id: Option<String>,
    /// When the token stops being valid. `None` is "does not expire".
    pub valid_until_ms: Option<Ts>,
    /// Appservice puppet target the request acts as.
    pub puppets_user_id: Option<String>,
    /// Epoch ms of the last successful lookup. `None` until first validated.
    pub last_validated: Option<Ts>,
    /// The refresh token this access token was issued alongside.
    pub refresh_token_id: Option<Idx>,
    /// `true` once presented (refresh-rotation reuse detection).
    pub used: Option<bool>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
