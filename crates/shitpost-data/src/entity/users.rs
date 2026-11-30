//! `users` — local Matrix accounts. One row per MXID.
//!
//! Schema: `docs/design/schema-accounts.json`, Synapse
//! `storage/schema/main/full_schemas/72/full.sql.postgres:942-956` plus the
//! column deltas (`upgrade_ts`, `is_guest`, consent columns, `user_type`,
//! `deactivated`, `shadow_banned`, `approved`, `locked`, `suspended`).
//!
//! Primary key: (name) — the full MXID. Synapse carries only UNIQUE(name);
//! the design upgrades it to a PK (not CS-visible).
//!
//! `creation_ts` is Unix milliseconds (project convention). Synapse stores
//! seconds here; every consumer in this tree uses `Ts`.
//!
//! `admin` / `is_guest` / `deactivated` are SMALLINT 0/1 as in Synapse;
//! `shadow_banned` and `approved` are nullable with no default (NULL
//! `approved` means "not in approval mode"); `locked` / `suspended` are
//! `NOT NULL DEFAULT FALSE`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity),
//! and cascade deletes are explicit repository calls in one transaction.

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "users")]
pub struct Model {
    /// Full MXID, e.g. `@alice:example.com`.
    #[sea_orm(primary_key)]
    pub name: String,
    /// Argon2/bcrypt hash. NULL for guest and SSO-only accounts.
    pub password_hash: Option<String>,
    /// Unix ms at registration.
    pub creation_ts: Option<Ts>,
    /// 0/1 server admin flag.
    #[sea_orm(default_value = 0)]
    pub admin: i16,
    /// Unix ms of the last guest upgrade; written at register_user.
    pub upgrade_ts: Option<Ts>,
    /// 0/1 guest flag.
    #[sea_orm(default_value = 0)]
    pub is_guest: i16,
    /// Set when an appservice registers the user (M_EXCLUSIVE namespace).
    pub appservice_id: Option<String>,
    /// Terms-of-service version the user accepted.
    pub consent_version: Option<String>,
    /// Server-notice consent reminder already sent.
    pub consent_server_notice_sent: Option<String>,
    /// Unix ms when `consent_version` was accepted.
    pub consent_ts: Option<Ts>,
    /// One of UserTypes (support, bot, ...) or NULL for a normal user.
    pub user_type: Option<String>,
    /// 0/1. Set by deactivateAccount.
    #[sea_orm(default_value = 0)]
    pub deactivated: i16,
    /// Admin shadow-ban. Synapse has no DEFAULT (nullable).
    pub shadow_banned: Option<bool>,
    /// Registration approval. NULL means "not in approval mode".
    pub approved: Option<bool>,
    /// Admin lock: blocks login.
    #[sea_orm(default_value = false)]
    pub locked: bool,
    /// Admin suspend.
    #[sea_orm(default_value = false)]
    pub suspended: bool,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
