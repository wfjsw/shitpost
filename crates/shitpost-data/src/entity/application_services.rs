//! `application_services` — the durable application-service registry.
//!
//! INVENTED table: Synapse keeps AS definitions in YAML
//! (`synapse/config/appservice.py` `load_appservices` +
//! `synapse/appservice/__init__.py` `ApplicationService`) and never persists
//! them. We mirror the registry into SQL because CS token lookup
//! (`api/auth/base.py` `get_appservice_user`), namespace / exclusive-user
//! checks (`handlers/register.py` `appservice_register`,
//! `validate_appservice_can_control_user_id`) and AS interest matching must
//! share one authority across processes. Write path is the idempotent config
//! import at appservice-binary startup (RESOLVED.md `overbuilt-surfaces`);
//! CS handlers only read.
//!
//! Primary key: `id` (Synapse `ApplicationService.id` — the `as_id`; Synapse
//! forbids `'|'` in it). UNIQUE (`token`) and UNIQUE (`sender`) carry Synapse's
//! YAML-load rejections of duplicate `as_token` / sender MXIDs as table
//! constraints (`full.sql.postgres` has no such table; see
//! `migrations/1500_appservice.sql`).
//!
//! `namespaces` / `protocols` / `ip_range_whitelist` are JSON payloads in TEXT
//! columns (Synapse parity: they never hit SQL, and the workspace's `sea-orm`
//! dependency does not enable `with-json` — same choice as
//! `entity/ui_auth_sessions.rs`). The repository boundary decodes them to
//! `serde_json::Value` (`ip_range_whitelist` stays a JSON-encoded string,
//! matching `shitpost_core::types::ApplicationService`).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "application_services")]
pub struct Model {
    /// `as_id`. Synapse `ApplicationService.id`.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    /// `as_token` — CS auth for `m.login.application_service` and AS-only
    /// register. UNIQUE (Synapse rejects duplicates at config load).
    pub token: String,
    /// Full MXID of the appservice's own user (`ApplicationService.sender`).
    /// UNIQUE; `get_app_service_by_sender` matches this column.
    pub sender: String,
    /// Base URL of the AS (`ApplicationService.url`, trailing `'/'` rstripped
    /// at load). Needed for ping, third-party lookups and AS transaction push.
    pub url: Option<String>,
    /// Token the HS presents to the AS on outbound AS-API calls.
    pub hs_token: Option<String>,
    /// JSON object `{"users":[{regex,exclusive}],"aliases":[...],"rooms":[...]}`
    /// — `ApplicationService.namespaces` before regex pre-compilation.
    pub namespaces: Option<String>,
    /// JSON array of protocol names (`ApplicationService.protocols`).
    pub protocols: Option<String>,
    /// `ApplicationService.rate_limited` (default true).
    pub rate_limited: bool,
    /// `ApplicationService.supports_ephemeral` /
    /// `supports_unstable_ephemeral` collapsed to one flag (MSC2409).
    pub supports_ephemeral: bool,
    /// JSON array of CIDR strings checked by `get_appservice_user` when an AS
    /// token is used on the CS API.
    pub ip_range_whitelist: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
