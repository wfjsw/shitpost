//! `pushers` — per-(user, app_id, pushkey) HTTP/email pusher registrations.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:604-620`
//! (as `pushers2`, plus 73/02 `enabled`, 73/03 `device_id`,
//! 85/02 `instance_name`).
//!
//! Primary key: `id` — also the pushers-stream position (MultiWriterIdGenerator
//! over `(pushers, instance_name, id)` and `(deleted_pushers, instance_name,
//! stream_id)`). Synapse's legacy `access_token` column is dropped; `device_id`
//! replaces it.
//!
//! DB-level `UNIQUE (app_id, pushkey, user_name)` (Synapse
//! `pushers2_app_id_pushkey_user_name_key`) is not modelled as a SeaORM
//! attribute; the migration owns it and the repository upserts on that target.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity), and
//! cascade deletes are explicit repository calls in one transaction.

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "pushers")]
pub struct Model {
    /// Pushers-stream id. Allocated from `stream_sequences.pushers_sequence`.
    #[sea_orm(primary_key)]
    pub id: Idx,
    /// Matrix user_id of the pusher owner (Synapse column name kept).
    pub user_name: String,
    /// CS postPusher profile_tag. `''` when absent so rows are total.
    pub profile_tag: String,
    /// `'http'` | `'email'`.
    pub kind: String,
    pub app_id: String,
    pub app_display_name: String,
    pub device_display_name: String,
    pub pushkey: String,
    /// pushkey_ts (Unix ms).
    pub ts: Ts,
    pub lang: Option<String>,
    /// JSON object as text (http: url + format; email: brand, ...).
    pub data: Option<String>,
    pub enabled: bool,
    /// Device the pusher is bound to (73/03).
    pub device_id: Option<String>,
    /// Last `events.stream_ordering` successfully pushed.
    pub last_stream_ordering: Option<Idx>,
    pub last_success: Option<Ts>,
    pub failing_since: Option<Ts>,
    /// Multi-writer stream writer name.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
