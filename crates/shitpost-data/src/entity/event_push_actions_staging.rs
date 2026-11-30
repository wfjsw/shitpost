//! `event_push_actions_staging` — uncommitted push actions for in-flight event
//! persistence.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:345-353`
//! (plus 73/05 `inserted_ts`, 72/06 `thread_id`).
//!
//! Inserted during `persist_events`, copied into `event_push_actions` on
//! commit (`repo::push::flush_staging_txn`, Synapse
//! `_set_push_actions_for_event_and_users_txn`), deleted if persist fails.
//! Synapse has NO unique constraint here (the persist path serialises its own
//! writes) — `(event_id, user_id)` is modelled as the SeaORM key only because
//! `DeriveEntityModel` requires one; the migration adds no uniqueness.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Ts;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_push_actions_staging")]
pub struct Model {
    /// Logical key only — no DB unique (Synapse parity).
    #[sea_orm(primary_key)]
    pub event_id: String,
    /// Logical key only — no DB unique (Synapse parity).
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// Serialized action list (`_serialize_action` compression).
    pub actions: String,
    pub notif: i16,
    pub highlight: i16,
    /// MSC2654 count-as-unread.
    pub unread: Option<i16>,
    /// Thread root event_id, or `'main'`.
    pub thread_id: String,
    /// Unix ms; drives `clear_old_push_actions_staging`.
    pub inserted_ts: Option<Ts>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
