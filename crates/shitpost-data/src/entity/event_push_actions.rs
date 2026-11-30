//! `event_push_actions` — per-(event, user) evaluated push actions.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:332-343`
//! (plus 58/15 `unread`, 72/06 `thread_id`, 77/06 NOT NULL on `thread_id`).
//!
//! Synapse has NO primary key: the table carries
//! `UNIQUE (room_id, event_id, user_id, profile_tag)`
//! (`event_id_user_id_profile_tag_uniqueness`), and that unique is owned by
//! the migration. SeaORM needs a key for the Model and rejects NULLable key
//! parts (`TryFromU64`), so the model's key is the non-null subset
//! `(room_id, event_id, user_id)`; `profile_tag` is a plain NULLable column
//! here and the real upsert conflict target (all four columns) is used by raw
//! SQL in `repo/push`. `profile_tag` NULLs are distinct in every backend's
//! unique indexes, so rows with NULL `profile_tag` may repeat — exactly
//! Synapse's behaviour (kept deliberately).
//!
//! Non-highlight rows are rotated into `event_push_summary` and deleted after
//! the retention window; highlight rows are kept.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "event_push_actions")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub room_id: String,
    #[sea_orm(primary_key)]
    pub event_id: String,
    #[sea_orm(primary_key)]
    pub user_id: String,
    /// NULLable and NULL-distinct in the DB unique (Synapse parity). Not part
    /// of the SeaORM key: NULLable key parts do not implement `TryFromU64`.
    pub profile_tag: Option<String>,
    /// Serialized action list (`_serialize_action` compression: the empty
    /// string stands for DEFAULT_NOTIF_ACTION / DEFAULT_HIGHLIGHT_ACTION).
    pub actions: String,
    pub topological_ordering: Option<Idx>,
    pub stream_ordering: Option<Idx>,
    /// 1 when the rule's actions contain `notify`, else 0/NULL.
    pub notif: Option<i16>,
    pub highlight: Option<i16>,
    /// MSC2654 count-as-unread.
    pub unread: Option<i16>,
    /// Thread root event_id, or the literal `'main'`
    /// (Synapse `MAIN_TIMELINE`).
    pub thread_id: String,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
