//! `push_rules_stream` — multi-writer stream of push-rule mutations.
//!
//! Shape from `docs/design/schema-push.json` and
//! `synapse/storage/schema/main/full_schemas/72/full.sql.postgres:587-597`
//! (plus 85/02 `instance_name`).
//!
//! Source of `StreamToken.push_rules_key` and of
//! `have_push_rules_changed_for_user`. `stream_id` comes from
//! `stream_sequences.push_rules_stream_sequence` (MultiWriterIdGenerator).
//!
//! Synapse has NO primary key here — only
//! `INDEX (stream_id)` and `INDEX (user_id, stream_id)`. `stream_id` is
//! modelled as the SeaORM key because `DeriveEntityModel` requires one; the
//! migration enforces no uniqueness.
//!
//! `op` is Synapse's `_insert_push_rules_update_txn` vocabulary:
//! `ADD` | `DELETE` | `ENABLE` | `DISABLE` | `ACTIONS`.
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::Idx;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "push_rules_stream")]
pub struct Model {
    /// From `stream_sequences.push_rules_stream_sequence`. NOT unique.
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    /// `events.stream_ordering` at the time of the rule change
    /// (Synapse: `self._stream_id_gen.get_current_token()`).
    pub event_stream_ordering: Idx,
    pub user_id: String,
    pub rule_id: String,
    /// `ADD` | `DELETE` | `ENABLE` | `DISABLE` | `ACTIONS`.
    pub op: String,
    pub priority_class: Option<i16>,
    pub priority: Option<i32>,
    /// JSON array of condition objects, as text.
    pub conditions: Option<String>,
    /// JSON array of action objects/strings, as text.
    pub actions: Option<String>,
    /// Multi-writer stream writer name.
    pub instance_name: Option<String>,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
