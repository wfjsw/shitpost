//! `thread_subscriptions` — MSC4306 per-user thread subscription state.
//!
//! Shape from `docs/design/schema-threads.json` and
//! `synapse/storage/schema/main/delta/92/04_thread_subscriptions.sql:16-59`
//! plus the conflict columns from `92/09_thread_subscriptions_update.sql:16-24`.
//!
//! One row per `(room_id, thread_id, user_id)`. `subscribed = 0` rows are
//! unsubscription tombstones; they keep the event ordering at which the
//! unsubscription happened so a stale automatic re-subscription is rejected.
//! The row's `stream_id` is its position on the per-user
//! `thread_subscriptions` stream and advances on every real change.
//!
//! `Relation` is empty: the schema has no foreign keys (project parity).

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "thread_subscriptions")]
pub struct Model {
    /// Position on the `thread_subscriptions` stream (per-user monotonic).
    #[sea_orm(primary_key)]
    pub stream_id: Idx,
    pub room_id: String,
    /// Thread root event id.
    pub thread_id: String,
    pub user_id: String,
    /// 1 = subscribed, 0 = tombstone.
    pub subscribed: i16,
    /// 1 = the subscription was made automatically by a client.
    pub automatic: i16,
    /// The cause event of an automatic subscription.
    pub automatic_cause: Option<String>,
    /// Event ordering at the unsubscription (NULL while subscribed).
    pub unsubscribed_at_stream_ordering: Option<Idx>,
    pub unsubscribed_at_topological_ordering: Option<Idx>,
    pub updated_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
