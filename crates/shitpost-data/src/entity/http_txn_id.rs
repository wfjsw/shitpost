//! `http_txn_id` — the durable HTTP transaction cache.
//!
//! Synapse has **no** table for this: `rest/client/transactions.py`
//! (`HttpTransactionCache`) is an in-process dict of in-flight requests with a
//! 30-60 minute TTL. The stateless contract forbids that, so the completed
//! responses live here (impl-plan blockers_resolved `http-txn-id`).
//!
//! Identity is `(requester_key, txn_id)` (UNIQUE):
//!
//! * `requester_key` — `user:<uid>:<did>` | `guest:<uid>` |
//!   `appservice:<as_id>` | `token:<token_id>` (MSC3970 shape of
//!   `_get_transaction_key`).
//! * `txn_id` — the `{txnId}` path component, or `'<METHOD> <path>'` when the
//!   endpoint has no txnId component.
//!
//! `method` / `path` record the request they answered (replay validation and
//! debugging). Only completed `(status_code, response_json)` tuples are
//! stored: raised errors — including UIAA `ErrorKind::Unauthorized` — are
//! never cached and re-execute. The row is written in the SAME transaction as
//! the operation's durable side effects, so a concurrent duplicate blocks on
//! the UNIQUE constraint and then replays the winner's response; a crash
//! rolls back both the cache row and the side effects. Event sends keep
//! `event_txn_id_device_id` as the event_id authority (Synapse shape).
//!
//! `created_ts`: unix ms; the authentication binary reaps rows older than one
//! hour (Synapse keeps its map 30-60 minutes).
//!
//! `Relation` is empty: the schema has no foreign keys (Synapse parity).

use super::{Idx, Ts};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "http_txn_id")]
pub struct Model {
    /// Surrogate PK. Allocated from `auth_id_seq` (never DB-autoincrement:
    /// SeaORM must not read the rowid back as this value).
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Idx,
    /// `user:<uid>:<did>` | `guest:<uid>` | `appservice:<as_id>` |
    /// `token:<token_id>`.
    pub requester_key: String,
    /// The `{txnId}` path component, or `'<METHOD> <path>'` when absent.
    pub txn_id: String,
    /// HTTP method of the cached request.
    pub method: String,
    /// Request path of the cached request.
    pub path: String,
    /// HTTP status of the cached response.
    pub status_code: i32,
    /// JSON response body (TEXT, Synapse parity).
    pub response_json: String,
    /// Epoch ms the response was cached. Reaped after one hour.
    pub created_ts: Ts,
}

#[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
