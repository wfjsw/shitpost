//! Free-function repositories, one module per domain plus `persist`.
//!
//! Repositories read like Synapse storage methods (`get_room`,
//! `persist_events`, `store_room`, ...) and are FREE FUNCTIONS taking
//! `&impl ConnectionTrait` or `&DatabaseTransaction`. No `&self`, no
//! repository struct, no cached handle — a repository is a pure function of
//! its connection and its arguments (the stateless contract).
//!
//! Multi-statement writes that need atomicity take the caller's transaction
//! (see [`persist`]); nothing hides a Linearizer.
//!
//! Shared row structs (`UserInfo`, `StoredEvent`, ...) live in
//! `shitpost_core::types` and are re-exported here so a domain module needs
//! one import for the cross-domain vocabulary.

pub mod account_data;
pub mod accounts;
pub mod appservice;
pub mod auth;
pub mod dehydrated_devices;
pub mod delayed_events;
pub mod devices;
pub mod directory;
pub mod ephemeral;
pub mod events;
pub mod federation;
pub mod federation_outbox;
pub mod identity;
pub mod keys;
pub mod media;
pub mod membership_projection;
pub mod moderation;
pub mod persist;
pub mod push;
pub mod relations;
pub mod room_batch;
pub mod room_migration;
pub mod room_snapshot;
pub mod rooms;
pub mod sliding_sync;
pub mod state;
pub mod streams;
pub mod thread_subscriptions;
pub mod threads;
pub mod to_device;
pub mod user_migration;
pub mod wakeup;

pub use events::plain_text_topic;
pub use shitpost_core::types::{
    DeviceKeysRow, DeviceRow, PersistResult, ProfileInfo, StoredEvent, TokenLookupResult, UserInfo,
};

use sea_orm::{DbBackend, Statement, Value};

/// Build a [`Statement`], rewriting `?` placeholders to `$n` on PostgreSQL.
///
/// Every raw query in the repository layer writes `?` and binds positionally,
/// so the SQL text stays backend-neutral; PostgreSQL only accepts `$n`.
pub fn sql_stmt(
    backend: DbBackend,
    sql: impl Into<String>,
    values: impl IntoIterator<Item = Value>,
) -> Statement {
    let sql = sql.into();
    let values: Vec<Value> = values.into_iter().collect();
    if backend == DbBackend::Postgres {
        let mut out = String::with_capacity(sql.len() + values.len() * 2);
        for (index, part) in sql.split('?').enumerate() {
            if index > 0 {
                out.push('$');
                out.push_str(&index.to_string());
            }
            out.push_str(part);
        }
        Statement::from_sql_and_values(backend, out, values)
    } else {
        Statement::from_sql_and_values(backend, sql, values)
    }
}
