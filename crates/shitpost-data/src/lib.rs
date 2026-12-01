//! Database-agnostic persistence shared by all homeserver services.
//!
//! SeaORM supports PostgreSQL, MySQL/MariaDB, and SQLite behind the same
//! repository API. Select a backend by changing `SHITPOST_DATABASE_URL`.
//!
//! Layout (see `docs/design/placement.json`):
//!
//! * [`entity`] — one SeaORM module per table. Pure row shapes.
//! * [`repo`] — one module per domain of free functions, plus [`repo::persist`]
//!   for the multi-domain write composition. No repository structs, no
//!   `&self`, no cached handles: a repository is a pure function of its
//!   connection and its arguments.

pub mod entity;
pub mod repo;

// Compatibility re-export: `access_tokens` used to live at the crate root.
// The entity moved to [`entity::access_tokens`]; the old path stays valid so
// existing `use shitpost_data::access_tokens::...` callers keep compiling.
pub use entity::access_tokens;

use anyhow::{Context, Result};
use sea_orm::{ConnectOptions, Database};
use std::{env, time::Duration};

pub use sea_orm;
pub use sea_orm::DatabaseConnection;

/// Upper bound on one process's pool.
///
/// 16 service processes (the deployment split in `docs/ARCHITECTURE.md`) × 8
/// connections = 128 backend connections, under PostgreSQL's default
/// `max_connections` of 100 with headroom for migrations and psql. Busy
/// processes (`room-events`, `sync`) can be raised individually through
/// `SHITPOST_DB_MAX_CONNECTIONS`.
const DEFAULT_MAX_CONNECTIONS: u32 = 8;

/// Floor, so an idle process keeps a warm connection instead of paying a
/// handshake on the next request.
const DEFAULT_MIN_CONNECTIONS: u32 = 1;

/// A connection is retired after this long, so pool members follow a
/// failover/restart of the database instead of pinning a dead node.
const MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);

/// Idle members above the floor are dropped after this long; long-lived
/// connections pin snapshots and bloat the backend.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

fn connection_count(variable: &str, default: u32, max: u32) -> u32 {
    match env::var(variable) {
        Ok(raw) => raw
            .trim()
            .parse::<u32>()
            .map(|value| value.clamp(1, max))
            .unwrap_or_else(|_| {
                tracing_default(variable, default);
                default
            }),
        Err(_) => default,
    }
}

/// `shitpost-data` has no tracing dependency; keep the malformed-value note
/// cheap rather than adding one for a single warning.
fn tracing_default(variable: &str, default: u32) {
    eprintln!("{variable} is not a number; using {default}");
}

/// Connect to the configured database with conservative pool defaults.
pub async fn connect_from_env() -> Result<DatabaseConnection> {
    let url = env::var("SHITPOST_DATABASE_URL")
        .context("SHITPOST_DATABASE_URL must be set (postgres://, mysql://, or sqlite://)")?;
    connect(&url).await
}

/// Create a SeaORM connection from a backend-neutral URL.
pub async fn connect(url: &str) -> Result<DatabaseConnection> {
    let max_connections =
        connection_count("SHITPOST_DB_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS, 64);
    let min_connections =
        connection_count("SHITPOST_DB_MIN_CONNECTIONS", DEFAULT_MIN_CONNECTIONS, 64)
            .min(max_connections);
    let mut options = ConnectOptions::new(url);
    options
        .max_connections(max_connections)
        .min_connections(min_connections)
        .connect_timeout(Duration::from_secs(10))
        .acquire_timeout(Duration::from_secs(10))
        .max_lifetime(Some(MAX_LIFETIME))
        .idle_timeout(Some(IDLE_TIMEOUT))
        .sqlx_logging(false);
    Database::connect(options)
        .await
        .with_context(|| format!("cannot connect to database using {url}"))
}

/// Re-export the query builder and entity traits so repositories need one import.
pub mod prelude {
    pub use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set};
}
