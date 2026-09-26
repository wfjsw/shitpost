//! Database-agnostic persistence shared by all homeserver services.
//!
//! SeaORM supports PostgreSQL, MySQL/MariaDB, and SQLite behind the same
//! repository API. Select a backend by changing `SHITPOST_DATABASE_URL`.

use anyhow::{Context, Result};
use sea_orm::{ConnectOptions, Database, DatabaseConnection};
use std::{env, time::Duration};

pub use sea_orm;

/// Connect to the configured database with conservative pool defaults.
pub async fn connect_from_env() -> Result<DatabaseConnection> {
    let url = env::var("SHITPOST_DATABASE_URL")
        .context("SHITPOST_DATABASE_URL must be set (postgres://, mysql://, or sqlite://)")?;
    connect(&url).await
}

/// Create a SeaORM connection from a backend-neutral URL.
pub async fn connect(url: &str) -> Result<DatabaseConnection> {
    let mut options = ConnectOptions::new(url);
    options
        .max_connections(16)
        .min_connections(1)
        .connect_timeout(Duration::from_secs(10))
        .acquire_timeout(Duration::from_secs(10))
        .sqlx_logging(false);
    Database::connect(options)
        .await
        .with_context(|| format!("cannot connect to database using {url}"))
}

/// Re-export the query builder and entity traits so repositories need one import.
pub mod prelude {
    pub use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set};
}
