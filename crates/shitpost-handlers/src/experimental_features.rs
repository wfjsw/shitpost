//! Per-user experimental-feature overlays (Synapse
//! `storage/databases/main/experimental_features.py`).
//!
//! The table is optional for old databases: a missing table means "no
//! overrides". A row beats the server-wide default in both directions, so a
//! user can both opt into and out of an advertised unstable feature.

use std::collections::BTreeMap;

use shitpost_core::{ApiError, Result};
use shitpost_data::sea_orm::{ConnectionTrait, DbBackend, Value};

/// `no such table` / `does not exist` — the migration has not run.
fn missing_table(error: &shitpost_data::sea_orm::DbErr) -> bool {
    let text = error.to_string().to_ascii_lowercase();
    text.contains("no such table") || text.contains("does not exist")
}

/// All explicit overrides for one user.
pub async fn overrides(
    database: &shitpost_data::DatabaseConnection,
    user_id: &str,
) -> Result<BTreeMap<String, bool>> {
    let backend: DbBackend = database.get_database_backend();
    match database
        .query_all_raw(shitpost_data::repo::sql_stmt(
            backend,
            "SELECT feature, enabled FROM per_user_experimental_features WHERE user_id = ?",
            [Value::from(user_id)],
        ))
        .await
    {
        Ok(rows) => {
            let mut out = BTreeMap::new();
            for row in rows {
                let feature: String = row
                    .try_get_by_index(0)
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                let enabled: bool = row
                    .try_get_by_index(1)
                    .map_err(|error| ApiError::internal_error(error.to_string()))?;
                out.insert(feature, enabled);
            }
            Ok(out)
        }
        Err(error) if missing_table(&error) => Ok(BTreeMap::new()),
        Err(error) => Err(ApiError::internal_error(error.to_string())),
    }
}

/// Is `feature` enabled for this user, falling back to `global`?
pub async fn enabled(
    database: &shitpost_data::DatabaseConnection,
    user_id: &str,
    feature: &str,
    global: bool,
) -> Result<bool> {
    Ok(overrides(database, user_id)
        .await?
        .get(feature)
        .copied()
        .unwrap_or(global))
}

#[cfg(test)]
mod tests {
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::*;

    async fn db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        Database::connect(options).await.unwrap()
    }

    #[tokio::test]
    async fn missing_table_is_no_override() {
        let db = db().await;
        assert!(overrides(&db, "@a:example.org").await.unwrap().is_empty());
        assert!(
            enabled(&db, "@a:example.org", "org.matrix.msc4242", true)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn explicit_rows_beat_the_global_default() {
        let db = db().await;
        db.execute_unprepared(include_str!(
            "../../shitpost-data/src/migrations/0150_accounts_experimental.sql"
        ))
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
             VALUES ('@a:example.org', 'org.matrix.msc4242', TRUE), \
                    ('@a:example.org', 'org.matrix.msc4306', FALSE)",
        )
        .await
        .unwrap();

        assert!(
            enabled(&db, "@a:example.org", "org.matrix.msc4242", false)
                .await
                .unwrap()
        );
        assert!(
            !enabled(&db, "@a:example.org", "org.matrix.msc4306", true)
                .await
                .unwrap()
        );
        assert!(
            enabled(&db, "@a:example.org", "org.matrix.msc3814", true)
                .await
                .unwrap()
        );
    }
}
