//! Repository free functions for the `delayed_events` domain (MSC4140).
//!
//! Rows live on the sender's home shard (`region` is that shard). The worker
//! claims due rows with a lease and a status CAS, so a crashed worker's row
//! becomes due again and a management action racing the worker loses cleanly.
//!
//! Status model: `scheduled` (waiting), `sending` (worker/`send` owns it),
//! and the three final states `sent`, `cancelled`, `error`. Every transition
//! out of `scheduled` is a compare-and-set; finalised rows are immutable.

use std::collections::HashMap;

use sea_orm::Value;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, DbErr, TransactionTrait};
use serde_json::Value as JsonValue;

use crate::repo::sql_stmt;

/// Lease window for a claimed row: the same 30 s the federation outbox uses.
pub const LEASE_MS: i64 = 30_000;

/// Finalised-row retention (MSC4140 recommends 7 days or 1000 rows).
pub const RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const MAX_FINALISED_PER_USER: i64 = 1000;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

/// One `delayed_events` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelayedEventRow {
    pub delay_id: String,
    pub user_id: String,
    pub device_id: Option<String>,
    pub token_hash: Option<String>,
    pub room_id: String,
    pub event_type: String,
    pub state_key: Option<String>,
    pub content_json: String,
    pub delay_ms: i64,
    pub sticky_duration_ms: Option<i64>,
    pub running_since: i64,
    pub due_ts: i64,
    pub origin_server_ts: Option<i64>,
    pub region: String,
    pub status: String,
    pub event_id: Option<String>,
    pub error_json: Option<String>,
    pub finalised_ts: Option<i64>,
    pub lease_ts: i64,
    pub created_ts: i64,
}

const COLUMNS: &str = "delay_id, user_id, device_id, token_hash, room_id, event_type, \
                       state_key, content_json, delay_ms, sticky_duration_ms, running_since, due_ts, \
                       origin_server_ts, region, status, event_id, error_json, \
                       finalised_ts, lease_ts, created_ts";

fn row_from(row: &sea_orm::QueryResult) -> Result<DelayedEventRow, DbErr> {
    Ok(DelayedEventRow {
        delay_id: row.try_get_by_index(0)?,
        user_id: row.try_get_by_index(1)?,
        device_id: row.try_get_by_index(2)?,
        token_hash: row.try_get_by_index(3)?,
        room_id: row.try_get_by_index(4)?,
        event_type: row.try_get_by_index(5)?,
        state_key: row.try_get_by_index(6)?,
        content_json: row.try_get_by_index(7)?,
        delay_ms: row.try_get_by_index(8)?,
        sticky_duration_ms: row.try_get_by_index(9)?,
        running_since: row.try_get_by_index(10)?,
        due_ts: row.try_get_by_index(11)?,
        origin_server_ts: row.try_get_by_index(12)?,
        region: row.try_get_by_index(13)?,
        status: row.try_get_by_index(14)?,
        event_id: row.try_get_by_index(15)?,
        error_json: row.try_get_by_index(16)?,
        finalised_ts: row.try_get_by_index(17)?,
        lease_ts: row.try_get_by_index(18)?,
        created_ts: row.try_get_by_index(19)?,
    })
}

pub async fn insert(db: &impl ConnectionTrait, row: &DelayedEventRow) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        format!("INSERT INTO delayed_events ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
        vec![
            row.delay_id.clone().into(),
            row.user_id.clone().into(),
            row.device_id.clone().into(),
            row.token_hash.clone().into(),
            row.room_id.clone().into(),
            row.event_type.clone().into(),
            row.state_key.clone().into(),
            row.content_json.clone().into(),
            row.delay_ms.into(),
            row.sticky_duration_ms.into(),
            row.running_since.into(),
            row.due_ts.into(),
            row.origin_server_ts.into(),
            row.region.clone().into(),
            row.status.clone().into(),
            row.event_id.clone().into(),
            row.error_json.clone().into(),
            row.finalised_ts.into(),
            row.lease_ts.into(),
            row.created_ts.into(),
        ],
    ))
    .await?;
    Ok(())
}

pub async fn get_for_user(
    db: &impl ConnectionTrait,
    delay_id: &str,
    user_id: &str,
) -> Result<Option<DelayedEventRow>, DbErr> {
    let row = db
        .query_one_raw(sql_stmt(
            db.get_database_backend(),
            format!("SELECT {COLUMNS} FROM delayed_events WHERE delay_id = ? AND user_id = ?"),
            vec![delay_id.into(), user_id.into()],
        ))
        .await?;
    row.as_ref().map(row_from).transpose()
}

/// `(sender, delay_id)` for finalised events, keyed by event id. Read at
/// serialization to attach `unsigned.delay_id` to the requester's own view.
pub async fn get_by_event_ids(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, (String, String)>, DbErr> {
    let mut out = HashMap::new();
    for chunk in event_ids.chunks(500) {
        if chunk.is_empty() {
            continue;
        }
        let marks = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let rows = db
            .query_all_raw(sql_stmt(
                db.get_database_backend(),
                format!(
                    "SELECT event_id, user_id, delay_id FROM delayed_events \
                     WHERE event_id IN ({marks})"
                ),
                chunk
                    .iter()
                    .map(|id| id.clone().into())
                    .collect::<Vec<sea_orm::Value>>(),
            ))
            .await?;
        for row in rows {
            out.insert(
                row.try_get_by_index::<String>(0)?,
                (
                    row.try_get_by_index::<String>(1)?,
                    row.try_get_by_index::<String>(2)?,
                ),
            );
        }
    }
    Ok(out)
}

pub async fn count_scheduled(db: &impl ConnectionTrait, user_id: &str) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(sql_stmt(
            db.get_database_backend(),
            "SELECT COUNT(*) FROM delayed_events WHERE user_id = ? AND status = 'scheduled'",
            vec![user_id.into()],
        ))
        .await?;
    row.map(|row| row.try_get_by_index::<i64>(0))
        .transpose()
        .map(|value| value.unwrap_or(0))
}

/// The soonest scheduled due time, for the `429 Retry-After`.
pub async fn next_due(db: &impl ConnectionTrait, user_id: &str) -> Result<Option<i64>, DbErr> {
    let row = db
        .query_one_raw(sql_stmt(
            db.get_database_backend(),
            "SELECT MIN(due_ts) FROM delayed_events WHERE user_id = ? AND status = 'scheduled'",
            vec![user_id.into()],
        ))
        .await?;
    Ok(row.and_then(|row| row.try_get_by_index::<Option<i64>>(0).ok().flatten()))
}

/// Claim due rows for one region. Each row is CASed `scheduled -> sending`
/// with a fresh lease; rows another worker already claimed are skipped.
pub async fn claim(
    db: &DatabaseConnection,
    region: &str,
    limit: u64,
) -> Result<Vec<DelayedEventRow>, DbErr> {
    let txn = db.begin().await?;
    let backend = db.get_database_backend();
    let suffix = if backend == DbBackend::Postgres {
        " FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };
    let now = now_ms();
    let sql = format!(
        "SELECT {COLUMNS} FROM delayed_events \
         WHERE region = ? AND lease_ts <= ? \
           AND ((status = 'scheduled' AND due_ts <= ?) OR status = 'sending') \
         ORDER BY due_ts, created_ts LIMIT ?{suffix}"
    );
    let rows = txn
        .query_all_raw(sql_stmt(
            backend,
            &sql,
            vec![region.into(), now.into(), now.into(), (limit as i64).into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let row = row_from(&row)?;
        let claimed = txn
            .execute_raw(sql_stmt(
                backend,
                "UPDATE delayed_events SET status = 'sending', lease_ts = ? \
                 WHERE delay_id = ? AND status IN ('scheduled', 'sending') AND lease_ts <= ?",
                vec![
                    (now + LEASE_MS).into(),
                    row.delay_id.clone().into(),
                    now.into(),
                ],
            ))
            .await?;
        if claimed.rows_affected() == 1 {
            out.push(DelayedEventRow {
                status: "sending".to_owned(),
                lease_ts: now + LEASE_MS,
                ..row
            });
        }
    }
    txn.commit().await?;
    Ok(out)
}

/// CAS one row `scheduled -> sending` (the `send` action). Returns the lease
/// that must be presented to `finish`/`revert_to_scheduled`.
pub async fn begin_send(db: &impl ConnectionTrait, delay_id: &str) -> Result<Option<i64>, DbErr> {
    let lease = now_ms() + LEASE_MS;
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "UPDATE delayed_events SET status = 'sending', lease_ts = ? \
             WHERE delay_id = ? AND status = 'scheduled'",
            vec![lease.into(), delay_id.into()],
        ))
        .await?;
    Ok((result.rows_affected() == 1).then_some(lease))
}

/// CAS `sending -> scheduled` after a failed `send` action; the row is kept
/// and retried later, as MSC4140 requires.
pub async fn revert_to_scheduled(
    db: &impl ConnectionTrait,
    delay_id: &str,
    lease: i64,
) -> Result<bool, DbErr> {
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "UPDATE delayed_events SET status = 'scheduled', lease_ts = 0 \
             WHERE delay_id = ? AND status = 'sending' AND lease_ts = ?",
            vec![delay_id.into(), lease.into()],
        ))
        .await?;
    Ok(result.rows_affected() == 1)
}

/// CAS `sending -> sent|error` (the worker and the `send` action).
pub async fn finish(
    db: &impl ConnectionTrait,
    delay_id: &str,
    lease: i64,
    status: &str,
    event_id: Option<&str>,
    error_json: Option<&JsonValue>,
) -> Result<bool, DbErr> {
    let error = match error_json {
        Some(value) => {
            Some(serde_json::to_string(value).map_err(|error| DbErr::Json(error.to_string()))?)
        }
        None => None,
    };
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "UPDATE delayed_events SET status = ?, event_id = ?, error_json = ?, \
             finalised_ts = ?, lease_ts = 0 \
             WHERE delay_id = ? AND status = 'sending' AND lease_ts = ?",
            vec![
                status.into(),
                event_id.into(),
                error.into(),
                now_ms().into(),
                delay_id.into(),
                lease.into(),
            ],
        ))
        .await?;
    Ok(result.rows_affected() == 1)
}

/// CAS `scheduled -> cancelled`.
pub async fn cancel(db: &impl ConnectionTrait, delay_id: &str) -> Result<bool, DbErr> {
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "UPDATE delayed_events SET status = 'cancelled', finalised_ts = ?, lease_ts = 0 \
             WHERE delay_id = ? AND status = 'scheduled'",
            vec![now_ms().into(), delay_id.into()],
        ))
        .await?;
    Ok(result.rows_affected() == 1)
}

/// CAS `scheduled -> scheduled` with a new due time (`restart`).
pub async fn restart(
    db: &impl ConnectionTrait,
    delay_id: &str,
    due_ts: i64,
) -> Result<bool, DbErr> {
    let now = now_ms();
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "UPDATE delayed_events SET due_ts = ?, running_since = ?, lease_ts = 0 \
             WHERE delay_id = ? AND status = 'scheduled'",
            vec![due_ts.into(), now.into(), delay_id.into()],
        ))
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Deactivation: the user's rows are useless now, drop them all (content
/// included; MSC4140 permits immediate deletion).
pub async fn delete_all_for_user(db: &impl ConnectionTrait, user_id: &str) -> Result<u64, DbErr> {
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "DELETE FROM delayed_events WHERE user_id = ?",
            vec![user_id.into()],
        ))
        .await?;
    Ok(result.rows_affected())
}

/// Retention: drop finalised rows older than the cutoff.
pub async fn delete_finalised_before(db: &impl ConnectionTrait, cutoff: i64) -> Result<u64, DbErr> {
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "DELETE FROM delayed_events WHERE status != 'scheduled' AND finalised_ts < ?",
            vec![cutoff.into()],
        ))
        .await?;
    Ok(result.rows_affected())
}

/// Users holding finalised rows, for the per-user trim.
pub async fn finalised_users(db: &impl ConnectionTrait) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(sql_stmt(
            db.get_database_backend(),
            "SELECT DISTINCT user_id FROM delayed_events WHERE status != 'scheduled'",
            Vec::<Value>::new(),
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get_by_index::<String>(0)?);
    }
    Ok(out)
}

/// Keep the newest [`MAX_FINALISED_PER_USER`] finalised rows for one user.
pub async fn trim_finalised(db: &impl ConnectionTrait, user_id: &str) -> Result<u64, DbErr> {
    let result = db
        .execute_raw(sql_stmt(
            db.get_database_backend(),
            "DELETE FROM delayed_events WHERE delay_id IN (\
               SELECT delay_id FROM delayed_events \
               WHERE user_id = ? AND status != 'scheduled' \
               ORDER BY finalised_ts DESC LIMIT 1000000 OFFSET ?)",
            vec![user_id.into(), MAX_FINALISED_PER_USER.into()],
        ))
        .await?;
    Ok(result.rows_affected())
}

/// The retention tick, shared by the worker. `cutoff` is the wall clock minus
/// [`RETENTION_MS`]; callers compute it so tests can pin it.
pub async fn retain(db: &impl ConnectionTrait, cutoff: i64) -> Result<(), DbErr> {
    delete_finalised_before(db, cutoff).await?;
    for user in finalised_users(db).await? {
        trim_finalised(db, &user).await?;
    }
    Ok(())
}
