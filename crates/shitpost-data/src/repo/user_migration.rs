//! User move journal, write queue and region activity.

use sea_orm::{ConnectionTrait, DbErr};
use serde_json::Value;
use shitpost_core::Result;

use crate::repo::streams::allocate_ids;

fn now_ms() -> i64 {
    crate::repo::auth::now_ms()
}

pub async fn begin(
    db: &impl ConnectionTrait,
    move_id: &str,
    user_id: &str,
    source: &str,
    target: &str,
    fence: i64,
) -> Result<(), DbErr> {
    let now = now_ms();
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "INSERT INTO user_migration \
         (move_id, user_id, source, target, state, fence, created_ts, updated_ts) \
         VALUES (?, ?, ?, ?, 'moving', ?, ?, ?)",
        vec![
            move_id.into(),
            user_id.into(),
            source.into(),
            target.into(),
            fence.into(),
            now.into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(())
}

pub async fn get(db: &impl ConnectionTrait, user_id: &str) -> Result<Option<Value>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT move_id, user_id, source, target, state, fence, created_ts, updated_ts, error \
             FROM user_migration WHERE user_id = ?",
            [user_id.into()],
        ))
        .await?;
    rows.first()
        .map(|row| {
            Ok(serde_json::json!({
                "move_id": row.try_get::<String>("", "move_id")?,
                "user_id": row.try_get::<String>("", "user_id")?,
                "source": row.try_get::<String>("", "source")?,
                "target": row.try_get::<String>("", "target")?,
                "state": row.try_get::<String>("", "state")?,
                "fence": row.try_get::<i64>("", "fence")?,
                "created_ts": row.try_get::<i64>("", "created_ts")?,
                "updated_ts": row.try_get::<i64>("", "updated_ts")?,
                "error": row.try_get::<Option<String>>("", "error")?,
            }))
        })
        .transpose()
}

pub async fn set_state(
    db: &impl ConnectionTrait,
    user_id: &str,
    state: &str,
    fence: i64,
    error: Option<&str>,
) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "UPDATE user_migration SET state = ?, fence = ?, updated_ts = ?, error = ? \
         WHERE user_id = ?",
        vec![
            state.into(),
            fence.into(),
            now_ms().into(),
            error.into(),
            user_id.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// Move the journal fence to the one consumed by the drain CAS without
/// refreshing `updated_ts`, so a failed replay retries against the same fence
/// on the next pass instead of skipping.
pub async fn set_fence(db: &impl ConnectionTrait, user_id: &str, fence: i64) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "UPDATE user_migration SET fence = ? WHERE user_id = ?",
        vec![fence.into(), user_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn delete(db: &impl ConnectionTrait, user_id: &str) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "DELETE FROM user_migration WHERE user_id = ?",
        [user_id.into()],
    ))
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn enqueue(
    db: &impl ConnectionTrait,
    user_id: &str,
    request_id: &str,
    method: &str,
    path: &str,
    body: &str,
    status: i32,
    authorization: &str,
) -> Result<i64, DbErr> {
    let seq = allocate_ids(db, "user_move_queue_seq", 1, true).await?[0];
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "INSERT INTO user_move_queue \
         (user_id, seq, request_id, method, path, body, status, auth_header, created_ts) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (request_id) DO NOTHING",
        vec![
            user_id.into(),
            seq.into(),
            request_id.into(),
            method.into(),
            path.into(),
            body.into(),
            status.into(),
            authorization.into(),
            now_ms().into(),
        ],
    ))
    .await?;
    Ok(seq)
}

/// Insert only while the source journal still accepts post-switch writes.
/// `gcing` closes the queue before GC deletes rows, so the empty check and the
/// delete cannot race a late in-flight request.
#[allow(clippy::too_many_arguments)]
pub async fn enqueue_if_source(
    db: &impl ConnectionTrait,
    user_id: &str,
    source: &str,
    request_id: &str,
    method: &str,
    path: &str,
    body: &str,
    status: i32,
    authorization: &str,
    max: i64,
) -> Result<bool, DbErr> {
    let seq = allocate_ids(db, "user_move_queue_seq", 1, true).await?[0];
    let rows = db
        .execute_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "INSERT INTO user_move_queue \
             (user_id, seq, request_id, method, path, body, status, auth_header, created_ts) \
             SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? \
             WHERE EXISTS (SELECT 1 FROM user_migration WHERE user_id = ? AND source = ? \
                           AND state IN ('draining', 'settled')) \
               AND (SELECT COUNT(*) FROM user_move_queue WHERE user_id = ?) < ? \
             ON CONFLICT (request_id) DO NOTHING",
            vec![
                user_id.into(),
                seq.into(),
                request_id.into(),
                method.into(),
                path.into(),
                body.into(),
                status.into(),
                authorization.into(),
                now_ms().into(),
                user_id.into(),
                source.into(),
                user_id.into(),
                max.into(),
            ],
        ))
        .await?;
    Ok(rows.rows_affected() > 0)
}

pub async fn claim_gc(
    db: &impl ConnectionTrait,
    user_id: &str,
    target: &str,
    fence: i64,
) -> Result<bool, DbErr> {
    let rows = db
        .execute_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "UPDATE user_migration SET state = 'gcing' \
             WHERE user_id = ? AND target = ? AND fence <= ? \
               AND state IN ('draining', 'settled', 'gcing')",
            vec![user_id.into(), target.into(), fence.into()],
        ))
        .await?;
    Ok(rows.rows_affected() > 0)
}

pub async fn set_updated_ts(
    db: &impl ConnectionTrait,
    user_id: &str,
    updated_ts: i64,
) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "UPDATE user_migration SET updated_ts = ? WHERE user_id = ?",
        vec![updated_ts.into(), user_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn restore_gc(db: &impl ConnectionTrait, user_id: &str) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "UPDATE user_migration SET state = 'settled' WHERE user_id = ? AND state = 'gcing'",
        [user_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn queue_after(
    db: &impl ConnectionTrait,
    user_id: &str,
    after: i64,
    limit: u64,
) -> Result<Vec<Value>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT seq, request_id, method, path, body, status, auth_header \
             FROM user_move_queue \
             WHERE user_id = ? AND seq > ? ORDER BY seq LIMIT ?",
            vec![user_id.into(), after.into(), (limit as i64).into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| {
            Ok(serde_json::json!({
                "seq": row.try_get::<i64>("", "seq")?,
                "request_id": row.try_get::<String>("", "request_id")?,
                "method": row.try_get::<String>("", "method")?,
                "path": row.try_get::<String>("", "path")?,
                "body": row.try_get::<String>("", "body")?,
                "status": row.try_get::<Option<i32>>("", "status")?,
                "authorization": row.try_get::<String>("", "auth_header")?,
            }))
        })
        .collect()
}

pub async fn queue_len(db: &impl ConnectionTrait, user_id: &str) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT COUNT(*) FROM user_move_queue WHERE user_id = ?",
            [user_id.into()],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("queue count returned no row".to_owned()))?;
    row.try_get_by_index(0)
}

pub async fn queue_head(db: &impl ConnectionTrait, user_id: &str) -> Result<Option<i64>, DbErr> {
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT MAX(seq) FROM user_move_queue WHERE user_id = ?",
            [user_id.into()],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("queue head returned no row".to_owned()))?;
    row.try_get_by_index(0)
}

pub async fn ack_queue_through(
    db: &impl ConnectionTrait,
    user_id: &str,
    seq: i64,
) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "DELETE FROM user_move_queue WHERE user_id = ? AND seq <= ?",
        vec![user_id.into(), seq.into()],
    ))
    .await?;
    Ok(())
}

pub async fn draining_before(
    db: &impl ConnectionTrait,
    before_ts: i64,
) -> Result<Vec<(String, String, i64, i64)>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT user_id, target, fence, updated_ts FROM user_migration              WHERE state IN ('draining', 'settled', 'gcing') AND updated_ts <= ?",
            [before_ts.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| {
            Ok((
                row.try_get("", "user_id")?,
                row.try_get("", "target")?,
                row.try_get("", "fence")?,
                row.try_get("", "updated_ts")?,
            ))
        })
        .collect()
}

pub async fn clear_queue(db: &impl ConnectionTrait, user_id: &str) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "DELETE FROM user_move_queue WHERE user_id = ?",
        [user_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn record_activity(
    db: &impl ConnectionTrait,
    user_id: &str,
    region: &str,
    day: &str,
) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "INSERT INTO user_region_activity (user_id, region, day) VALUES (?, ?, ?) \
         ON CONFLICT (user_id, region, day) DO NOTHING",
        vec![user_id.into(), region.into(), day.into()],
    ))
    .await?;
    Ok(())
}

fn today_epoch_day() -> i64 {
    now_ms() / 86_400_000
}

pub async fn activity_days(
    db: &impl ConnectionTrait,
    user_id: &str,
    region: &str,
) -> Result<u64, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT COUNT(*) AS days FROM user_region_activity \
             WHERE user_id = ? AND region = ? AND day >= ?",
            [
                user_id.into(),
                region.into(),
                (today_epoch_day() - 14).to_string().into(),
            ],
        ))
        .await?;
    rows.first()
        .map(|row| row.try_get::<i64>("", "days").map(|days| days as u64))
        .transpose()
        .map(|days| days.unwrap_or(0))
}
