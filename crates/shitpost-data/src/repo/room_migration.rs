//! Room placement move journal.
//!
//! [`start`] upserts so a settled room can move again: the terminal journal
//! from the previous move is replaced atomically in one statement.

use sea_orm::{ConnectionTrait, DbErr};
use serde_json::Value;

use crate::repo::sql_stmt;

fn now_ms() -> i64 {
    crate::repo::auth::now_ms()
}

pub async fn get(db: &impl ConnectionTrait, room_id: &str) -> Result<Option<Value>, DbErr> {
    let row = db
        .query_one_raw(sql_stmt(
            db.get_database_backend(),
            "SELECT room_id, source, target, state, fence, cutoff_stream, history_gap, \
             created_ts, updated_ts, error FROM room_migration WHERE room_id = ?",
            [room_id.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(serde_json::json!({
        "room_id": row.try_get_by_index::<String>(0)?,
        "source": row.try_get_by_index::<String>(1)?,
        "target": row.try_get_by_index::<String>(2)?,
        "state": row.try_get_by_index::<String>(3)?,
        "fence": row.try_get_by_index::<i64>(4)?,
        "cutoff_stream": row.try_get_by_index::<i64>(5)?,
        "history_gap": row.try_get_by_index::<bool>(6)?,
        "created_ts": row.try_get_by_index::<i64>(7)?,
        "updated_ts": row.try_get_by_index::<i64>(8)?,
        "error": row.try_get_by_index::<Option<String>>(9)?,
    })))
}

#[allow(clippy::too_many_arguments)]
pub async fn start(
    db: &impl ConnectionTrait,
    room_id: &str,
    source: &str,
    target: &str,
    fence: i64,
    cutoff_stream: i64,
) -> Result<(), DbErr> {
    let now = now_ms();
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "INSERT INTO room_migration \
         (room_id, source, target, state, fence, cutoff_stream, history_gap, created_ts, updated_ts, error) \
         VALUES (?, ?, ?, 'moving', ?, ?, FALSE, ?, ?, NULL) \
         ON CONFLICT (room_id) DO UPDATE SET \
         source = EXCLUDED.source, target = EXCLUDED.target, state = EXCLUDED.state, \
         fence = EXCLUDED.fence, cutoff_stream = EXCLUDED.cutoff_stream, \
         history_gap = EXCLUDED.history_gap, created_ts = EXCLUDED.created_ts, \
         updated_ts = EXCLUDED.updated_ts, error = NULL",
        vec![
            room_id.into(),
            source.into(),
            target.into(),
            fence.into(),
            cutoff_stream.into(),
            now.into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(())
}

pub async fn set_state(db: &impl ConnectionTrait, room_id: &str, state: &str) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "UPDATE room_migration SET state = ?, updated_ts = ? WHERE room_id = ?",
        vec![state.into(), now_ms().into(), room_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn set_gap(db: &impl ConnectionTrait, room_id: &str, gap: bool) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "UPDATE room_migration SET history_gap = ?, updated_ts = ? WHERE room_id = ?",
        vec![gap.into(), now_ms().into(), room_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn set_error(db: &impl ConnectionTrait, room_id: &str, error: &str) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "UPDATE room_migration SET error = ?, updated_ts = ? WHERE room_id = ?",
        vec![error.into(), now_ms().into(), room_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn set_fence(db: &impl ConnectionTrait, room_id: &str, fence: i64) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "UPDATE room_migration SET fence = ?, updated_ts = ? WHERE room_id = ?",
        vec![fence.into(), now_ms().into(), room_id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn delete(db: &impl ConnectionTrait, room_id: &str) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "DELETE FROM room_migration WHERE room_id = ?",
        [room_id.into()],
    ))
    .await?;
    Ok(())
}
