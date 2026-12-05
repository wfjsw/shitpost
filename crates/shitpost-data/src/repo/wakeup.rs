//! Durable wakeup hints from a placement to member homes.

use sea_orm::{ConnectionTrait, DbErr};
use shitpost_core::Result;

use crate::repo::streams::allocate_ids;

pub const SEQUENCE: &str = "wakeup_id_seq";

pub async fn enqueue(
    db: &impl ConnectionTrait,
    room_id: &str,
    users: &[String],
    event_json: &str,
) -> Result<i64, DbErr> {
    if users.is_empty() {
        return Ok(0);
    }
    let ids = allocate_ids(db, SEQUENCE, users.len() as i64, true).await?;
    let now = crate::repo::auth::now_ms();
    for (user_id, position) in users.iter().zip(ids) {
        db.execute_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "INSERT INTO wakeup_stream (position, room_id, user_id, event_json, created_ts) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (position) DO NOTHING",
            vec![
                position.into(),
                room_id.into(),
                user_id.as_str().into(),
                event_json.into(),
                now.into(),
            ],
        ))
        .await?;
    }
    ids_max(db).await
}

async fn ids_max(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT COALESCE(MAX(position), 0) AS position FROM wakeup_stream",
            vec![],
        ))
        .await?;
    rows.first()
        .map(|row| row.try_get("", "position"))
        .transpose()
        .map(|value| value.unwrap_or(0))
}

pub async fn after(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
    after: i64,
) -> Result<Vec<(i64, String)>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT position, room_id FROM wakeup_stream WHERE user_id = ? AND room_id = ? \
             AND position > ? ORDER BY position LIMIT 500",
            vec![user_id.into(), room_id.into(), after.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| Ok((row.try_get("", "position")?, row.try_get("", "room_id")?)))
        .collect()
}

pub async fn consumer_position(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<i64, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT position FROM wakeup_consumer WHERE user_id = ? AND room_id = ?",
            [user_id.into(), room_id.into()],
        ))
        .await?;
    Ok(rows
        .first()
        .map(|row| row.try_get::<i64>("", "position"))
        .transpose()?
        .unwrap_or(0))
}

pub async fn set_consumer_position(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
    position: i64,
) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "INSERT INTO wakeup_consumer (user_id, room_id, position) VALUES (?, ?, ?) \
         ON CONFLICT (user_id, room_id) DO UPDATE SET position = EXCLUDED.position",
        vec![user_id.into(), room_id.into(), position.into()],
    ))
    .await?;
    Ok(())
}
