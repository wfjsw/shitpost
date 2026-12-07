//! Membership projection writes, reads and stream.
//!
//! Contract: `docs/design/adr-cs-multiregion.md`. Idempotent by event id;
//! readers take the newest event per user/room.

use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder};
use shitpost_core::Result;

use crate::entity::membership_projection;
use crate::repo::streams::{allocate_ids, stream_positions::advance_stream_position};

pub const SEQUENCE: &str = "membership_projection_id_seq";
pub const STREAM: &str = "projection";

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn writer(region: &str) -> String {
    format!("projection-{region}")
}

/// Record a member event and its stream row. Returns the projection position;
/// a replay returns the original position without appending.
#[allow(clippy::too_many_arguments)]
pub async fn record(
    db: &impl ConnectionTrait,
    event_id: &str,
    room_id: &str,
    user_id: &str,
    membership: &str,
    stream_ordering: i64,
    event_json: &str,
    region: &str,
) -> Result<i64, DbErr> {
    let existing = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT projection_position FROM membership_projection WHERE event_id = ?",
            [event_id.into()],
        ))
        .await?;
    if let Some(row) = existing.first() {
        let position: i64 = row.try_get("", "projection_position")?;
        return Ok(position);
    }
    let position = allocate_ids(db, SEQUENCE, 1, true).await?[0];
    let backend = db.get_database_backend();
    db.execute_raw(crate::repo::sql_stmt(
        backend,
        "INSERT INTO membership_projection \
         (event_id, room_id, user_id, membership, stream_ordering, projection_position, event_json, updated_ts) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (event_id) DO NOTHING",
        vec![
            event_id.into(),
            room_id.into(),
            user_id.into(),
            membership.into(),
            stream_ordering.into(),
            position.into(),
            event_json.into(),
            now_ms().into(),
        ],
    ))
    .await?;
    db.execute_raw(crate::repo::sql_stmt(
        backend,
        "INSERT INTO membership_projection_stream \
         (position, room_id, user_id, stream_ordering, event_json) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT (position) DO NOTHING",
        vec![
            position.into(),
            room_id.into(),
            user_id.into(),
            stream_ordering.into(),
            event_json.into(),
        ],
    ))
    .await?;
    advance_stream_position(db, STREAM, &writer(region), position, true).await?;
    Ok(position)
}

/// Newest projection row for one user/room.
pub async fn current_membership(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<Option<membership_projection::Model>, DbErr> {
    membership_projection::Entity::find()
        .filter(membership_projection::Column::UserId.eq(user_id))
        .filter(membership_projection::Column::RoomId.eq(room_id))
        .order_by_desc(membership_projection::Column::StreamOrdering)
        .order_by_desc(membership_projection::Column::ProjectionPosition)
        .one(db)
        .await
}

/// Rooms whose newest projection for `user_id` is `join`.
pub async fn joined_rooms(db: &impl ConnectionTrait, user_id: &str) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT p.room_id FROM membership_projection p \
             WHERE p.user_id = ? AND p.membership = 'join' \
               AND p.stream_ordering = (SELECT MAX(q.stream_ordering) \
                    FROM membership_projection q \
                    WHERE q.user_id = p.user_id AND q.room_id = p.room_id) \
               AND p.projection_position = (SELECT MAX(q.projection_position) \
                    FROM membership_projection q \
                    WHERE q.user_id = p.user_id AND q.room_id = p.room_id \
                      AND q.stream_ordering = p.stream_ordering) \
             ORDER BY p.room_id",
            [user_id.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| row.try_get("", "room_id"))
        .collect()
}

/// Rooms whose newest projection for `user_id` is one of `memberships`.
pub async fn rooms_where_membership_is(
    db: &impl ConnectionTrait,
    user_id: &str,
    memberships: &[String],
) -> Result<Vec<String>, DbErr> {
    if memberships.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = memberships
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT p.room_id FROM membership_projection p \
         WHERE p.user_id = ? AND p.membership IN ({placeholders}) \
           AND p.stream_ordering = (SELECT MAX(q.stream_ordering) \
                FROM membership_projection q \
                WHERE q.user_id = p.user_id AND q.room_id = p.room_id) \
           AND p.projection_position = (SELECT MAX(q.projection_position) \
                FROM membership_projection q \
                WHERE q.user_id = p.user_id AND q.room_id = p.room_id \
                  AND q.stream_ordering = p.stream_ordering) \
         ORDER BY p.room_id"
    );
    let mut args: Vec<sea_orm::Value> = vec![user_id.into()];
    args.extend(
        memberships
            .iter()
            .map(|membership| membership.clone().into()),
    );
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    rows.into_iter()
        .map(|row| row.try_get("", "room_id"))
        .collect()
}

/// Users whose newest projection in `room_id` is `join`.
pub async fn joined_users(db: &impl ConnectionTrait, room_id: &str) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT p.user_id FROM membership_projection p \
             WHERE p.room_id = ? AND p.membership = 'join' \
               AND p.stream_ordering = (SELECT MAX(q.stream_ordering) \
                    FROM membership_projection q \
                    WHERE q.user_id = p.user_id AND q.room_id = p.room_id) \
               AND p.projection_position = (SELECT MAX(q.projection_position) \
                    FROM membership_projection q \
                    WHERE q.user_id = p.user_id AND q.room_id = p.room_id \
                      AND q.stream_ordering = p.stream_ordering) \
             ORDER BY p.user_id",
            [room_id.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| row.try_get("", "user_id"))
        .collect()
}

/// Stream rows after `position`, ordered.
pub async fn stream_after(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_id: &str,
    position: i64,
    limit: u64,
) -> Result<Vec<(i64, i64, String)>, DbErr> {
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            "SELECT position, stream_ordering, event_json FROM membership_projection_stream \
             WHERE room_id = ? AND user_id = ? AND position > ? \
             ORDER BY position LIMIT ?",
            vec![
                room_id.into(),
                user_id.into(),
                position.into(),
                (limit as i64).into(),
            ],
        ))
        .await?;
    rows.into_iter()
        .map(|row| {
            Ok((
                row.try_get("", "position")?,
                row.try_get("", "stream_ordering")?,
                row.try_get("", "event_json")?,
            ))
        })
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
            "SELECT position FROM membership_projection_consumer \
             WHERE user_id = ? AND room_id = ?",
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
        "INSERT INTO membership_projection_consumer (user_id, room_id, position) \
         VALUES (?, ?, ?) ON CONFLICT (user_id, room_id) \
         DO UPDATE SET position = EXCLUDED.position",
        vec![user_id.into(), room_id.into(), position.into()],
    ))
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, ConnectionTrait, Database};

    fn split(sql: &str) -> Vec<String> {
        sql.lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn db() -> sea_orm::DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        for file in [
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1900_membership_projection.sql"),
        ] {
            for statement in split(file) {
                db.execute_unprepared(&statement).await.unwrap();
            }
        }
        db
    }

    fn event(id: &str, room: &str, user: &str, membership: &str) -> String {
        format!(
            r#"{{"event_id":"{id}","room_id":"{room}","state_key":"{user}","content":{{"membership":"{membership}"}}}}"#
        )
    }

    #[tokio::test]
    async fn newer_membership_wins_and_replay_is_idempotent() {
        let db = db().await;
        let join = event("$join", "!r:x", "@u:x", "join");
        let leave = event("$leave", "!r:x", "@u:x", "leave");
        let first = record(&db, "$join", "!r:x", "@u:x", "join", 5, &join, "a")
            .await
            .unwrap();
        assert_eq!(
            record(&db, "$join", "!r:x", "@u:x", "join", 5, &join, "a")
                .await
                .unwrap(),
            first
        );
        record(&db, "$leave", "!r:x", "@u:x", "leave", 6, &leave, "a")
            .await
            .unwrap();
        // A replay of the older join must not become current.
        record(&db, "$join", "!r:x", "@u:x", "join", 5, &join, "a")
            .await
            .unwrap();
        let current = current_membership(&db, "@u:x", "!r:x")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.membership, "leave");
        assert!(joined_rooms(&db, "@u:x").await.unwrap().is_empty());
        assert!(joined_users(&db, "!r:x").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn joined_queries_use_the_newest_event() {
        let db = db().await;
        record(
            &db,
            "$join",
            "!r:x",
            "@u:x",
            "join",
            5,
            &event("$join", "!r:x", "@u:x", "join"),
            "a",
        )
        .await
        .unwrap();
        assert_eq!(joined_rooms(&db, "@u:x").await.unwrap(), vec!["!r:x"]);
        assert_eq!(joined_users(&db, "!r:x").await.unwrap(), vec!["@u:x"]);
    }
}
