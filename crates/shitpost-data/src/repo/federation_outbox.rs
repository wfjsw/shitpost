//! Outbound federation queue.
//!
//! Contract: `docs/design/adr-federation.md`, "Outbound". Only the placement
//! region drains room rows; the sender is at-least-once.

use std::collections::BTreeSet;

use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, DbErr, TransactionTrait};
use serde_json::Value;

use crate::repo::sql_stmt;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn server_of(user: &str) -> Option<String> {
    user.parse::<ruma::OwnedUserId>()
        .ok()
        .map(|user| user.server_name().to_string())
}

pub async fn enqueue_event(
    db: &impl ConnectionTrait,
    region: &str,
    event_id: &str,
    room_id: &str,
    pdu_json: &str,
    destinations: &[String],
) -> Result<(), DbErr> {
    let now = now_ms();
    for destination in destinations {
        db.execute_raw(sql_stmt(
            db.get_database_backend(),
            "INSERT INTO federation_outbox \
             (id, destination, kind, region, room_id, payload_json, next_attempt_ts, created_ts) \
             VALUES (?, ?, 'pdu', ?, ?, ?, ?, ?) ON CONFLICT (destination, id) DO NOTHING",
            vec![
                event_id.into(),
                destination.clone().into(),
                region.into(),
                room_id.into(),
                pdu_json.into(),
                now.into(),
                now.into(),
            ],
        ))
        .await?;
    }
    Ok(())
}

pub async fn enqueue_edu(
    db: &impl ConnectionTrait,
    region: &str,
    destination: &str,
    event_id: &str,
    edu_type: &str,
    content: &Value,
) -> Result<(), DbErr> {
    let payload = serde_json::to_string(content).map_err(|error| DbErr::Json(error.to_string()))?;
    let now = now_ms();
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "INSERT INTO federation_outbox \
         (id, destination, kind, region, edu_type, payload_json, next_attempt_ts, created_ts) \
         VALUES (?, ?, 'edu', ?, ?, ?, ?, ?) ON CONFLICT (destination, id) DO NOTHING",
        vec![
            event_id.into(),
            destination.into(),
            region.into(),
            edu_type.into(),
            payload.into(),
            now.into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(())
}

async fn remote_from_events(
    db: &impl ConnectionTrait,
    sql: &str,
    values: Vec<sea_orm::Value>,
    local: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(sql_stmt(db.get_database_backend(), sql, values))
        .await?;
    let mut out = BTreeSet::new();
    for row in rows {
        let json: String = row.try_get_by_index(0)?;
        let Ok(value) = serde_json::from_str::<Value>(&json) else {
            continue;
        };
        if let Some(membership) = value["content"]["membership"].as_str()
            && !matches!(membership, "join" | "invite" | "knock")
        {
            continue;
        }
        for candidate in [value["sender"].as_str(), value["state_key"].as_str()]
            .into_iter()
            .flatten()
        {
            if let Some(server) = server_of(candidate)
                && server != local
            {
                out.insert(server);
            }
        }
    }
    Ok(out.into_iter().collect())
}

pub async fn remote_destinations_in_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    local: &str,
) -> Result<Vec<String>, DbErr> {
    remote_from_events(
        db,
        "SELECT j.json FROM current_state_events c JOIN event_json j USING (event_id) \
         WHERE c.room_id = ? AND c.type = 'm.room.member'",
        vec![room_id.into()],
        local,
    )
    .await
}

/// Remote servers sharing a room with a local user, from the user shard's
/// membership projection.
pub async fn remote_destinations_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    local: &str,
) -> Result<Vec<String>, DbErr> {
    remote_from_events(
        db,
        "SELECT p.event_json FROM membership_projection p \
         WHERE p.room_id IN (\
           SELECT r.room_id FROM membership_projection r \
           WHERE r.user_id = ? AND r.membership = 'join' \
             AND r.stream_ordering = (\
               SELECT MAX(q.stream_ordering) FROM membership_projection q \
               WHERE q.user_id = r.user_id AND q.room_id = r.room_id\
             )\
         ) AND p.membership IN ('join', 'invite', 'knock') \
         AND p.stream_ordering = (\
           SELECT MAX(q.stream_ordering) FROM membership_projection q \
           WHERE q.user_id = p.user_id AND q.room_id = p.room_id\
         )",
        vec![user_id.into()],
        local,
    )
    .await
}

#[derive(Clone)]
pub struct OutboxRow {
    pub id: String,
    pub destination: String,
    pub kind: String,
    pub room_id: Option<String>,
    pub edu_type: Option<String>,
    pub payload_json: String,
    pub attempts: i32,
    pub lease: i64,
}

pub async fn due(
    db: &impl ConnectionTrait,
    region: &str,
    limit: u64,
) -> Result<Vec<OutboxRow>, DbErr> {
    let rows = db
        .query_all_raw(sql_stmt(
            db.get_database_backend(),
            "SELECT id, destination, kind, room_id, edu_type, payload_json, attempts \
             FROM federation_outbox WHERE region = ? AND next_attempt_ts <= ? \
             ORDER BY next_attempt_ts, created_ts LIMIT ?",
            vec![region.into(), now_ms().into(), (limit as i64).into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(OutboxRow {
            id: row.try_get_by_index(0)?,
            destination: row.try_get_by_index(1)?,
            kind: row.try_get_by_index(2)?,
            room_id: row.try_get_by_index(3)?,
            edu_type: row.try_get_by_index(4)?,
            payload_json: row.try_get_by_index(5)?,
            attempts: row.try_get_by_index(6)?,
            lease: 0,
        });
    }
    Ok(out)
}

pub async fn renew(
    db: &DatabaseConnection,
    rows: &mut [OutboxRow],
    lease_ms: i64,
) -> Result<(), DbErr> {
    let lease = now_ms() + lease_ms;
    for row in rows.iter_mut() {
        if row.lease.saturating_sub(now_ms()) > lease_ms / 2 {
            continue;
        }
        let result = db
            .execute_raw(sql_stmt(
                db.get_database_backend(),
                "UPDATE federation_outbox SET next_attempt_ts = ? \
                 WHERE destination = ? AND id = ? AND next_attempt_ts = ?",
                vec![
                    lease.into(),
                    row.destination.clone().into(),
                    row.id.clone().into(),
                    row.lease.into(),
                ],
            ))
            .await?;
        if result.rows_affected() == 1 {
            row.lease = lease;
        }
    }
    Ok(())
}

/// Claim due rows for a lease window. Concurrent senders skip each other's
/// leases; a crash retries after the lease expires.
pub async fn claim(
    db: &DatabaseConnection,
    region: &str,
    limit: u64,
    lease_ms: i64,
) -> Result<Vec<OutboxRow>, DbErr> {
    let txn = db.begin().await?;
    let backend = db.get_database_backend();
    let suffix = if backend == DbBackend::Postgres {
        " FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };
    let sql = format!(
        "SELECT id, destination, kind, room_id, edu_type, payload_json, attempts \
         FROM federation_outbox WHERE region = ? AND next_attempt_ts <= ? \
         ORDER BY next_attempt_ts, created_ts LIMIT ?{suffix}"
    );
    let cutoff = now_ms();
    let rows = txn
        .query_all_raw(sql_stmt(
            backend,
            &sql,
            vec![region.into(), cutoff.into(), (limit as i64).into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    let lease = now_ms() + lease_ms;
    for row in rows {
        let mut row = OutboxRow {
            id: row.try_get_by_index(0)?,
            destination: row.try_get_by_index(1)?,
            kind: row.try_get_by_index(2)?,
            room_id: row.try_get_by_index(3)?,
            edu_type: row.try_get_by_index(4)?,
            payload_json: row.try_get_by_index(5)?,
            attempts: row.try_get_by_index(6)?,
            lease,
        };
        let result = txn
            .execute_raw(sql_stmt(
                backend,
                "UPDATE federation_outbox SET next_attempt_ts = ? \
                 WHERE destination = ? AND id = ? AND next_attempt_ts <= ?",
                vec![
                    lease.into(),
                    row.destination.clone().into(),
                    row.id.clone().into(),
                    cutoff.into(),
                ],
            ))
            .await?;
        if result.rows_affected() == 1 {
            row.lease = lease;
            out.push(row);
        }
    }
    txn.commit().await?;
    Ok(out)
}

pub async fn delete(db: &impl ConnectionTrait, destination: &str, id: &str) -> Result<(), DbErr> {
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "DELETE FROM federation_outbox WHERE destination = ? AND id = ?",
        vec![destination.into(), id.into()],
    ))
    .await?;
    Ok(())
}

pub async fn fail(
    db: &impl ConnectionTrait,
    destination: &str,
    id: &str,
    attempts: i32,
    lease: i64,
) -> Result<(), DbErr> {
    let base = (5_000i64 * 2i64.pow(attempts.clamp(0, 12) as u32)).min(3_600_000);
    let jitter = (id.bytes().fold(0u32, |hash, byte| {
        hash.wrapping_mul(31).wrapping_add(byte as u32)
    }) % 1_000) as i64;
    let delay = base.saturating_add(jitter);
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "UPDATE federation_outbox SET attempts = ?, next_attempt_ts = ? \
         WHERE destination = ? AND id = ? AND next_attempt_ts = ?",
        vec![
            (attempts + 1).into(),
            (now_ms() + delay).into(),
            destination.into(),
            id.into(),
            lease.into(),
        ],
    ))
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use serde_json::json;

    use super::*;

    async fn db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        let sql = include_str!("../migrations/2200_federation_outbox.sql")
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        for statement in sql.split(';') {
            if !statement.trim().is_empty() {
                db.execute_unprepared(statement).await.unwrap();
            }
        }
        db
    }

    #[tokio::test]
    async fn enqueue_keeps_pdu_body_and_keys_by_event_id() {
        let db = db().await;
        enqueue_event(
            &db,
            "a",
            "$event",
            "!room",
            r#"{"type":"m.room.message","hashes":{"sha256":"x"}}"#,
            &["dest".into()],
        )
        .await
        .unwrap();
        let rows = claim(&db, "a", 10, 60_000).await.unwrap();
        let payload: Value = serde_json::from_str(&rows[0].payload_json).unwrap();
        assert_eq!(rows[0].id, "$event");
        assert!(payload.get("event_id").is_none());
        assert_eq!(payload["hashes"]["sha256"], "x");
    }

    #[tokio::test]
    async fn claim_honours_region_and_lease() {
        let db = db().await;
        enqueue_event(&db, "a", "e1", "!r", "{}", &["dest".into()])
            .await
            .unwrap();
        enqueue_event(&db, "b", "e2", "!r", "{}", &["dest".into()])
            .await
            .unwrap();
        let rows = claim(&db, "a", 10, 60_000).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "e1");
        assert!(due(&db, "a", 10).await.unwrap().is_empty());
        db.execute_unprepared(
            "UPDATE federation_outbox SET next_attempt_ts = 0 WHERE region = 'a'",
        )
        .await
        .unwrap();
        assert_eq!(due(&db, "a", 10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn renew_extends_lease() {
        let db = db().await;
        enqueue_event(&db, "a", "e1", "!r", "{}", &["dest".into()])
            .await
            .unwrap();
        let rows = claim(&db, "a", 10, 10).await.unwrap();
        let mut rows = rows;
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(due(&db, "a", 10).await.unwrap().len(), 1);
        renew(&db, &mut rows, 60_000).await.unwrap();
        assert!(due(&db, "a", 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn failure_backs_off_and_caps() {
        let db = db().await;
        enqueue_edu(&db, "a", "dest", "edu1", "m.test", &json!({}))
            .await
            .unwrap();
        let started = now_ms();
        db.execute_unprepared("UPDATE federation_outbox SET next_attempt_ts = 0")
            .await
            .unwrap();
        fail(&db, "dest", "edu1", 0, 0).await.unwrap();
        let row = db
            .query_one_raw(sql_stmt(
                db.get_database_backend(),
                "SELECT attempts, next_attempt_ts FROM federation_outbox",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<i32>(0).unwrap(), 1);
        assert!(row.try_get_by_index::<i64>(1).unwrap() > started + 4_000);

        db.execute_unprepared("UPDATE federation_outbox SET next_attempt_ts = 0")
            .await
            .unwrap();
        fail(&db, "dest", "edu1", 20, 0).await.unwrap();
        let row = db
            .query_one_raw(sql_stmt(
                db.get_database_backend(),
                "SELECT next_attempt_ts FROM federation_outbox",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(row.try_get_by_index::<i64>(0).unwrap() <= now_ms() + 3_601_000);
    }
}
