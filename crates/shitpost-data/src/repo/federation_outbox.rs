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

pub struct OutboxRow {
    pub id: String,
    pub destination: String,
    pub kind: String,
    pub room_id: Option<String>,
    pub edu_type: Option<String>,
    pub payload_json: String,
    pub attempts: i32,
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
        });
    }
    Ok(out)
}

/// Claim due rows for a lease window. Concurrent senders skip each other's
/// leases; a crash retries after the lease expires.
pub async fn claim(
    db: &DatabaseConnection,
    region: &str,
    limit: u64,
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
    let rows = txn
        .query_all_raw(sql_stmt(
            backend,
            &sql,
            vec![region.into(), now_ms().into(), (limit as i64).into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    let lease = now_ms() + 30_000;
    for row in rows {
        let row = OutboxRow {
            id: row.try_get_by_index(0)?,
            destination: row.try_get_by_index(1)?,
            kind: row.try_get_by_index(2)?,
            room_id: row.try_get_by_index(3)?,
            edu_type: row.try_get_by_index(4)?,
            payload_json: row.try_get_by_index(5)?,
            attempts: row.try_get_by_index(6)?,
        };
        txn.execute_raw(sql_stmt(
            backend,
            "UPDATE federation_outbox SET next_attempt_ts = ? WHERE destination = ? AND id = ?",
            vec![
                lease.into(),
                row.destination.clone().into(),
                row.id.clone().into(),
            ],
        ))
        .await?;
        out.push(row);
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
) -> Result<(), DbErr> {
    let delay = (5_000i64 * 2i64.pow(attempts.clamp(0, 12) as u32)).min(3_600_000);
    db.execute_raw(sql_stmt(
        db.get_database_backend(),
        "UPDATE federation_outbox SET attempts = ?, next_attempt_ts = ? \
         WHERE destination = ? AND id = ?",
        vec![
            (attempts + 1).into(),
            (now_ms() + delay).into(),
            destination.into(),
            id.into(),
        ],
    ))
    .await?;
    Ok(())
}
