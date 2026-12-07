//! Repository free functions for MSC4186 simplified sliding sync.
//!
//! Three tables: [`sliding_sync_connections`] (one row per
//! `(user_id, device_id, conn_id, generation)`), [`sliding_sync_connection_rooms`]
//! (the per-room delta baseline) and [`sliding_sync_connection_lists`] (the last
//! request's list definitions, for diagnostics). Expired connections are reaped
//! on every request; `pos` belongs to one generation and is only valid for the
//! user and device it was issued to.
//!
//! Eligibility is a join over `local_current_membership` ordered by the room's
//! latest received event (`MAX(events.stream_ordering)`), not by any client
//! `bump_stamp`. Kicks and bans are always eligible; a self-leave only once the
//! connection has sent the room (the caller checks the baseline room row).
//!
//! Statements are raw SQL so the upserts and conflict targets match everywhere
//! SQLite and PostgreSQL accept them. There are no foreign keys (the migration
//! convention of this tree).

#![allow(clippy::too_many_arguments)] // signatures mirror the storage flow

use sea_orm::{ConnectionTrait, DbErr, Statement, Value};
use serde::{Deserialize, Serialize};
use shitpost_core::Result;
use shitpost_core::types::StoredEvent;

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// Wall clock in milliseconds (the `auth` domain's clock).
pub fn now_ms() -> i64 {
    crate::repo::auth::now_ms()
}

/// One connection row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub connection_id: String,
    pub user_id: String,
    pub device_id: String,
    pub conn_id: String,
    pub generation: i64,
    pub frontier: i64,
    pub to_device_pos: i64,
    pub expires_ts: i64,
}

/// The delta baseline of one room on one connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionRoom {
    pub room_id: String,
    pub last_sent_stream: i64,
    pub sent_initial: bool,
    pub sent_timeline: i64,
    pub sent_membership: Option<String>,
    pub sent_name: Option<String>,
    pub sent_avatar: Option<String>,
    pub sent_heroes: Option<String>,
    pub sent_is_dm: Option<bool>,
    /// JSON array of list keys the client last saw this room in.
    pub sent_lists: Option<String>,
    /// JSON object `{"type\u{1f}state_key": "event_id"}` of the state the
    /// client was last told about; absent keys are deletions.
    pub sent_state: Option<String>,
    pub config_hash: Option<String>,
}

/// One room the user may see, with the ordering keys the list needs.
#[derive(Clone, Debug)]
pub struct EligibleRoom {
    pub room_id: String,
    pub membership: String,
    /// The user's own membership event's stream ordering (bump_stamp source
    /// for non-joined rooms).
    pub membership_stream: i64,
    /// Latest event received in the room — list ordering and delta trigger.
    pub latest_stream: i64,
    /// Sender of the membership event, for kick-vs-self-leave.
    pub membership_sender: Option<String>,
}

/// One list definition as persisted for diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRow {
    pub list_key: String,
    pub range_lo: Option<i64>,
    pub range_hi: Option<i64>,
    pub config_json: String,
    pub filters_json: Option<String>,
}

/// Room metadata read from `room_stats_state`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomMeta {
    pub name: Option<String>,
    pub avatar: Option<String>,
    pub room_type: Option<String>,
    pub encryption: Option<String>,
}

/// Delete every connection whose `expires_ts` has passed, with its children.
pub async fn reap_expired(db: &impl ConnectionTrait, now: i64) -> Result<u64, DbErr> {
    let expired = "SELECT connection_id FROM sliding_sync_connections WHERE expires_ts <= ?";
    db.execute_raw(stmt(
        db,
        &format!("DELETE FROM sliding_sync_connection_rooms WHERE connection_id IN ({expired})"),
        vec![now.into()],
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        &format!("DELETE FROM sliding_sync_connection_lists WHERE connection_id IN ({expired})"),
        vec![now.into()],
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        &format!("DELETE FROM sliding_sync_snapshots WHERE connection_id IN ({expired})"),
        vec![now.into()],
    ))
    .await?;
    let result = db
        .execute_raw(stmt(
            db,
            "DELETE FROM sliding_sync_connections WHERE expires_ts <= ?",
            vec![now.into()],
        ))
        .await?;
    Ok(result.rows_affected())
}

/// Number of live connections for one connection key.
pub async fn count_connections(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
) -> Result<u64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT COUNT(*) AS count FROM sliding_sync_connections \
             WHERE user_id = ? AND device_id = ?",
            vec![user_id.into(), device_id.into()],
        ))
        .await?;
    let count: i64 = row
        .map(|row| row.try_get("", "count"))
        .transpose()?
        .unwrap_or(0);
    Ok(count as u64)
}

/// Evict the least-recently-seen connections of a key down to `keep`.
pub async fn evict_oldest(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    excess: u64,
) -> Result<(), DbErr> {
    if excess == 0 {
        return Ok(());
    }
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT connection_id FROM sliding_sync_connections \
             WHERE user_id = ? AND device_id = ? ORDER BY last_seen_ts ASC LIMIT ?",
            vec![
                user_id.into(),
                device_id.into(),
                i64::try_from(excess).unwrap_or(i64::MAX).into(),
            ],
        ))
        .await?;
    for row in rows {
        let connection_id: String = row.try_get("", "connection_id")?;
        delete_connection(db, &connection_id).await?;
    }
    Ok(())
}

/// Insert a new generation row. The generation is the key's next integer.
pub async fn create_connection(
    db: &impl ConnectionTrait,
    connection_id: &str,
    user_id: &str,
    device_id: &str,
    conn_id: &str,
    now: i64,
    expires_ts: i64,
) -> Result<i64, DbErr> {
    for _ in 0..4 {
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT COALESCE(MAX(generation), 0) + 1 AS generation \
                 FROM sliding_sync_connections \
                 WHERE user_id = ? AND device_id = ? AND conn_id = ?",
                vec![user_id.into(), device_id.into(), conn_id.into()],
            ))
            .await?;
        let generation: i64 = row
            .map(|row| row.try_get("", "generation"))
            .transpose()?
            .unwrap_or(1);
        let inserted = db
            .execute_raw(stmt(
                db,
                "INSERT INTO sliding_sync_connections \
                 (connection_id, user_id, device_id, conn_id, generation, frontier, \
                  to_device_pos, created_ts, last_seen_ts, expires_ts) \
                 VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?) \
                 ON CONFLICT (user_id, device_id, conn_id, generation) DO NOTHING",
                vec![
                    connection_id.into(),
                    user_id.into(),
                    device_id.into(),
                    conn_id.into(),
                    generation.into(),
                    now.into(),
                    now.into(),
                    expires_ts.into(),
                ],
            ))
            .await?;
        if inserted.rows_affected() == 1 {
            return Ok(generation);
        }
    }
    Err(DbErr::Custom(
        "connection generation kept racing".to_owned(),
    ))
}

/// One connection by id.
pub async fn get_connection(
    db: &impl ConnectionTrait,
    connection_id: &str,
) -> Result<Option<Connection>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT connection_id, user_id, device_id, conn_id, generation, \
                    frontier, to_device_pos, expires_ts \
             FROM sliding_sync_connections WHERE connection_id = ?",
            vec![connection_id.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(Connection {
        connection_id: row.try_get("", "connection_id")?,
        user_id: row.try_get("", "user_id")?,
        device_id: row.try_get("", "device_id")?,
        conn_id: row.try_get("", "conn_id")?,
        generation: row.try_get("", "generation")?,
        frontier: row.try_get("", "frontier")?,
        to_device_pos: row.try_get("", "to_device_pos")?,
        expires_ts: row.try_get("", "expires_ts")?,
    }))
}

/// Refresh liveness and the response watermark.
pub async fn touch_connection(
    db: &impl ConnectionTrait,
    connection_id: &str,
    now: i64,
    expires_ts: i64,
    frontier: i64,
    to_device_pos: i64,
    last_pos: &str,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "UPDATE sliding_sync_connections \
         SET last_seen_ts = ?, expires_ts = ?, frontier = ?, to_device_pos = ?, last_pos = ? \
         WHERE connection_id = ?",
        vec![
            now.into(),
            expires_ts.into(),
            frontier.into(),
            to_device_pos.into(),
            last_pos.into(),
            connection_id.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// One acknowledged request baseline, addressed by an opaque pos.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub frontier: i64,
    pub to_device_pos: i64,
    pub rooms: Vec<ConnectionRoom>,
    pub lists: Vec<ListRow>,
}

pub async fn get_snapshot(
    db: &impl ConnectionTrait,
    connection_id: &str,
    pos: &str,
) -> Result<Option<Snapshot>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT frontier, to_device_pos, rooms_json, lists_json \
             FROM sliding_sync_snapshots WHERE connection_id = ? AND pos = ?",
            vec![connection_id.into(), pos.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let rooms_json: String = row.try_get("", "rooms_json")?;
    let lists_json: String = row.try_get("", "lists_json")?;
    Ok(Some(Snapshot {
        frontier: row.try_get("", "frontier")?,
        to_device_pos: row.try_get("", "to_device_pos")?,
        rooms: serde_json::from_str(&rooms_json).unwrap_or_default(),
        lists: serde_json::from_str(&lists_json).unwrap_or_default(),
    }))
}

pub async fn save_snapshot(
    db: &impl ConnectionTrait,
    connection_id: &str,
    pos: &str,
    snapshot: &Snapshot,
    now: i64,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "INSERT INTO sliding_sync_snapshots \
         (connection_id, pos, frontier, to_device_pos, rooms_json, lists_json, created_ts) \
         VALUES (?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (connection_id, pos) DO UPDATE SET \
           frontier = excluded.frontier, to_device_pos = excluded.to_device_pos, \
           rooms_json = excluded.rooms_json, lists_json = excluded.lists_json",
        vec![
            connection_id.into(),
            pos.into(),
            snapshot.frontier.into(),
            snapshot.to_device_pos.into(),
            serde_json::to_string(&snapshot.rooms)
                .unwrap_or_else(|_| "[]".to_owned())
                .into(),
            serde_json::to_string(&snapshot.lists)
                .unwrap_or_else(|_| "[]".to_owned())
                .into(),
            now.into(),
        ],
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        "DELETE FROM sliding_sync_snapshots WHERE connection_id = ? AND pos NOT IN \
         (SELECT pos FROM sliding_sync_snapshots WHERE connection_id = ? \
          ORDER BY created_ts DESC LIMIT 20)",
        vec![connection_id.into(), connection_id.into()],
    ))
    .await?;
    Ok(())
}

/// Delete one connection and its children.
pub async fn delete_connection(
    db: &impl ConnectionTrait,
    connection_id: &str,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "DELETE FROM sliding_sync_connection_rooms WHERE connection_id = ?",
        vec![connection_id.into()],
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        "DELETE FROM sliding_sync_connection_lists WHERE connection_id = ?",
        vec![connection_id.into()],
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        "DELETE FROM sliding_sync_snapshots WHERE connection_id = ?",
        vec![connection_id.into()],
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        "DELETE FROM sliding_sync_connections WHERE connection_id = ?",
        vec![connection_id.into()],
    ))
    .await?;
    Ok(())
}

/// Every room baseline of a connection, keyed by room id.
pub async fn get_connection_rooms(
    db: &impl ConnectionTrait,
    connection_id: &str,
) -> Result<Vec<ConnectionRoom>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT room_id, last_sent_stream, sent_initial, sent_timeline, \
                    sent_membership, sent_name, sent_avatar, sent_heroes, \
                    sent_is_dm, sent_lists, sent_state, config_hash \
             FROM sliding_sync_connection_rooms WHERE connection_id = ?",
            vec![connection_id.into()],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(ConnectionRoom {
            room_id: row.try_get("", "room_id")?,
            last_sent_stream: row.try_get("", "last_sent_stream")?,
            sent_initial: row.try_get("", "sent_initial")?,
            sent_timeline: row.try_get("", "sent_timeline")?,
            sent_membership: row.try_get("", "sent_membership")?,
            sent_name: row.try_get("", "sent_name")?,
            sent_avatar: row.try_get("", "sent_avatar")?,
            sent_heroes: row.try_get("", "sent_heroes")?,
            sent_is_dm: row.try_get("", "sent_is_dm")?,
            sent_lists: row.try_get("", "sent_lists")?,
            sent_state: row.try_get("", "sent_state")?,
            config_hash: row.try_get("", "config_hash")?,
        });
    }
    Ok(out)
}

/// Write one room baseline after a successful response.
pub async fn upsert_connection_room(
    db: &impl ConnectionTrait,
    connection_id: &str,
    room: &ConnectionRoom,
    sent_state_hash: Option<&str>,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "INSERT INTO sliding_sync_connection_rooms \
         (connection_id, room_id, last_sent_stream, sent_initial, sent_timeline, \
          sent_membership, sent_name, sent_avatar, sent_heroes, sent_is_dm, \
          sent_lists, sent_state, config_hash, sent_state_hash) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (connection_id, room_id) DO UPDATE SET \
          last_sent_stream = excluded.last_sent_stream, \
          sent_initial = excluded.sent_initial, \
          sent_timeline = excluded.sent_timeline, \
          sent_membership = excluded.sent_membership, \
          sent_name = excluded.sent_name, \
          sent_avatar = excluded.sent_avatar, \
          sent_heroes = excluded.sent_heroes, \
          sent_is_dm = excluded.sent_is_dm, \
          sent_lists = excluded.sent_lists, \
          sent_state = excluded.sent_state, \
          config_hash = excluded.config_hash, \
          sent_state_hash = excluded.sent_state_hash",
        vec![
            connection_id.into(),
            room.room_id.clone().into(),
            room.last_sent_stream.into(),
            room.sent_initial.into(),
            room.sent_timeline.into(),
            room.sent_membership.clone().into(),
            room.sent_name.clone().into(),
            room.sent_avatar.clone().into(),
            room.sent_heroes.clone().into(),
            room.sent_is_dm.into(),
            room.sent_lists.clone().into(),
            room.sent_state.clone().into(),
            room.config_hash.clone().into(),
            sent_state_hash.map(str::to_owned).into(),
        ],
    ))
    .await?;
    Ok(())
}

/// Replace the persisted list definitions of a connection.
pub async fn replace_lists(
    db: &impl ConnectionTrait,
    connection_id: &str,
    lists: &[ListRow],
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "DELETE FROM sliding_sync_connection_lists WHERE connection_id = ?",
        vec![connection_id.into()],
    ))
    .await?;
    for list in lists {
        db.execute_raw(stmt(
            db,
            "INSERT INTO sliding_sync_connection_lists \
             (connection_id, list_key, range_lo, range_hi, config_json, filters_json) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (connection_id, list_key) DO UPDATE SET \
               range_lo = excluded.range_lo, range_hi = excluded.range_hi, \
               config_json = excluded.config_json, filters_json = excluded.filters_json",
            vec![
                connection_id.into(),
                list.list_key.clone().into(),
                list.range_lo.into(),
                list.range_hi.into(),
                list.config_json.clone().into(),
                list.filters_json.clone().into(),
            ],
        ))
        .await?;
    }
    Ok(())
}

/// Every room the user is joined, invited, knocked, kicked, banned or has left,
/// ordered by latest received event, newest first.
///
/// Forgotten rooms are included. The caller drops self-leaves that were never
/// sent on the connection.
pub async fn eligible_rooms(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<EligibleRoom>, DbErr> {
    let sql = "SELECT c.room_id, c.membership, \
                      COALESCE(c.event_stream_ordering, e.stream_ordering, 0) AS membership_stream, \
                      COALESCE(e.sender, '') AS membership_sender, \
                      COALESCE((SELECT MAX(m.stream_ordering) FROM events AS m \
                                WHERE m.room_id = c.room_id), 0) AS latest_stream \
               FROM local_current_membership AS c \
               LEFT JOIN events AS e ON e.event_id = c.event_id \
               WHERE c.user_id = ? \
                 AND c.membership IN ('join', 'invite', 'knock', 'leave', 'ban') \
                 AND (c.membership <> 'ban' OR EXISTS ( \
                   SELECT 1 FROM membership_projection AS p \
                   WHERE p.room_id = c.room_id AND p.user_id = c.user_id \
                     AND p.membership IN ('join', 'invite'))) \
               ORDER BY latest_stream DESC, c.room_id ASC";
    let rows = db
        .query_all_raw(stmt(db, sql, vec![user_id.into()]))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(EligibleRoom {
            room_id: row.try_get("", "room_id")?,
            membership: row.try_get("", "membership")?,
            membership_stream: row.try_get("", "membership_stream")?,
            latest_stream: row.try_get("", "latest_stream")?,
            membership_sender: Some(row.try_get("", "membership_sender")?),
        });
    }
    Ok(out)
}

/// Highest stream ordering among the "proper" event types that drive
/// `bump_stamp` (MSC4186 §bump_stamp), or 0.
pub async fn proper_bump(db: &impl ConnectionTrait, room_id: &str) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT COALESCE(MAX(stream_ordering), 0) AS bump FROM events \
             WHERE room_id = ? AND type IN \
              ('m.room.create', 'm.room.message', 'm.room.encrypted', 'm.sticker', \
               'm.call.invite', 'm.poll.start', 'm.beacon_info')",
            vec![room_id.into()],
        ))
        .await?;
    Ok(row
        .map(|row| row.try_get::<i64>("", "bump"))
        .transpose()?
        .unwrap_or(0))
}

/// Name/avatar/type/encryption from `room_stats_state`.
pub async fn room_meta(db: &impl ConnectionTrait, room_id: &str) -> Result<RoomMeta, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT name, avatar, room_type, encryption FROM room_stats_state WHERE room_id = ?",
            vec![room_id.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(RoomMeta::default());
    };
    Ok(RoomMeta {
        name: row.try_get("", "name")?,
        avatar: row.try_get("", "avatar")?,
        room_type: row.try_get("", "room_type")?,
        encryption: row.try_get("", "encryption")?,
    })
}

/// Up to five hero candidates: joined first, then invited, then left, newest
/// membership first inside each group.
pub async fn room_heroes(
    db: &impl ConnectionTrait,
    room_id: &str,
    except_user: &str,
) -> Result<Vec<shitpost_core::types::MemberSummary>, DbErr> {
    let sql = "SELECT c.user_id, c.membership, m.display_name, m.avatar_url \
               FROM local_current_membership AS c \
               LEFT JOIN room_memberships AS m ON m.event_id = c.event_id \
               WHERE c.room_id = ? AND c.user_id <> ? \
               ORDER BY CASE c.membership WHEN 'join' THEN 0 WHEN 'invite' THEN 1 ELSE 2 END, \
                        c.event_stream_ordering DESC, c.user_id ASC LIMIT 5";
    let rows = db
        .query_all_raw(stmt(db, sql, vec![room_id.into(), except_user.into()]))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(shitpost_core::types::MemberSummary {
            user_id: row.try_get("", "user_id")?,
            membership: row.try_get("", "membership")?,
            display_name: row.try_get("", "display_name")?,
            avatar_url: row.try_get("", "avatar_url")?,
        });
    }
    Ok(out)
}

/// Direct child rooms of the user's joined spaces: `(space_id, child_id)` for
/// every current `m.space.child` entry with a non-empty `via`.
pub async fn space_children(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<(String, String)>, DbErr> {
    let sql = "SELECT c.room_id, c.state_key, j.json \
               FROM current_state_events AS c \
               JOIN event_json AS j ON j.event_id = c.event_id \
               WHERE c.type = 'm.space.child' \
                 AND c.room_id IN (SELECT room_id FROM local_current_membership \
                                   WHERE user_id = ? AND membership = 'join')";
    let rows = db
        .query_all_raw(stmt(db, sql, vec![user_id.into()]))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        let parent: String = row.try_get("", "room_id")?;
        let state_key: String = row.try_get("", "state_key")?;
        let json: String = row.try_get("", "json")?;
        let has_via = serde_json::from_str::<serde_json::Value>(&json)
            .ok()
            .and_then(|value| value.pointer("/content/via").cloned())
            .and_then(|via| via.as_array().map(|via| !via.is_empty()))
            .unwrap_or(false);
        if state_key.is_empty() || !has_via || out.contains(&(parent.clone(), state_key.clone())) {
            continue;
        }
        out.push((parent, state_key));
    }
    Ok(out)
}

/// The user's global `m.direct` room set (the `{user_id: [room_id]}` object).
pub async fn direct_rooms(db: &impl ConnectionTrait, user_id: &str) -> Result<Vec<String>, DbErr> {
    let Some(value) = crate::repo::account_data::get_global_account_data_by_type_for_user(
        db, user_id, "m.direct",
    )
    .await?
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    if let Some(object) = value.as_object() {
        for rooms in object.values() {
            if let Some(rooms) = rooms.as_array() {
                for room in rooms {
                    if let Some(room) = room.as_str()
                        && !out.iter().any(|existing: &String| existing == room)
                    {
                        out.push(room.to_owned());
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Events in `(from, to]` newest-first, at most `limit + 1`.
pub async fn recent_events(
    db: &impl ConnectionTrait,
    room_id: &str,
    from: shitpost_core::RoomStreamToken,
    to: Option<shitpost_core::RoomStreamToken>,
    limit: i64,
) -> Result<Vec<StoredEvent>, DbErr> {
    Ok(
        crate::repo::events::paginate_room_events_by_stream_ordering(
            db,
            room_id,
            &from,
            to.as_ref(),
            ruma::api::Direction::Backward,
            limit,
        )
        .await?
        .0,
    )
}
