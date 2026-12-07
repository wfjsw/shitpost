//! Repository free functions for the `to_device` domain.
//!
//! Ports `synapse/storage/databases/main/deviceinbox.py`
//! (DeviceInboxWorkerStore) to free functions over SeaORM connections. No
//! `&self`, no caches, no process-local state: Synapse's
//! `_last_device_delete_cache` and `DeviceInboxStreamChangeCache` are
//! process-local and forbidden — every query goes straight to SQL.
//!
//! The to_device stream id is allocated inside the caller's transaction via
//! `streams::stream_id_alloc::allocate_stream_ids` on the `to_device` row of
//! `stream_sequences` (RESOLVED.md multiwriter-gap-skip — Synapse dropped
//! `device_max_stream_id` in delta/58/21 for a MultiWriterIdGenerator whose
//! unfinished-set state lives in process memory, which the architecture
//! forbids). A rollback hands the id back because the allocator is the
//! `stream_sequences` row bump in that same transaction.

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{device_inbox, devices};
use crate::repo::streams::stream_id_alloc;
use ruma::{DeviceId, OwnedDeviceId, OwnedUserId, UserId};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, Set,
    Statement,
};
use shitpost_core::Result;
use shitpost_core::types::JsonDict;
use std::collections::BTreeMap;

/// Logical stream name of the to_device stream — the `stream_sequences` key
/// and `stream_positions.stream_name` (Synapse
/// `MultiWriterIdGenerator(stream_name="to_device")`).
pub const TO_DEVICE_STREAM: &str = "to_device";

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// `device_inbox.message_json` is the serialized to-device event object
/// `{type, sender, content}` (Synapse `_serialize_to_device_message` encodes
/// the message dict verbatim).
fn parse_message_json(raw: &str) -> Result<JsonDict, DbErr> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| DbErr::Custom(format!("device_inbox.message_json is not JSON: {e}")))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| DbErr::Custom("device_inbox.message_json is not a JSON object".to_owned()))
}

/// Insert to-device messages for local recipients. Caller opens the
/// transaction. Expands device_id `"*"` to concrete non-hidden devices, drops
/// unknown and hidden devices (Synapse
/// `_add_messages_to_local_device_inbox_txn`), allocates ONE stream_id for the
/// whole batch via the `to_device` sequence, inserts one row per
/// (user, device). Returns the new stream_id. Mirrors Synapse
/// `add_messages_from_client_to_device_inbox` minus the federation split.
pub async fn add_local_messages_from_client_to_device_inbox(
    txn: &DatabaseTransaction,
    messages_by_user_then_device: &BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, JsonDict>>,
    writer_instance: &str,
) -> Result<i64, DbErr> {
    if messages_by_user_then_device.is_empty() {
        return stream_id_alloc::get_max_allocated(txn, TO_DEVICE_STREAM).await;
    }

    // Resolve recipients first (no id burn when everything is dropped).
    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    for (user_id, messages_by_device) in messages_by_user_then_device {
        if messages_by_device.is_empty() {
            // Someone hit /sendToDevice with an empty {device: message} dict.
            continue;
        }
        let requested: Vec<String> = messages_by_device.keys().map(|d| d.to_string()).collect();

        // Wildcard: every non-hidden device of the user. Explicit targets are
        // filtered to the non-hidden devices that exist (unknown devices are
        // dropped — Synapse logs them and continues).
        let device_rows: Vec<String> = if requested.len() == 1 && requested[0] == "*" {
            devices::Entity::find()
                .filter(devices::Column::UserId.eq(user_id.as_str()))
                .filter(devices::Column::Hidden.eq(false))
                .all(txn)
                .await?
                .into_iter()
                .map(|m| m.device_id)
                .collect()
        } else {
            let found: Vec<String> = devices::Entity::find()
                .filter(devices::Column::UserId.eq(user_id.as_str()))
                .filter(devices::Column::Hidden.eq(false))
                .filter(devices::Column::DeviceId.is_in(requested.clone()))
                .all(txn)
                .await?
                .into_iter()
                .map(|m| m.device_id)
                .collect();
            found
        };

        if device_rows.is_empty() {
            continue;
        }

        let wildcard = requested.len() == 1 && requested[0] == "*";
        // Wildcard payload is one message copied to every device; explicit
        // targets carry their own per-device message.
        let wildcard_json = if wildcard {
            let msg = messages_by_device
                .values()
                .next()
                .ok_or_else(|| DbErr::Custom("to-device wildcard without a message".to_owned()))?;
            Some(
                serde_json::to_string(msg)
                    .map_err(|e| DbErr::Custom(format!("to-device message: {e}")))?,
            )
        } else {
            None
        };

        for device_id in device_rows {
            let msg = match &wildcard_json {
                Some(json) => json.clone(),
                None => {
                    let msg = messages_by_device
                        .get(&OwnedDeviceId::from(device_id.as_str()))
                        .ok_or_else(|| {
                            DbErr::Custom("to-device recipient vanished mid-insert".to_owned())
                        })?;
                    serde_json::to_string(msg)
                        .map_err(|e| DbErr::Custom(format!("to-device message: {e}")))?
                }
            };
            rows.push((
                user_id.to_string(),
                device_id,
                msg,
                writer_instance.to_owned(),
            ));
        }
    }

    if rows.is_empty() {
        return stream_id_alloc::get_max_allocated(txn, TO_DEVICE_STREAM).await;
    }

    // One id per send batch (Synapse `_to_device_msg_id_gen.get_next()`).
    let stream_id = stream_id_alloc::allocate_stream_ids(txn, TO_DEVICE_STREAM, 1)
        .await?
        .first()
        .copied()
        .ok_or_else(|| DbErr::Custom("to_device sequence returned no id".to_owned()))?;

    for (user_id, device_id, message_json, instance_name) in rows {
        device_inbox::Entity::insert(device_inbox::ActiveModel {
            user_id: Set(user_id),
            device_id: Set(device_id),
            stream_id: Set(stream_id),
            message_json: Set(message_json),
            instance_name: Set(Some(instance_name)),
        })
        .exec(txn)
        .await?;
    }
    Ok(stream_id)
}

/// Fetch to-device messages for one (user, device) in `(from_stream_id,
/// to_stream_id]` ordered by stream_id. Used by /sync `to_device`. Returns
/// `(messages, last_processed_stream_pos)`: when the limit is not hit
/// `last_processed` is `to_stream_id`; when it is hit, the last returned
/// row's stream_id (Synapse `get_messages_for_device` exactly). Hidden
/// devices are the caller's concern — rows are only ever written to concrete
/// non-hidden devices.
pub async fn get_messages_for_device(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
    from_stream_id: i64,
    to_stream_id: i64,
    limit: u64,
) -> Result<(Vec<JsonDict>, i64), DbErr> {
    let sql = "SELECT stream_id, message_json FROM device_inbox
               WHERE user_id = ? AND device_id = ?
               AND ? < stream_id AND stream_id <= ?
               ORDER BY stream_id ASC
               LIMIT ?";
    let rows = conn
        .query_all_raw(stmt(
            conn,
            sql,
            vec![
                user_id.as_str().into(),
                device_id.as_str().into(),
                from_stream_id.into(),
                to_stream_id.into(),
                i64::try_from(limit).unwrap_or(i64::MAX).into(),
            ],
        ))
        .await?;

    let mut messages = Vec::with_capacity(rows.len());
    let mut last_processed_stream_pos = to_stream_id;
    let hit_limit = rows.len() as u64 == limit && limit > 0;
    for (index, row) in rows.iter().enumerate() {
        let stream_id: i64 = row.try_get_by_index(0)?;
        let raw: String = row.try_get_by_index(1)?;
        messages.push(parse_message_json(&raw)?);
        if hit_limit && index + 1 == rows.len() {
            last_processed_stream_pos = stream_id;
        }
    }
    Ok((messages, last_processed_stream_pos))
}

/// Move messages for a replaced dehydrated device above the snapshot to the
/// new device id. Rows at or below the snapshot were already delivered/deleted.
pub async fn move_messages_for_device(
    txn: &DatabaseTransaction,
    user_id: &UserId,
    old_device: &DeviceId,
    new_device: &DeviceId,
    from_stream_id: i64,
) -> Result<u64, DbErr> {
    if old_device == new_device {
        return Ok(0);
    }
    txn.execute_raw(stmt(
        txn,
        "INSERT INTO device_inbox (user_id, device_id, stream_id, message_json, instance_name) \
         SELECT user_id, ?, stream_id, message_json, instance_name FROM device_inbox AS old \
         WHERE user_id = ? AND device_id = ? AND stream_id > ? \
           AND NOT EXISTS (SELECT 1 FROM device_inbox AS new \
                           WHERE new.user_id = old.user_id AND new.device_id = ? \
                             AND new.stream_id = old.stream_id)",
        vec![
            new_device.as_str().into(),
            user_id.as_str().into(),
            old_device.as_str().into(),
            from_stream_id.into(),
            new_device.as_str().into(),
        ],
    ))
    .await?;
    let result = txn
        .execute_raw(stmt(
            txn,
            "DELETE FROM device_inbox WHERE user_id = ? AND device_id = ? AND stream_id > ?",
            vec![
                user_id.as_str().into(),
                old_device.as_str().into(),
                from_stream_id.into(),
            ],
        ))
        .await?;
    Ok(result.rows_affected())
}

/// Delete acked to-device rows for (user, device) with stream_id <=
/// `up_to_stream_id` (Synapse `delete_messages_for_device`, batched through
/// [`delete_messages_for_device_between`] with no process-local
/// `_last_device_delete_cache`). Returns the deleted rowcount.
pub async fn delete_messages_for_device(
    txn: &DatabaseTransaction,
    user_id: &UserId,
    device_id: &DeviceId,
    up_to_stream_id: i64,
) -> Result<u64, DbErr> {
    const BATCH: u64 = 1000;
    let mut from_stream_id = 0i64;
    let mut count = 0u64;
    loop {
        let (next, deleted) = delete_messages_for_device_between(
            txn,
            user_id,
            device_id,
            from_stream_id,
            up_to_stream_id,
            BATCH,
        )
        .await?;
        count += deleted;
        match next {
            Some(max_stream_id) => from_stream_id = max_stream_id,
            None => break,
        }
    }
    Ok(count)
}

/// Batch-delete to-device rows in `(from_stream_id, to_stream_id]`. Used when
/// a device is deleted (deleteDevice/deleteDevices). Returns
/// `(highest stream_id deleted, count)`; `(Some(max), count)` when the batch
/// limit was hit and the range is not exhausted, `(None, count)` otherwise —
/// Synapse `delete_messages_for_device_between` exactly.
pub async fn delete_messages_for_device_between(
    txn: &DatabaseTransaction,
    user_id: &UserId,
    device_id: &DeviceId,
    from_stream_id: i64,
    to_stream_id: i64,
    limit: u64,
) -> Result<(Option<i64>, u64), DbErr> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let row = txn
        .query_one_raw(stmt(
            txn,
            "SELECT MAX(stream_id) FROM (
                 SELECT stream_id FROM device_inbox
                 WHERE user_id = ? AND device_id = ?
                   AND ? < stream_id AND stream_id <= ?
                 ORDER BY stream_id
                 LIMIT ?
             ) AS d",
            vec![
                user_id.as_str().into(),
                device_id.as_str().into(),
                from_stream_id.into(),
                to_stream_id.into(),
                limit.into(),
            ],
        ))
        .await?;
    let max_stream_id: Option<i64> = match row {
        Some(row) => row.try_get_by_index(0)?,
        None => None,
    };
    let Some(max_stream_id) = max_stream_id else {
        return Ok((None, 0));
    };

    let res = txn
        .execute_raw(stmt(
            txn,
            "DELETE FROM device_inbox
             WHERE user_id = ? AND device_id = ?
               AND ? < stream_id AND stream_id <= ?",
            vec![
                user_id.as_str().into(),
                device_id.as_str().into(),
                from_stream_id.into(),
                max_stream_id.into(),
            ],
        ))
        .await?;
    let num_deleted = res.rows_affected();
    if num_deleted as i64 == limit {
        return Ok((Some(max_stream_id), num_deleted));
    }
    Ok((None, num_deleted))
}

/// Return the subset of `device_ids` for `user_id` that have rows in
/// `device_inbox`, in the input order. Used by device deletion to skip
/// scheduling empty deletes. Mirrors Synapse `get_devices_with_messages`.
pub async fn get_devices_with_messages(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_ids: &[OwnedDeviceId],
) -> Result<Vec<OwnedDeviceId>, DbErr> {
    if device_ids.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<String> = device_ids.iter().map(|d| d.to_string()).collect();
    let with_rows: std::collections::HashSet<String> = device_inbox::Entity::find()
        .filter(device_inbox::Column::UserId.eq(user_id.as_str()))
        .filter(device_inbox::Column::DeviceId.is_in(names))
        .all(conn)
        .await?
        .into_iter()
        .map(|m| m.device_id)
        .collect();
    Ok(device_ids
        .iter()
        .filter(|d| with_rows.contains(d.as_str()))
        .cloned()
        .collect())
}

/// Current to_device stream token — the `to_device` watermark of
/// `stream_sequences` (the durable equivalent of Synapse's
/// `device_max_stream_id` / MultiWriterIdGenerator position). Feeds
/// `StreamToken.to_device_key` for /sync `next_batch`. 0 when nothing has
/// ever been allocated.
pub async fn get_to_device_stream_token(conn: &impl ConnectionTrait) -> Result<i64, DbErr> {
    stream_id_alloc::get_max_allocated(conn, TO_DEVICE_STREAM).await
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage against SQLite in-memory running the real
    //! 0300_devices + 0700_streams + 1000_to_device DDL: wildcard expansion,
    //! hidden/unknown-device drops, batch ids, limit semantics, and the
    //! delete range machine.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};
    use std::collections::BTreeMap;

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../migrations/0300_devices.sql"),
            include_str!("../migrations/0700_streams.sql"),
            include_str!("../migrations/1900_membership_projection.sql"),
            include_str!("../migrations/1000_to_device.sql"),
        ] {
            let body: String = file
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            for chunk in body.split(';') {
                let chunk = chunk.trim();
                if chunk.is_empty() {
                    continue;
                }
                db.execute_unprepared(chunk).await.expect("migration");
            }
        }
        db
    }

    async fn add_device(db: &DatabaseConnection, user: &str, device: &str, hidden: bool) {
        devices::Entity::insert(devices::ActiveModel {
            user_id: Set(user.to_owned()),
            device_id: Set(device.to_owned()),
            display_name: Set(None),
            last_seen: Set(None),
            ip: Set(None),
            user_agent: Set(None),
            hidden: Set(hidden),
        })
        .exec(db)
        .await
        .expect("insert device");
    }

    fn msg(ty: &str, sender: &str) -> JsonDict {
        let mut m = JsonDict::new();
        m.insert("type".into(), ty.into());
        m.insert("sender".into(), sender.into());
        m.insert("content".into(), serde_json::json!({"body": "hi"}));
        m
    }

    fn one_device_map(device: &str, m: JsonDict) -> BTreeMap<OwnedDeviceId, JsonDict> {
        let mut inner = BTreeMap::new();
        inner.insert(OwnedDeviceId::from(device), m);
        inner
    }

    #[tokio::test]
    async fn round_trip_add_get_delete() {
        let db = test_db().await;
        add_device(&db, "@a:hs", "D1", false).await;

        let mut by_user = BTreeMap::new();
        by_user.insert(
            "@a:hs".try_into().unwrap(),
            one_device_map("D1", msg("m.room_key", "@a:hs")),
        );

        let txn = db.begin().await.unwrap();
        let sid = add_local_messages_from_client_to_device_inbox(&txn, &by_user, "writer-1")
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(sid, 1, "first allocation from the to_device sequence");
        assert_eq!(get_to_device_stream_token(&db).await.unwrap(), 1);

        let (msgs, last) =
            get_messages_for_device(&db, "@a:hs".try_into().unwrap(), "D1".into(), 0, sid, 100)
                .await
                .unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["type"], "m.room_key");
        assert_eq!(last, sid, "limit not hit: last_processed is to_stream_id");

        let txn = db.begin().await.unwrap();
        let deleted =
            delete_messages_for_device(&txn, "@a:hs".try_into().unwrap(), "D1".into(), sid)
                .await
                .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(deleted, 1);

        let (msgs, _) =
            get_messages_for_device(&db, "@a:hs".try_into().unwrap(), "D1".into(), 0, sid, 100)
                .await
                .unwrap();
        assert!(msgs.is_empty());
    }

    #[tokio::test]
    async fn wildcard_expands_and_skips_hidden_and_unknown() {
        let db = test_db().await;
        add_device(&db, "@a:hs", "D1", false).await;
        add_device(&db, "@a:hs", "D2", false).await;
        add_device(&db, "@a:hs", "SECRET", true).await;
        // Explicit-target recipient set (a different user so the two maps
        // stay independent): REAL exists, SECRET2 is hidden, NOPE is unknown.
        add_device(&db, "@b:hs", "REAL", false).await;
        add_device(&db, "@b:hs", "SECRET2", true).await;

        let mut by_user = BTreeMap::new();
        by_user.insert(
            "@a:hs".try_into().unwrap(),
            one_device_map("*", msg("m.direct_to_device", "@a:hs")),
        );
        // Unknown + hidden explicit targets are dropped.
        let mut explicit = BTreeMap::new();
        explicit.insert(
            OwnedDeviceId::from("NOPE"),
            msg("m.direct_to_device", "@b:hs"),
        );
        explicit.insert(
            OwnedDeviceId::from("SECRET2"),
            msg("m.direct_to_device", "@b:hs"),
        );
        explicit.insert(
            OwnedDeviceId::from("REAL"),
            msg("m.direct_to_device", "@b:hs"),
        );
        by_user.insert("@b:hs".try_into().unwrap(), explicit);

        let txn = db.begin().await.unwrap();
        let sid = add_local_messages_from_client_to_device_inbox(&txn, &by_user, "w")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        // Wildcard reached D1 and D2 with ONE shared stream id, not SECRET.
        for d in ["D1", "D2"] {
            let (msgs, _) =
                get_messages_for_device(&db, "@a:hs".try_into().unwrap(), d.into(), 0, sid, 10)
                    .await
                    .unwrap();
            assert_eq!(msgs.len(), 1, "wildcard must reach {d}");
        }
        let (msgs, _) = get_messages_for_device(
            &db,
            "@a:hs".try_into().unwrap(),
            "SECRET".into(),
            0,
            sid,
            10,
        )
        .await
        .unwrap();
        assert!(msgs.is_empty(), "hidden devices never receive to-device");

        // Explicit targets: only the real non-hidden REAL survives.
        let (msgs, _) =
            get_messages_for_device(&db, "@b:hs".try_into().unwrap(), "REAL".into(), 0, sid, 10)
                .await
                .unwrap();
        assert_eq!(msgs.len(), 1);
    }

    #[tokio::test]
    async fn limit_sets_last_processed_and_between_batches() {
        let db = test_db().await;
        add_device(&db, "@a:hs", "D1", false).await;

        let mut by_user = BTreeMap::new();
        for i in 0..3 {
            let mut m = msg("m.room_key", "@a:hs");
            m.insert("content".into(), serde_json::json!({"n": i}));
            by_user.insert("@a:hs".try_into().unwrap(), one_device_map("D1", m));
            let txn = db.begin().await.unwrap();
            add_local_messages_from_client_to_device_inbox(&txn, &by_user, "w")
                .await
                .unwrap();
            txn.commit().await.unwrap();
        }
        assert_eq!(get_to_device_stream_token(&db).await.unwrap(), 3);

        let (msgs, last) =
            get_messages_for_device(&db, "@a:hs".try_into().unwrap(), "D1".into(), 0, 3, 2)
                .await
                .unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(last, 2, "limit hit: last_processed is the last row's id");

        let (msgs, last) =
            get_messages_for_device(&db, "@a:hs".try_into().unwrap(), "D1".into(), last, 3, 2)
                .await
                .unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(last, 3);

        // delete_between returns Some(max) exactly when the limit is hit.
        let txn = db.begin().await.unwrap();
        let (max, n) = delete_messages_for_device_between(
            &txn,
            "@a:hs".try_into().unwrap(),
            "D1".into(),
            0,
            3,
            2,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        assert_eq!((max, n), (Some(2), 2));

        let txn = db.begin().await.unwrap();
        let (max, n) = delete_messages_for_device_between(
            &txn,
            "@a:hs".try_into().unwrap(),
            "D1".into(),
            2,
            3,
            2,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        assert_eq!((max, n), (None, 1), "range exhausted");
    }

    #[tokio::test]
    async fn get_devices_with_messages_preserves_input_order() {
        let db = test_db().await;
        add_device(&db, "@a:hs", "D1", false).await;
        add_device(&db, "@a:hs", "D2", false).await;

        let mut by_user = BTreeMap::new();
        by_user.insert(
            "@a:hs".try_into().unwrap(),
            one_device_map("D2", msg("m.x", "@a:hs")),
        );
        let txn = db.begin().await.unwrap();
        add_local_messages_from_client_to_device_inbox(&txn, &by_user, "w")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let got = get_devices_with_messages(
            &db,
            "@a:hs".try_into().unwrap(),
            &[
                OwnedDeviceId::from("D1"),
                OwnedDeviceId::from("D2"),
                OwnedDeviceId::from("D3"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(got, vec![OwnedDeviceId::from("D2")]);
    }
}
