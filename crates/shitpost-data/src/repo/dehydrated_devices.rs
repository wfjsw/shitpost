//! Repository free functions for `dehydrated_devices` (MSC3814).
//!
//! The dehydrated device is an ordinary device: its row is in `devices`, its
//! keys in the `e2e_*` tables, and its to-device traffic in `device_inbox`.
//! This module owns the one-table record of which device is dehydrated, plus
//! the read-only, non-destructive to-device paging the rehydration endpoint
//! needs. Callers compose the cross-domain deletes in one transaction.

use crate::entity::dehydrated_devices;
use crate::repo::sql_stmt;
use ruma::{DeviceId, UserId};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set, Statement,
    sea_query::OnConflict,
};
use shitpost_core::types::JsonDict;

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    sql_stmt(db.get_database_backend(), sql, values)
}

fn parse_message_json(raw: &str) -> Result<JsonDict, DbErr> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| DbErr::Custom(format!("device_inbox.message_json is not JSON: {e}")))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| DbErr::Custom("device_inbox.message_json is not a JSON object".to_owned()))
}

/// The user's dehydrated device row, if any.
pub async fn get_dehydrated_device(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<Option<dehydrated_devices::Model>, DbErr> {
    dehydrated_devices::Entity::find()
        .filter(dehydrated_devices::Column::UserId.eq(user_id.as_str()))
        .one(conn)
        .await
}

/// Store (or replace) the user's dehydrated device row. One per user: the
/// insert conflicts on `user_id` and rewrites the whole row, which is the PUT
/// replacement contract.
pub async fn store_dehydrated_device(
    txn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
    device_data: &str,
    created_ts: i64,
) -> Result<(), DbErr> {
    dehydrated_devices::Entity::insert(dehydrated_devices::ActiveModel {
        user_id: Set(user_id.as_str().to_owned()),
        device_id: Set(device_id.as_str().to_owned()),
        device_data: Set(device_data.to_owned()),
        created_ts: Set(created_ts),
    })
    .on_conflict(
        OnConflict::column(dehydrated_devices::Column::UserId)
            .update_columns([
                dehydrated_devices::Column::DeviceId,
                dehydrated_devices::Column::DeviceData,
                dehydrated_devices::Column::CreatedTs,
            ])
            .to_owned(),
    )
    .exec(txn)
    .await?;
    Ok(())
}

/// Delete the user's dehydrated device row, returning the device id if one was
/// present. The caller still owns the device/keys/to-device cascade.
pub async fn delete_dehydrated_device(
    txn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<Option<String>, DbErr> {
    let Some(row) = get_dehydrated_device(txn, user_id).await? else {
        return Ok(None);
    };
    dehydrated_devices::Entity::delete_many()
        .filter(dehydrated_devices::Column::UserId.eq(user_id.as_str()))
        .exec(txn)
        .await?;
    Ok(Some(row.device_id))
}

/// Delete a dehydrated-device row when its device is deleted through the
/// ordinary device-deletion cascade. A no-op for non-dehydrated devices.
pub async fn delete_dehydrated_device_by_device_id(
    conn: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
) -> Result<(), DbErr> {
    dehydrated_devices::Entity::delete_many()
        .filter(dehydrated_devices::Column::UserId.eq(user_id))
        .filter(dehydrated_devices::Column::DeviceId.eq(device_id))
        .exec(conn)
        .await?;
    Ok(())
}

/// Read to-device messages addressed to the dehydrated device in
/// `(from_stream_id, to_stream_id]`, oldest first, without deleting them.
///
/// Fetches one row beyond `limit` so the caller can tell whether a further
/// batch exists; returns `(rows, has_more)` where each row is
/// `(stream_id, message)`. The MSC requires the previous batches to survive a
/// rehydration attempt, so this is a pure read.
pub async fn get_events(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
    from_stream_id: i64,
    to_stream_id: i64,
    limit: u64,
) -> Result<(Vec<(i64, JsonDict)>, bool), DbErr> {
    let sql = "SELECT stream_id, message_json FROM device_inbox
               WHERE user_id = ? AND device_id = ?
               AND ? < stream_id AND stream_id <= ?
               ORDER BY stream_id ASC
               LIMIT ?";
    let fetch = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
    let rows = conn
        .query_all_raw(stmt(
            conn,
            sql,
            vec![
                user_id.as_str().into(),
                device_id.as_str().into(),
                from_stream_id.into(),
                to_stream_id.into(),
                fetch.into(),
            ],
        ))
        .await?;

    let has_more = rows.len() as u64 > limit;
    let mut events = Vec::with_capacity(rows.len().min(limit as usize));
    for row in rows.iter().take(limit as usize) {
        let stream_id: i64 = row.try_get_by_index(0)?;
        let raw: String = row.try_get_by_index(1)?;
        events.push((stream_id, parse_message_json(&raw)?));
    }
    Ok((events, has_more))
}
