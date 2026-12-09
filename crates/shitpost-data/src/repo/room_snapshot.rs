//! Room export/import. PostgreSQL uses `to_jsonb` / `jsonb_populate_record`
//! so a copy does not need per-column glue; the reference backend is
//! PostgreSQL and the move admin is a cluster operation.

use std::collections::HashMap;

use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, DbErr, IsolationLevel,
    TransactionTrait,
};
use serde_json::{Map, Value, json};

use crate::repo::events::EVENTS_STREAM_SEQ;
use crate::repo::state::STATE_GROUP_SEQ;
use crate::repo::streams::allocate_ids;

use crate::repo::sql_stmt;

/// Table order matters: parents before children, outbox last.
pub const TABLES: &[(&str, &str)] = &[
    ("rooms", "room_id = ?"),
    ("room_aliases", "room_id = ?"),
    ("blocked_rooms", "room_id = ?"),
    ("room_memberships", "room_id = ?"),
    ("room_stats_current", "room_id = ?"),
    ("room_stats_state", "room_id = ?"),
    ("room_stats_earliest_token", "room_id = ?"),
    ("room_depth", "room_id = ?"),
    ("room_retention", "room_id = ?"),
    ("state_groups", "room_id = ?"),
    (
        "state_groups_state",
        "state_group IN (SELECT id FROM state_groups WHERE room_id = ?)",
    ),
    (
        "state_group_edges",
        "state_group IN (SELECT id FROM state_groups WHERE room_id = ?)",
    ),
    ("events", "room_id = ?"),
    ("event_json", "room_id = ?"),
    ("event_txn_id_device_id", "room_id = ?"),
    (
        "redactions",
        "event_id IN (SELECT event_id FROM events WHERE room_id = ?)",
    ),
    ("event_search", "room_id = ?"),
    ("receipts_linearized", "room_id = ?"),
    ("receipts_graph", "room_id = ?"),
    ("room_account_data", "room_id = ?"),
    ("room_tags", "room_id = ?"),
    ("room_tags_revisions", "room_id = ?"),
    (
        "event_to_state_groups",
        "event_id IN (SELECT event_id FROM events WHERE room_id = ?)",
    ),
    ("event_auth", "room_id = ?"),
    (
        "event_auth_chains",
        "event_id IN (SELECT event_id FROM events WHERE room_id = ?)",
    ),
    (
        "event_auth_chain_links",
        "origin_chain_id IN (SELECT chain_id FROM event_auth_chains \
         WHERE event_id IN (SELECT event_id FROM events WHERE room_id = ?))",
    ),
    ("event_edges", "room_id = ?"),
    ("event_forward_extremities", "room_id = ?"),
    ("current_state_events", "room_id = ?"),
    ("local_current_membership", "room_id = ?"),
    ("event_labels", "room_id = ?"),
    (
        "event_relations",
        "event_id IN (SELECT event_id FROM events WHERE room_id = ?)",
    ),
    ("threads", "room_id = ?"),
    ("membership_projection", "room_id = ?"),
    ("membership_projection_stream", "room_id = ?"),
    ("federation_outbox", "room_id = ?"),
];

async fn max_i64(db: &impl ConnectionTrait, sql: &str, room: &str) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(sql_stmt(db.get_database_backend(), sql, [room.into()]))
        .await?;
    Ok(row
        .map(|row| row.try_get_by_index::<i64>(0))
        .transpose()?
        .unwrap_or(0))
}

pub async fn max_stream(db: &impl ConnectionTrait, room_id: &str) -> Result<i64, DbErr> {
    max_i64(
        db,
        "SELECT COALESCE(MAX(stream_ordering), 0) FROM events WHERE room_id = ?",
        room_id,
    )
    .await
}

pub async fn dump(db: &DatabaseConnection, room_id: &str) -> Result<Value, DbErr> {
    if db.get_database_backend() != DbBackend::Postgres {
        return Err(DbErr::Custom(
            "room export currently requires PostgreSQL".to_owned(),
        ));
    }
    // One repeatable-read transaction for every table and watermark, so a
    // concurrent writer cannot land between the rows and the sequences.
    let txn = db
        .begin_with_config(Some(IsolationLevel::RepeatableRead), None)
        .await?;
    let result = dump_txn(&txn, room_id).await;
    match result {
        Ok(snapshot) => {
            txn.commit().await?;
            Ok(snapshot)
        }
        Err(error) => {
            let _ = txn.rollback().await;
            Err(error)
        }
    }
}

async fn dump_txn(db: &DatabaseTransaction, room_id: &str) -> Result<Value, DbErr> {
    let mut tables = Map::new();
    for (table, filter) in TABLES {
        let sql = format!("SELECT to_jsonb(t) FROM {table} t WHERE {filter}");
        let rows = db
            .query_all_raw(sql_stmt(DbBackend::Postgres, &sql, [room_id.into()]))
            .await?;
        let mut values = Vec::with_capacity(rows.len());
        for row in rows {
            values.push(row.try_get_by_index::<Value>(0)?);
        }
        tables.insert((*table).to_owned(), Value::Array(values));
    }
    let state = db
        .query_all_raw(sql_stmt(
            DbBackend::Postgres,
            "SELECT event_id FROM current_state_events WHERE room_id = ? ORDER BY event_id",
            [room_id.into()],
        ))
        .await?;
    let state_ids = state
        .into_iter()
        .map(|row| row.try_get_by_index::<String>(0).map(Value::String))
        .collect::<Result<Vec<_>, _>>()?;
    let max_stream = max_i64(
        db,
        "SELECT COALESCE(MAX(stream_ordering), 0) FROM events WHERE room_id = ?",
        room_id,
    )
    .await?;
    Ok(json!({
        "room_id": room_id,
        "state_ids": state_ids,
        "max_stream": max_stream,
        "sequences": {
            "events_stream_seq": max_stream,
            "state_group_id_seq": max_i64(db, "SELECT COALESCE(MAX(id), 0) FROM state_groups WHERE room_id = ?", room_id).await?,
            "membership_projection_id_seq": max_i64(db, "SELECT COALESCE(MAX(projection_position), 0) FROM membership_projection WHERE room_id = ?", room_id).await?,
        },
        "tables": tables,
    }))
}

async fn remap_ids(db: &DatabaseTransaction, snapshot: &mut Value) -> Result<Option<i64>, DbErr> {
    let Some(tables) = snapshot["tables"].as_object_mut() else {
        return Ok(None);
    };
    let mut events = HashMap::new();
    if let Some(rows) = tables.get_mut("events").and_then(Value::as_array_mut) {
        let ids = allocate_ids(db, EVENTS_STREAM_SEQ, rows.len() as i64, true).await?;
        for (row, id) in rows.iter_mut().zip(ids) {
            if let Some(old) = row["stream_ordering"].as_i64() {
                events.insert(old, id);
            }
            row["stream_ordering"] = json!(id);
        }
    }
    let mut groups = HashMap::new();
    if let Some(rows) = tables.get_mut("state_groups").and_then(Value::as_array_mut) {
        let ids = allocate_ids(db, STATE_GROUP_SEQ, rows.len() as i64, true).await?;
        for (row, id) in rows.iter_mut().zip(ids) {
            if let Some(old) = row["id"].as_i64() {
                groups.insert(old, id);
            }
            row["id"] = json!(id);
        }
    }
    let mut chains = HashMap::new();
    let chain_count = tables
        .get("event_auth_chains")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if chain_count > 0 {
        let row = db
            .query_one_raw(sql_stmt(
                DbBackend::Postgres,
                "SELECT COALESCE(MAX(chain_id), 0) FROM event_auth_chains",
                Vec::new(),
            ))
            .await?;
        let max = row
            .map(|row| row.try_get_by_index::<i64>(0))
            .transpose()?
            .unwrap_or(0);
        let ids = (max + 1..).take(chain_count).collect::<Vec<_>>();
        if let Some(rows) = tables
            .get_mut("event_auth_chains")
            .and_then(Value::as_array_mut)
        {
            for (row, id) in rows.iter_mut().zip(ids) {
                if let Some(old) = row["chain_id"].as_i64() {
                    chains.insert(old, id);
                }
                row["chain_id"] = json!(id);
            }
        }
    }
    let mut positions = HashMap::new();
    let mut old_positions = Vec::new();
    for table in ["membership_projection", "membership_projection_stream"] {
        if let Some(rows) = tables.get(table).and_then(Value::as_array) {
            let field = if table == "membership_projection" {
                "projection_position"
            } else {
                "position"
            };
            for row in rows {
                if let Some(old) = row[field].as_i64()
                    && !old_positions.contains(&old)
                {
                    old_positions.push(old);
                }
            }
        }
    }
    if !old_positions.is_empty() {
        let ids = allocate_ids(
            db,
            crate::repo::membership_projection::SEQUENCE,
            old_positions.len() as i64,
            true,
        )
        .await?;
        for (old, id) in old_positions.into_iter().zip(ids) {
            positions.insert(old, id);
        }
    }
    let mut receipts = HashMap::new();
    if let Some(rows) = tables
        .get_mut("receipts_linearized")
        .and_then(Value::as_array_mut)
    {
        let ids = allocate_ids(db, "receipts", rows.len() as i64, true).await?;
        for (row, id) in rows.iter_mut().zip(ids) {
            if let Some(old) = row["stream_id"].as_i64() {
                receipts.insert(old, id);
            }
            row["stream_id"] = json!(id);
        }
    }
    let mut account = HashMap::new();
    let mut account_count = 0;
    for table in ["room_account_data", "room_tags_revisions"] {
        account_count += tables
            .get(table)
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
    }
    if account_count > 0 {
        let ids = allocate_ids(db, "account_data", account_count as i64, true).await?;
        let mut ids = ids.into_iter();
        for table in ["room_account_data", "room_tags_revisions"] {
            if let Some(rows) = tables.get_mut(table).and_then(Value::as_array_mut) {
                for row in rows {
                    let Some(id) = ids.next() else { break };
                    if let Some(old) = row["stream_id"].as_i64() {
                        account.insert(old, id);
                    }
                    row["stream_id"] = json!(id);
                }
            }
        }
    }
    let remap_group = |value: &mut Value, field: &str| {
        if let Some(id) = value[field].as_i64()
            && let Some(new) = groups.get(&id)
        {
            value[field] = json!(new);
        }
    };
    for table in [
        "state_groups_state",
        "state_group_edges",
        "event_to_state_groups",
    ] {
        if let Some(rows) = tables.get_mut(table).and_then(Value::as_array_mut) {
            for row in rows {
                remap_group(row, "state_group");
                remap_group(row, "prev_state_group");
            }
        }
    }
    if let Some(rows) = tables
        .get_mut("event_auth_chain_links")
        .and_then(Value::as_array_mut)
    {
        for row in rows {
            if let Some(id) = row["origin_chain_id"].as_i64()
                && let Some(new) = chains.get(&id)
            {
                row["origin_chain_id"] = json!(new);
            }
            if let Some(id) = row["target_chain_id"].as_i64()
                && let Some(new) = chains.get(&id)
            {
                row["target_chain_id"] = json!(new);
            }
        }
    }
    let remap_event = |value: &mut Value, field: &str| {
        if let Some(id) = value[field].as_i64()
            && let Some(new) = events.get(&id)
        {
            value[field] = json!(new);
        }
    };
    for table in [
        "local_current_membership",
        "membership_projection",
        "membership_projection_stream",
    ] {
        if let Some(rows) = tables.get_mut(table).and_then(Value::as_array_mut) {
            for row in rows {
                remap_event(row, "event_stream_ordering");
                remap_event(row, "stream_ordering");
            }
        }
    }
    if let Some(rows) = tables
        .get_mut("membership_projection")
        .and_then(Value::as_array_mut)
    {
        for row in rows {
            if let Some(id) = row["projection_position"].as_i64()
                && let Some(new) = positions.get(&id)
            {
                row["projection_position"] = json!(new);
            }
        }
    }
    if let Some(rows) = tables
        .get_mut("membership_projection_stream")
        .and_then(Value::as_array_mut)
    {
        for row in rows {
            if let Some(id) = row["position"].as_i64()
                && let Some(new) = positions.get(&id)
            {
                row["position"] = json!(new);
            }
        }
    }
    Ok(positions.values().copied().max())
}

pub async fn restore(
    db: &DatabaseTransaction,
    room_id: &str,
    target: &str,
    snapshot: &Value,
) -> Result<(), DbErr> {
    restore_impl(db, room_id, target, snapshot, true).await
}

/// Merge a snapshot into the existing room instead of deleting it first.
/// Existing rows win (`ON CONFLICT DO NOTHING`), so target writes that landed
/// after the snapshot the gap was measured against survive.
pub async fn merge(
    db: &DatabaseTransaction,
    room_id: &str,
    target: &str,
    snapshot: &Value,
) -> Result<(), DbErr> {
    restore_impl(db, room_id, target, snapshot, false).await
}

async fn restore_impl(
    db: &DatabaseTransaction,
    room_id: &str,
    target: &str,
    snapshot: &Value,
    replace: bool,
) -> Result<(), DbErr> {
    if replace {
        delete_room(db, room_id).await?;
    }
    let mut snapshot = snapshot.clone();
    let remapped_position = remap_ids(db, &mut snapshot).await?;
    let Some(tables) = snapshot["tables"].as_object() else {
        return Err(DbErr::Custom("snapshot has no tables".to_owned()));
    };
    for (table, _) in TABLES {
        let Some(rows) = tables.get(*table).and_then(Value::as_array) else {
            continue;
        };
        let sql = if *table == "event_search" {
            // PostgreSQL generated columns reject every value supplied by
            // jsonb_populate_record, including NULL. List the base columns so
            // the restored `vector` is recomputed from the restored `value`.
            "INSERT INTO event_search \
             (event_id, room_id, sender, key, value, origin_server_ts, stream_ordering) \
             SELECT event_id, room_id, sender, key, value, origin_server_ts, stream_ordering \
             FROM jsonb_populate_record(NULL::event_search, ?::jsonb) \
             ON CONFLICT DO NOTHING"
                .to_owned()
        } else {
            format!(
                "INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table}, ?::jsonb) \
                 ON CONFLICT DO NOTHING"
            )
        };
        for row in rows {
            db.execute_raw(sql_stmt(
                DbBackend::Postgres,
                &sql,
                [
                    (serde_json::to_string(row).map_err(|error| DbErr::Json(error.to_string()))?)
                        .into(),
                ],
            ))
            .await?;
        }
    }
    db.execute_raw(sql_stmt(
        DbBackend::Postgres,
        "UPDATE federation_outbox SET region = ? WHERE room_id = ?",
        vec![target.into(), room_id.into()],
    ))
    .await?;
    let projection = remapped_position
        .or_else(|| snapshot["sequences"]["membership_projection_id_seq"].as_i64());
    if let Some(projection) = projection {
        db.execute_raw(sql_stmt(
            DbBackend::Postgres,
            "INSERT INTO stream_positions (stream_name, instance_name, stream_id)              VALUES ('projection', ?, ?)              ON CONFLICT (stream_name, instance_name) DO UPDATE              SET stream_id = GREATEST(stream_positions.stream_id, EXCLUDED.stream_id)",
            vec![format!("projection-{target}").into(), projection.into()],
        ))
        .await?;
    }
    if let Some(sequences) = snapshot["sequences"].as_object() {
        for (name, value) in sequences {
            let Some(value) = value.as_i64() else {
                continue;
            };
            db.execute_raw(sql_stmt(
                DbBackend::Postgres,
                "INSERT INTO stream_sequences (stream_name, last_id) VALUES (?, ?) \
                 ON CONFLICT (stream_name) DO UPDATE \
                 SET last_id = GREATEST(stream_sequences.last_id, EXCLUDED.last_id)",
                vec![name.clone().into(), value.into()],
            ))
            .await?;
        }
    }
    Ok(())
}

pub async fn delete_room(db: &DatabaseTransaction, room_id: &str) -> Result<(), DbErr> {
    for (table, filter) in TABLES.iter().rev() {
        let sql = format!("DELETE FROM {table} WHERE {filter}");
        db.execute_raw(sql_stmt(DbBackend::Postgres, &sql, [room_id.into()]))
            .await?;
    }
    Ok(())
}
