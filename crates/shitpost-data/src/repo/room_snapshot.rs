//! Room export/import. PostgreSQL uses `to_jsonb` / `jsonb_populate_record`
//! so a copy does not need per-column glue; the reference backend is
//! PostgreSQL and the move admin is a cluster operation.

use std::collections::{BTreeSet, HashMap, HashSet};

use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, DbErr, IsolationLevel,
    TransactionTrait,
};
use serde_json::{Map, Value, json};

use crate::repo::events::{EVENTS_BACKFILL_STREAM_SEQ, EVENTS_STREAM_SEQ};
use crate::repo::state::STATE_GROUP_SEQ;
use crate::repo::streams::allocate_ids;

use crate::repo::sql_stmt;

/// Table order matters: parents before children, outbox last.
pub const TABLES: &[(&str, &str)] = &[
    ("rooms", "room_id = ?"),
    ("room_aliases", "room_id = ?"),
    ("blocked_rooms", "room_id = ?"),
    ("appservice_room_list", "room_id = ?"),
    ("room_memberships", "room_id = ?"),
    ("room_stats_current", "room_id = ?"),
    ("room_stats_state", "room_id = ?"),
    ("room_stats_earliest_token", "room_id = ?"),
    ("room_depth", "room_id = ?"),
    ("room_retention", "room_id = ?"),
    ("delayed_events", "room_id = ?"),
    ("device_lists_changes_in_room", "room_id = ?"),
    ("partial_state_rooms", "room_id = ?"),
    ("partial_state_rooms_servers", "room_id = ?"),
    ("partial_state_events", "room_id = ?"),
    ("un_partial_stated_room_stream", "room_id = ?"),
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
    ("stream_ordering_to_exterm", "room_id = ?"),
    ("event_push_actions", "room_id = ?"),
    ("event_push_summary", "room_id = ?"),
    ("event_reports", "room_id = ?"),
    ("room_reports", "room_id = ?"),
    ("sticky_events", "room_id = ?"),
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
    ("event_auth_chain_to_calculate", "room_id = ?"),
    (
        "event_auth_chains",
        "event_id IN (SELECT event_id FROM events WHERE room_id = ?)",
    ),
    (
        "event_auth_chain_links",
        "EXISTS (SELECT 1 FROM event_auth_chains c \
         WHERE c.chain_id IN (origin_chain_id, target_chain_id) \
         AND c.event_id IN (SELECT event_id FROM events WHERE room_id = ?))",
    ),
    ("event_edges", "room_id = ?"),
    ("event_forward_extremities", "room_id = ?"),
    ("event_backward_extremities", "room_id = ?"),
    ("event_prev_state", "room_id = ?"),
    ("room_state_extremities", "room_id = ?"),
    ("current_state_events", "room_id = ?"),
    ("current_state_delta_stream", "room_id = ?"),
    ("local_current_membership", "room_id = ?"),
    ("event_labels", "room_id = ?"),
    (
        "event_relations",
        "event_id IN (SELECT event_id FROM events WHERE room_id = ?)",
    ),
    ("threads", "room_id = ?"),
    ("thread_subscriptions", "room_id = ?"),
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
        let order = match *table {
            "events" => " ORDER BY stream_ordering",
            "current_state_delta_stream" => " ORDER BY stream_id",
            _ => "",
        };
        let sql = format!("SELECT to_jsonb(t) FROM {table} t WHERE {filter}{order}");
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
            "events_stream_seq": max_stream.max(0),
            "state_group_id_seq": max_i64(db, "SELECT COALESCE(MAX(id), 0) FROM state_groups WHERE room_id = ?", room_id).await?,
            "membership_projection_id_seq": max_i64(db, "SELECT COALESCE(MAX(projection_position), 0) FROM membership_projection WHERE room_id = ?", room_id).await?,
        },
        "tables": tables,
    }))
}

fn delta_key(row: &Value) -> (String, String, Option<String>, Option<String>) {
    (
        row["type"].as_str().unwrap_or_default().to_owned(),
        row["state_key"].as_str().unwrap_or_default().to_owned(),
        row["event_id"].as_str().map(str::to_owned),
        row["prev_event_id"].as_str().map(str::to_owned),
    )
}

fn report_key(row: &Value) -> String {
    serde_json::to_string(&json!([
        row["room_id"],
        row["event_id"],
        row["user_id"],
        row["received_ts"],
        row["reason"],
        row["content"],
    ]))
    .unwrap_or_default()
}

async fn room_json_rows(
    db: &DatabaseTransaction,
    table: &str,
    room_id: &str,
) -> Result<Vec<Value>, DbErr> {
    let rows = db
        .query_all_raw(sql_stmt(
            DbBackend::Postgres,
            format!("SELECT to_jsonb(t) FROM {table} t WHERE room_id = ?"),
            [room_id.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| row.try_get_by_index(0))
        .collect()
}

async fn remap_ids(
    db: &DatabaseTransaction,
    room_id: &str,
    snapshot: &mut Value,
    merge: bool,
) -> Result<Option<i64>, DbErr> {
    let Some(tables) = snapshot["tables"].as_object_mut() else {
        return Ok(None);
    };
    let mut events = HashMap::new();
    if merge {
        let existing = db
            .query_all_raw(sql_stmt(
                DbBackend::Postgres,
                "SELECT event_id, stream_ordering FROM events WHERE room_id = ?",
                [room_id.into()],
            ))
            .await?;
        let mut target_by_id = HashMap::new();
        for row in existing {
            let event_id: String = row.try_get_by_index(0)?;
            let stream_ordering: Option<i64> = row.try_get_by_index(1)?;
            if let Some(stream_ordering) = stream_ordering {
                target_by_id.insert(event_id, stream_ordering);
            }
        }
        if let Some(rows) = tables.get("events").and_then(Value::as_array) {
            for row in rows {
                if let Some(old) = row["stream_ordering"].as_i64()
                    && let Some(new) = row["event_id"]
                        .as_str()
                        .and_then(|event_id| target_by_id.get(event_id))
                {
                    events.insert(old, *new);
                }
            }
        }

        let existing = room_json_rows(db, "current_state_delta_stream", room_id)
            .await?
            .into_iter()
            .map(|row| delta_key(&row))
            .collect::<HashSet<_>>();
        if let Some(rows) = tables
            .get_mut("current_state_delta_stream")
            .and_then(Value::as_array_mut)
        {
            rows.retain(|row| !existing.contains(&delta_key(row)));
        }
        for table in ["event_reports", "room_reports"] {
            let mut existing = HashMap::<String, usize>::new();
            for row in room_json_rows(db, table, room_id).await? {
                *existing.entry(report_key(&row)).or_default() += 1;
            }
            if let Some(rows) = tables.get_mut(table).and_then(Value::as_array_mut) {
                rows.retain(|row| {
                    let key = report_key(row);
                    match existing.get_mut(&key) {
                        Some(count) if *count > 0 => {
                            *count -= 1;
                            false
                        }
                        _ => true,
                    }
                });
            }
        }
    }
    let mut old_stream_ids = BTreeSet::new();
    for (table, field) in [
        ("events", "stream_ordering"),
        ("current_state_delta_stream", "stream_id"),
        ("room_stats_current", "completed_delta_stream_id"),
        ("event_push_summary", "stream_ordering"),
    ] {
        if let Some(rows) = tables.get(table).and_then(Value::as_array) {
            for row in rows {
                if let Some(old) = row[field].as_i64()
                    && old != 0
                    && !events.contains_key(&old)
                {
                    old_stream_ids.insert(old);
                }
            }
        }
    }
    let (backfill, live): (BTreeSet<_>, BTreeSet<_>) = old_stream_ids
        .into_iter()
        .partition(|stream_ordering| *stream_ordering < 0);
    let live_ids = allocate_ids(db, EVENTS_STREAM_SEQ, live.len() as i64, true).await?;
    let backfill_ids =
        allocate_ids(db, EVENTS_BACKFILL_STREAM_SEQ, backfill.len() as i64, false).await?;
    // The backfill allocator hands out decreasing IDs. Walk source IDs newest
    // to oldest so their relative order survives the remap.
    events.extend(
        backfill
            .into_iter()
            .rev()
            .zip(backfill_ids)
            .chain(live.into_iter().zip(live_ids)),
    );
    if let Some(rows) = tables.get_mut("events").and_then(Value::as_array_mut) {
        for row in rows {
            if let Some(old) = row["stream_ordering"].as_i64()
                && let Some(new) = events.get(&old)
            {
                row["stream_ordering"] = json!(new);
            }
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
    for (table, sequence) in [
        ("event_reports", "event_reports_id_seq"),
        ("room_reports", "room_reports_id_seq"),
        ("thread_subscriptions", "thread_subscriptions_sequence"),
        (
            "un_partial_stated_room_stream",
            "un_partial_stated_room_stream_sequence",
        ),
    ] {
        let Some(rows) = tables.get_mut(table).and_then(Value::as_array_mut) else {
            continue;
        };
        let ids = allocate_ids(db, sequence, rows.len() as i64, true).await?;
        let field = match table {
            "event_reports" | "room_reports" => "id",
            _ => "stream_id",
        };
        for (row, id) in rows.iter_mut().zip(ids) {
            row[field] = json!(id);
        }
    }

    let mut old_device_ids = BTreeSet::new();
    for (table, field) in [
        ("device_lists_changes_in_room", "stream_id"),
        ("partial_state_rooms", "device_lists_stream_id"),
    ] {
        if let Some(rows) = tables.get(table).and_then(Value::as_array) {
            for row in rows {
                if let Some(old) = row[field].as_i64() {
                    old_device_ids.insert(old);
                }
            }
        }
    }
    let ids = allocate_ids(
        db,
        crate::repo::devices::DEVICE_LISTS_STREAM,
        old_device_ids.len() as i64,
        true,
    )
    .await?;
    let device_ids: HashMap<i64, i64> = old_device_ids.into_iter().zip(ids).collect();
    for (table, field) in [
        ("device_lists_changes_in_room", "stream_id"),
        ("partial_state_rooms", "device_lists_stream_id"),
    ] {
        if let Some(rows) = tables.get_mut(table).and_then(Value::as_array_mut) {
            for row in rows {
                if let Some(old) = row[field].as_i64()
                    && let Some(new) = device_ids.get(&old)
                {
                    row[field] = json!(new);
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
    for (table, field) in [
        ("event_search", "stream_ordering"),
        ("stream_ordering_to_exterm", "stream_ordering"),
        ("event_push_actions", "stream_ordering"),
        ("event_push_summary", "stream_ordering"),
        ("sticky_events", "stream_ordering"),
        ("current_state_delta_stream", "stream_id"),
        ("room_stats_current", "completed_delta_stream_id"),
        ("room_stats_earliest_token", "token"),
        ("current_state_events", "event_stream_ordering"),
        ("room_memberships", "event_stream_ordering"),
        ("threads", "stream_ordering"),
        ("thread_subscriptions", "unsubscribed_at_stream_ordering"),
        ("receipts_linearized", "event_stream_ordering"),
        ("local_current_membership", "event_stream_ordering"),
        ("membership_projection", "event_stream_ordering"),
        ("membership_projection", "stream_ordering"),
        ("membership_projection_stream", "event_stream_ordering"),
        ("membership_projection_stream", "stream_ordering"),
    ] {
        if let Some(rows) = tables.get_mut(table).and_then(Value::as_array_mut) {
            for row in rows {
                remap_event(row, field);
            }
        }
    }
    if let Some(rows) = tables
        .get_mut("event_push_summary")
        .and_then(Value::as_array_mut)
    {
        for row in rows {
            if let Some(old) = row["last_receipt_stream_ordering"].as_i64()
                && let Some(new) = events.get(&old)
            {
                row["last_receipt_stream_ordering"] = json!(new);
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
    let remapped_position = remap_ids(db, room_id, &mut snapshot, !replace).await?;
    let Some(tables) = snapshot["tables"].as_object() else {
        return Err(DbErr::Custom("snapshot has no tables".to_owned()));
    };
    for (table, _) in TABLES {
        let rows = tables
            .get(*table)
            .and_then(Value::as_array)
            .ok_or_else(|| DbErr::Custom(format!("snapshot missing table {table}")))?;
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
        } else if *table == "event_push_summary" {
            "INSERT INTO event_push_summary \
             SELECT * FROM jsonb_populate_record(NULL::event_push_summary, ?::jsonb) \
             ON CONFLICT (user_id, room_id, thread_id) DO UPDATE SET \
             notif_count = excluded.notif_count, stream_ordering = excluded.stream_ordering, \
             unread_count = excluded.unread_count, \
             last_receipt_stream_ordering = excluded.last_receipt_stream_ordering \
             WHERE ( \
                 COALESCE((SELECT received_ts FROM events \
                     WHERE stream_ordering = excluded.stream_ordering), 0), \
                 COALESCE((SELECT received_ts FROM events \
                     WHERE stream_ordering = excluded.last_receipt_stream_ordering), 0), \
                 excluded.stream_ordering, \
                 COALESCE(excluded.last_receipt_stream_ordering, 0) \
             ) >= ( \
                 COALESCE((SELECT received_ts FROM events \
                     WHERE stream_ordering = event_push_summary.stream_ordering), 0), \
                 COALESCE((SELECT received_ts FROM events \
                     WHERE stream_ordering = event_push_summary.last_receipt_stream_ordering), 0), \
                 event_push_summary.stream_ordering, \
                 COALESCE(event_push_summary.last_receipt_stream_ordering, 0) \
             )"
            .to_owned()
        } else if *table == "thread_subscriptions" {
            "INSERT INTO thread_subscriptions \
             SELECT * FROM jsonb_populate_record(NULL::thread_subscriptions, ?::jsonb) \
             ON CONFLICT (room_id, thread_id, user_id) DO UPDATE SET \
             stream_id = excluded.stream_id, subscribed = excluded.subscribed, \
             automatic = excluded.automatic, automatic_cause = excluded.automatic_cause, \
             unsubscribed_at_stream_ordering = excluded.unsubscribed_at_stream_ordering, \
             unsubscribed_at_topological_ordering = excluded.unsubscribed_at_topological_ordering, \
             updated_ts = excluded.updated_ts \
             WHERE (excluded.updated_ts, excluded.stream_id) >= \
                 (thread_subscriptions.updated_ts, thread_subscriptions.stream_id)"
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
    db.execute_raw(sql_stmt(
        DbBackend::Postgres,
        "UPDATE delayed_events SET region = ? WHERE room_id = ?",
        vec![target.into(), room_id.into()],
    ))
    .await?;
    for (stream, table, field) in [
        (
            "device_lists_stream",
            "device_lists_changes_in_room",
            "stream_id",
        ),
        (
            "device_lists_stream",
            "partial_state_rooms",
            "device_lists_stream_id",
        ),
        (
            "un_partial_stated_room_stream",
            "un_partial_stated_room_stream",
            "stream_id",
        ),
    ] {
        let position = tables
            .get(table)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|row| row[field].as_i64())
            .max();
        if let Some(position) = position {
            db.execute_raw(sql_stmt(
                DbBackend::Postgres,
                "INSERT INTO stream_positions (stream_name, instance_name, stream_id) \
                 VALUES (?, 'master', ?) \
                 ON CONFLICT (stream_name, instance_name) DO UPDATE \
                 SET stream_id = GREATEST(stream_positions.stream_id, EXCLUDED.stream_id)",
                vec![stream.into(), position.into()],
            ))
            .await?;
        }
    }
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

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectOptions, Database};
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn remap_preserves_stream_order_and_sequence_domains() {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        db.execute_unprepared(
            "CREATE TABLE stream_sequences (stream_name TEXT PRIMARY KEY, last_id BIGINT NOT NULL)",
        )
        .await
        .unwrap();
        for (name, last) in [
            ("events_stream_seq", 100),
            ("events_backfill_stream_seq", 0),
            ("receipts", 50),
            ("thread_subscriptions_sequence", 5),
            ("event_reports_id_seq", 10),
            ("device_lists_stream", 7),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO stream_sequences (stream_name, last_id) VALUES ('{name}', {last})"
            ))
            .await
            .unwrap();
        }
        let txn = db.begin().await.unwrap();
        let mut snapshot = json!({"tables": {
            "events": [
                {"event_id": "$b", "stream_ordering": 20},
                {"event_id": "$a", "stream_ordering": 10},
                {"event_id": "$old", "stream_ordering": -10},
                {"event_id": "$older", "stream_ordering": -20}
            ],
            "current_state_delta_stream": [{"stream_id": 15}],
            "room_stats_current": [{"completed_delta_stream_id": 15}],
            "device_lists_changes_in_room": [{"stream_id": 40}],
            "partial_state_rooms": [{"device_lists_stream_id": 41}],
            "event_search": [{"stream_ordering": 10}],
            "event_push_summary": [{
                "stream_ordering": 20,
                "last_receipt_stream_ordering": 10
            }],
            "receipts_linearized": [{"stream_id": 7, "event_stream_ordering": 10}],
            "thread_subscriptions": [{
                "stream_id": 4,
                "unsubscribed_at_stream_ordering": 20
            }],
            "event_reports": [{"id": 3}]
        }});

        remap_ids(&txn, "!room:test", &mut snapshot, false)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let tables = snapshot["tables"].as_object().unwrap();
        assert_eq!(tables["events"][0]["stream_ordering"], 103);
        assert_eq!(tables["events"][1]["stream_ordering"], 101);
        assert_eq!(tables["events"][2]["stream_ordering"], -1);
        assert_eq!(tables["events"][3]["stream_ordering"], -2);
        assert_eq!(tables["current_state_delta_stream"][0]["stream_id"], 102);
        assert_eq!(
            tables["room_stats_current"][0]["completed_delta_stream_id"],
            102
        );
        assert_eq!(tables["device_lists_changes_in_room"][0]["stream_id"], 8);
        assert_eq!(
            tables["partial_state_rooms"][0]["device_lists_stream_id"],
            9
        );
        assert_eq!(tables["event_search"][0]["stream_ordering"], 101);
        assert_eq!(tables["event_push_summary"][0]["stream_ordering"], 103);
        assert_eq!(
            tables["event_push_summary"][0]["last_receipt_stream_ordering"],
            101
        );
        assert_eq!(tables["receipts_linearized"][0]["stream_id"], 51);
        assert_eq!(
            tables["receipts_linearized"][0]["event_stream_ordering"],
            101
        );
        assert_eq!(tables["thread_subscriptions"][0]["stream_id"], 6);
        assert_eq!(
            tables["thread_subscriptions"][0]["unsubscribed_at_stream_ordering"],
            103
        );
        assert_eq!(tables["event_reports"][0]["id"], 11);
    }
}
