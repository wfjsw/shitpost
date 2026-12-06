//! Snapshot copy and queue replay for a user move.

use serde_json::{Value, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;
use shitpost_data::sea_orm::{ConnectionTrait, TransactionTrait};

use crate::Ctx;

const ID_GAP: i64 = 1_000_000;

#[derive(Clone, Copy)]
struct Table {
    name: &'static str,
    filter: Option<&'static str>,
    id: Option<&'static str>,
    refs: &'static [&'static str],
}

const fn t(name: &'static str, filter: Option<&'static str>) -> Table {
    Table {
        name,
        filter,
        id: None,
        refs: &[],
    }
}

const fn idt(name: &'static str, filter: Option<&'static str>, id: &'static str) -> Table {
    Table {
        name,
        filter,
        id: Some(id),
        refs: &[],
    }
}

const fn idrt(
    name: &'static str,
    filter: Option<&'static str>,
    id: &'static str,
    refs: &'static [&'static str],
) -> Table {
    Table {
        name,
        filter,
        id: Some(id),
        refs,
    }
}

const TABLES: &[Table] = &[
    t("users", Some("name")),
    t("account_validity", Some("user_id")),
    t("user_ips", Some("user_id")),
    t("profiles", Some("user_id")),
    idrt(
        "access_tokens",
        Some("user_id"),
        "id",
        &["refresh_token_id"],
    ),
    idrt("refresh_tokens", Some("user_id"), "id", &["next_token_id"]),
    t("devices", Some("user_id")),
    t("device_lists_stream", Some("user_id")),
    t("device_lists_changes_in_room", Some("user_id")),
    t("device_lists_remote_cache", Some("user_id")),
    t("device_lists_remote_extremeties", Some("user_id")),
    t("device_lists_remote_resync", Some("user_id")),
    t("e2e_device_keys_json", Some("user_id")),
    t("e2e_one_time_keys_json", Some("user_id")),
    t("e2e_fallback_keys_json", Some("user_id")),
    t("e2e_cross_signing_keys", Some("user_id")),
    t("e2e_cross_signing_signatures", Some("user_id")),
    t("e2e_room_keys", Some("user_id")),
    t("e2e_room_keys_versions", Some("user_id")),
    t("device_inbox", Some("user_id")),
    t("account_data", Some("user_id")),
    t("room_account_data", Some("user_id")),
    t("room_tags", Some("user_id")),
    t("room_tags_revisions", Some("user_id")),
    t("ignored_users", Some("ignorer_user_id")),
    t("presence_stream", Some("user_id")),
    idt("push_rules", Some("user_name"), "id"),
    idt("push_rules_enable", Some("user_name"), "id"),
    t("push_rules_stream", Some("user_id")),
    t("deleted_pushers", Some("user_id")),
    t("event_push_actions", Some("user_id")),
    t("event_push_summary", Some("user_id")),
    idt("pushers", Some("user_name"), "id"),
    idt("user_filters", Some("user_id"), "filter_id"),
    t("receipts_linearized", Some("user_id")),
    t("user_threepids", Some("user_id")),
    t("user_threepid_id_server", Some("user_id")),
    t("user_external_ids", Some("user_id")),
    t("user_idp_groups", Some("user_id")),
    t("idp_group_sync", Some("user_id")),
    t("local_media_repository", Some("user_id")),
    t("user_directory", Some("user_id")),
    t("user_directory_search", Some("user_id")),
    t("users_in_public_rooms", Some("user_id")),
    t("users_who_share_private_rooms", Some("user_id")),
    t("membership_projection", Some("user_id")),
    t("membership_projection_consumer", Some("user_id")),
    t("stream_positions", None),
];

fn table(name: &str) -> Option<&'static Table> {
    TABLES.iter().find(|table| table.name == name)
}

async fn max_id(ctx: &Ctx, table: &str, column: &str) -> Result<i64> {
    let row = ctx
        .database
        .query_one_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            format!("SELECT COALESCE(MAX(\"{column}\"), 0) FROM {table}"),
            vec![],
        ))
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::internal_error("max id query returned no row"))?;
    row.try_get_by_index(0).map_err(db)
}

async fn sync_auth_sequence(ctx: &Ctx, table: &str) -> Result<()> {
    let max = max_id(ctx, table, "id").await?;
    ctx.database
        .execute_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            "UPDATE auth_id_seq SET last_id = CASE WHEN last_id >= ? THEN last_id ELSE ? END \
             WHERE name = ?",
            vec![max.into(), max.into(), table.into()],
        ))
        .await
        .map_err(db)?;
    Ok(())
}

async fn reserve_auth_sequences(ctx: &Ctx, through: i64) -> Result<()> {
    ctx.database
        .execute_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            "UPDATE auth_id_seq SET last_id = CASE WHEN last_id >= ? THEN last_id ELSE ? END \
             WHERE name IN ('access_tokens', 'refresh_tokens')",
            vec![through.into(), through.into()],
        ))
        .await
        .map_err(db)?;
    Ok(())
}

async fn sync_stream_sequence(ctx: &Ctx, sequence: &str, max: i64) -> Result<()> {
    ctx.database
        .execute_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            "UPDATE stream_sequences \
             SET last_id = CASE WHEN last_id >= ? THEN last_id ELSE ? END \
             WHERE stream_name = ?",
            vec![max.into(), max.into(), sequence.into()],
        ))
        .await
        .map_err(db)?;
    Ok(())
}

async fn sync_stream_positions(ctx: &Ctx) -> Result<()> {
    ctx.database
        .execute_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            "UPDATE stream_sequences SET last_id = CASE \
                 WHEN last_id >= COALESCE((SELECT MAX(sp.stream_id) FROM stream_positions sp \
                     WHERE sp.stream_name = stream_sequences.stream_name), 0) THEN last_id \
                 ELSE COALESCE((SELECT MAX(sp.stream_id) FROM stream_positions sp \
                     WHERE sp.stream_name = stream_sequences.stream_name), 0) END",
            vec![],
        ))
        .await
        .map_err(db)?;
    Ok(())
}

/// One source page as `{columns, rows, next}`.
pub async fn snapshot(
    ctx: &Ctx,
    user_id: &str,
    table_name: &str,
    after: &str,
    limit: u64,
) -> Result<Value> {
    let table = table(table_name).ok_or_else(|| ApiError::invalid_param("Unknown table"))?;
    let backend = ctx.database.get_database_backend();
    let columns: Vec<(String, String)> = match backend {
        shitpost_data::sea_orm::DbBackend::Sqlite => {
            let rows = ctx
                .database
                .query_all_raw(shitpost_data::repo::sql_stmt(
                    backend,
                    format!("PRAGMA table_info({})", table.name),
                    vec![],
                ))
                .await
                .map_err(db)?;
            rows.into_iter()
                .map(|row| {
                    Ok((
                        row.try_get::<String>("", "name").map_err(db)?,
                        row.try_get::<String>("", "type").map_err(db)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?
        }
        _ => {
            let rows = ctx
                .database
                .query_all_raw(shitpost_data::repo::sql_stmt(
                    backend,
                    "SELECT column_name, data_type FROM information_schema.columns \
                     WHERE table_name = ? ORDER BY ordinal_position",
                    [table.name.into()],
                ))
                .await
                .map_err(db)?;
            rows.into_iter()
                .map(|row| {
                    Ok((
                        row.try_get::<String>("", "column_name").map_err(db)?,
                        row.try_get::<String>("", "data_type").map_err(db)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?
        }
    };
    if columns.is_empty() {
        return Ok(json!({"columns": [], "types": [], "rows": [], "next": after}));
    }
    let (columns, types): (Vec<String>, Vec<String>) = columns.into_iter().unzip();
    let quote = |column: &str| match backend {
        shitpost_data::sea_orm::DbBackend::MySql => format!("`{}`", column.replace('`', "")),
        _ => format!("\"{}\"", column.replace('"', "")),
    };
    let pairs = columns
        .iter()
        .map(|column| format!("'{}', {}", column.replace('\'', ""), quote(column)))
        .collect::<Vec<_>>()
        .join(", ");
    let doc = match backend {
        shitpost_data::sea_orm::DbBackend::Sqlite => format!("json_object({pairs})"),
        shitpost_data::sea_orm::DbBackend::MySql => format!("JSON_OBJECT({pairs})"),
        _ => format!("json_build_object({pairs})::text"),
    };
    let (condition, mut params) = match table.filter {
        Some(filter) => (format!(" WHERE {filter} = ?"), vec![user_id.into()]),
        None => (String::new(), Vec::new()),
    };
    let sql = format!(
        "SELECT doc FROM (SELECT {doc} AS doc FROM {}{condition}) rows \
         WHERE doc > ? ORDER BY doc LIMIT ?",
        table.name
    );
    params.push(after.into());
    params.push((limit as i64).into());
    let rows = ctx
        .database
        .query_all_raw(shitpost_data::repo::sql_stmt(backend, &sql, params))
        .await
        .map_err(db)?;
    let mut out = Vec::with_capacity(rows.len());
    let mut next = after.to_owned();
    for row in &rows {
        let raw: String = row.try_get("", "doc").map_err(db)?;
        out.push(
            serde_json::from_str::<Value>(&raw)
                .map_err(|error| ApiError::internal_error(format!("snapshot JSON: {error}")))?,
        );
        next = raw;
    }
    Ok(json!({
        "columns": columns,
        "types": types,
        "rows": out,
        "next": next
    }))
}

/// Pull all tables from `source` into this shard, then replay the queue.
pub async fn copy(ctx: &Ctx, user_id: &str, source: &str) -> Result<Value> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_user(user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    let auth_offset = max_id(ctx, "access_tokens", "id")
        .await?
        .max(max_id(ctx, "refresh_tokens", "id").await?)
        + ID_GAP;
    reserve_auth_sequences(ctx, auth_offset).await?;
    let push_offset = max_id(ctx, "push_rules", "id")
        .await?
        .max(max_id(ctx, "push_rules_enable", "id").await?)
        .max(max_id(ctx, "pushers", "id").await?)
        + ID_GAP;
    for table in TABLES {
        let id_offset = match table.name {
            "access_tokens" | "refresh_tokens" => auth_offset,
            "push_rules" | "push_rules_enable" | "pushers" => push_offset,
            _ => 0,
        };
        let mut after = String::new();
        loop {
            let page = crate::internal::call_snapshot(
                ctx,
                source,
                user_id,
                placement.fence,
                table.name,
                &after,
                500,
            )
            .await?;
            let columns: Vec<String> = page["columns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect();
            let types: Vec<String> = page["types"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect();
            let rows = page["rows"].as_array().cloned().unwrap_or_default();
            tracing::info!(
                table = table.name,
                columns = columns.len(),
                rows = rows.len(),
                "copy page"
            );
            if !rows.is_empty() {
                let stream_ids = if table.name == "e2e_cross_signing_keys" {
                    let txn = ctx.database.begin().await.map_err(db)?;
                    let ids = repo::streams::stream_id_alloc::allocate_stream_ids(
                        &txn,
                        "e2e_cross_signing_keys",
                        rows.len() as u32,
                    )
                    .await
                    .map_err(db)?;
                    txn.commit().await.map_err(db)?;
                    Some(ids)
                } else {
                    None
                };
                insert(
                    ctx,
                    table.name,
                    &columns,
                    &types,
                    &rows,
                    id_offset,
                    stream_ids.as_deref(),
                )
                .await?;
            }
            let next = page["next"].as_str().unwrap_or(&after).to_owned();
            if rows.len() < 500 || next == after {
                break;
            }
            after = next;
        }
        if matches!(table.name, "access_tokens" | "refresh_tokens") {
            sync_auth_sequence(ctx, table.name).await?;
        }
        if table.name == "pushers" {
            let max = max_id(ctx, "pushers", "id").await?;
            sync_stream_sequence(ctx, "pushers_sequence", max).await?;
        }
    }
    sync_stream_positions(ctx).await?;
    let replayed = replay(ctx, user_id, source, placement.fence).await?;
    Ok(json!({"copied": true, "replayed": replayed}))
}

fn integer_type(column_type: &str) -> bool {
    matches!(
        column_type,
        "smallint"
            | "integer"
            | "bigint"
            | "int2"
            | "int4"
            | "int8"
            | "serial"
            | "bigserial"
            | "smallserial"
    ) || column_type.contains("int")
}

fn float_type(column_type: &str) -> bool {
    matches!(
        column_type,
        "real" | "double precision" | "numeric" | "decimal"
    ) || column_type.contains("double")
}

fn boolean_type(column_type: &str) -> bool {
    matches!(column_type, "boolean" | "bool")
}

fn value(value: &Value, column_type: &str) -> shitpost_data::sea_orm::Value {
    use shitpost_data::sea_orm::Value as V;
    let column_type = column_type.to_ascii_lowercase();
    match value {
        Value::Null if boolean_type(&column_type) => V::Bool(None),
        Value::Null if integer_type(&column_type) => V::BigInt(None),
        Value::Null if float_type(&column_type) => V::Double(None),
        Value::Null => V::String(None),
        Value::Bool(flag) => V::Bool(Some(*flag)),
        Value::Number(number) if integer_type(&column_type) => V::BigInt(number.as_i64()),
        Value::Number(number) if float_type(&column_type) => V::Double(number.as_f64()),
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                V::BigInt(Some(int))
            } else {
                V::Double(number.as_f64())
            }
        }
        Value::String(text) => V::String(Some(text.clone())),
        other => V::String(Some(other.to_string())),
    }
}

pub(crate) async fn insert(
    ctx: &Ctx,
    table_name: &str,
    columns: &[String],
    types: &[String],
    rows: &[Value],
    offset: i64,
    stream_ids: Option<&[i64]>,
) -> Result<()> {
    if columns.is_empty() {
        return Ok(());
    }
    let table = table(table_name).ok_or_else(|| ApiError::invalid_param("Unknown table"))?;
    let backend = ctx.database.get_database_backend();
    let quote = |column: &str| match backend {
        shitpost_data::sea_orm::DbBackend::MySql => format!("`{}`", column.replace('`', "")),
        _ => format!("\"{}\"", column.replace('"', "")),
    };
    let quoted = columns
        .iter()
        .map(|column| quote(column))
        .collect::<Vec<_>>()
        .join(", ");
    for (row_index, row) in rows.iter().enumerate() {
        let Some(object) = row.as_object() else {
            return Err(ApiError::internal_error("snapshot row is not an object"));
        };
        let mut params = Vec::with_capacity(columns.len());
        let placeholders = columns
            .iter()
            .enumerate()
            .map(|(index, column)| {
                let raw = object.get(column).unwrap_or(&Value::Null);
                let column_type = types.get(index).map(String::as_str).unwrap_or("");
                let cast = matches!(
                    ctx.database.get_database_backend(),
                    shitpost_data::sea_orm::DbBackend::Postgres
                )
                .then(|| {
                    let base = column_type
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    match base.as_str() {
                        "character" | "varchar" => "text".to_owned(),
                        "double" => "double precision".to_owned(),
                        "timestamp" if column_type.contains("with time zone") => {
                            "timestamptz".to_owned()
                        }
                        "timestamp" if column_type.contains("without time zone") => {
                            "timestamp".to_owned()
                        }
                        value if !value.is_empty() => value.to_owned(),
                        _ => String::new(),
                    }
                });
                let placeholder = match cast.as_deref() {
                    Some(kind) if !kind.is_empty() && !raw.is_null() => {
                        params.push(value(raw, column_type));
                        format!("CAST(? AS {kind})")
                    }
                    Some(kind) if !kind.is_empty() => format!("CAST(NULL AS {kind})"),
                    _ => {
                        params.push(value(raw, column_type));
                        "?".to_owned()
                    }
                };
                if raw.is_null() {
                    return placeholder;
                }
                if offset != 0
                    && (table.id == Some(column.as_str()) || table.refs.contains(&column.as_str()))
                    && let Some(number) = raw.as_i64()
                {
                    // Replace the just-pushed param with the shifted value.
                    if let Some(last) = params.last_mut() {
                        *last = shitpost_data::sea_orm::Value::BigInt(Some(number + offset));
                    }
                }
                if column == "stream_id"
                    && let Some(id) = stream_ids.and_then(|ids| ids.get(row_index))
                    && let Some(last) = params.last_mut()
                {
                    *last = shitpost_data::sea_orm::Value::BigInt(Some(*id));
                }
                placeholder
            })
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "INSERT INTO {} ({quoted}) VALUES ({placeholders}) ON CONFLICT DO NOTHING",
            table.name
        );
        ctx.database
            .execute_raw(shitpost_data::repo::sql_stmt(backend, &sql, params))
            .await
            .map_err(db)?;
    }
    Ok(())
}

pub(crate) async fn replay(ctx: &Ctx, user_id: &str, source: &str, fence: i64) -> Result<u64> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let base = cluster
        .region_urls()
        .get(cluster.self_region())
        .ok_or_else(|| ApiError::internal_error("no self url"))?;
    let mut count = 0u64;
    loop {
        let page = crate::internal::call_queue(ctx, source, user_id, fence, 500).await?;
        let rows = page["rows"].as_array().cloned().unwrap_or_default();
        if rows.is_empty() {
            break;
        }
        let mut applied_through = 0i64;
        for row in &rows {
            let seq = row["seq"]
                .as_i64()
                .ok_or_else(|| ApiError::internal_error("queue row without seq"))?;
            let path = row["path"]
                .as_str()
                .ok_or_else(|| ApiError::internal_error("queue row without path"))?;
            let method = row["method"]
                .as_str()
                .ok_or_else(|| ApiError::internal_error("queue row without method"))?;
            let body = row["body"].as_str().unwrap_or("");
            let auth = row["authorization"].as_str().unwrap_or("");
            let request = match method {
                "POST" => ctx
                    .http
                    .post(format!("{}{}", base.trim_end_matches('/'), path)),
                "PUT" => ctx
                    .http
                    .put(format!("{}{}", base.trim_end_matches('/'), path)),
                "DELETE" => ctx
                    .http
                    .delete(format!("{}{}", base.trim_end_matches('/'), path)),
                other => {
                    return Err(ApiError::internal_error(format!(
                        "unknown queued method {other}"
                    )));
                }
            };
            let request = if body.is_empty() {
                request
            } else {
                request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.to_owned())
            };
            let response = request
                .header(reqwest::header::AUTHORIZATION, auth)
                .header("x-shitpost-replay", "1")
                .send()
                .await
                .map_err(|error| ApiError::internal_error(format!("replay: {error}")))?;
            if !response.status().is_success() {
                return Err(ApiError::internal_error(format!(
                    "replay {}",
                    response.status()
                )));
            }
            applied_through = seq;
            count += 1;
        }
        crate::internal::ack_queue(ctx, source, user_id, fence, applied_through).await?;
        if rows.len() < 500 {
            break;
        }
    }
    Ok(count)
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

/// Delete every copied table for a drained user, in reverse dependency order.
pub async fn delete_rows(ctx: &Ctx, user_id: &str) -> Result<()> {
    let mut failed = false;
    for table in TABLES.iter().rev() {
        // Unfiltered tables are shard-global (stream watermarks) and stay on
        // the source for the users that remain there.
        let Some(filter) = table.filter else {
            continue;
        };
        let sql = format!("DELETE FROM {} WHERE {} = ?", table.name, filter);
        if let Err(error) = ctx
            .database
            .execute_raw(shitpost_data::repo::sql_stmt(
                ctx.database.get_database_backend(),
                &sql,
                [user_id.into()],
            ))
            .await
        {
            // A shard that predates a table cannot have rows in it.
            let message = error.to_string().to_ascii_lowercase();
            if !message.contains("does not exist")
                && !message.contains("no such table")
                && !message.contains("doesn't exist")
            {
                failed = true;
            }
            tracing::warn!(%error, %table.name, "delete user table");
        }
    }
    if failed {
        return Err(ApiError::internal_error("delete user rows failed"));
    }
    Ok(())
}

pub async fn record_activity(ctx: &Ctx, user_id: &str, region: &str) -> Result<()> {
    repo::user_migration::record_activity(
        &ctx.database,
        user_id,
        region,
        &super::user_migration::today(),
    )
    .await
    .map_err(db)
}
