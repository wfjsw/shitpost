//! Repository free functions for the `devices` domain.
//!
//! Ports `synapse/storage/databases/main/devices.py` (and the hidden-device
//! reservation from `end_to_end_keys.py::_set_e2e_cross_signing_key_txn`) to
//! free functions over SeaORM connections. No `&self`, no caches, no
//! process-local state: every function is a pure function of its connection
//! and arguments, safe to call from any process.
//!
//! Stream ids for `device_lists_stream` are allocated inside the caller's
//! transaction through `repo::streams::stream_id_alloc::allocate_stream_ids`
//! (`stream_sequences` row `device_lists_stream`, see `RESOLVED.md`
//! multiwriter-gap-skip) and the writer watermark is advanced through
//! `repo::streams::stream_positions::advance_stream_position`. There is no
//! process-local IdGenerator.

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{
    device_lists_changes_in_room, device_lists_remote_cache, device_lists_remote_extremities,
    device_lists_remote_resync, device_lists_stream, devices,
};
use ruma::{DeviceId, OwnedDeviceId, OwnedRoomId, OwnedUserId, UserId};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, Set, Value, sea_query::OnConflict,
};
use shitpost_core::types::{DeviceRow, JsonDict};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Logical stream name for the local device-list stream (Synapse
/// `MultiWriterIdGenerator(stream_name="device_lists_stream")`). Used as the
/// `stream_sequences` key and the `stream_positions.stream_name`.
pub const DEVICE_LISTS_STREAM: &str = "device_lists_stream";

/// Writer name used by [`add_device_change_to_streams`]. The design's
/// exact-signature variant cannot know which worker is writing (the parameter
/// list omits it), so writes are attributed to Synapse's default instance
/// name. Multi-writer processes must call
/// [`add_device_change_to_streams_with_instance`] with their own instance name
/// so `stream_positions` watermarks stay honest.
pub const DEFAULT_WRITER_INSTANCE: &str = "master";

/// `DbErr::Custom` payload used when `(user_id, device_id)` is already
/// reserved as a hidden device (cross-signing public key namespace,
/// appservice reservation). Handlers map this to `ApiError::forbidden`
/// (Synapse `StoreError(400, "The device ID is in use", Codes.FORBIDDEN)`).
pub const HIDDEN_DEVICE_ERR: &str = "The device ID is in use (hidden reservation)";

/// `db_to_json` of a `device_lists_remote_cache.content` column.
fn parse_cached_content(content: &str) -> Result<JsonDict, DbErr> {
    serde_json::from_str::<JsonDict>(content).map_err(|e| {
        DbErr::Custom(format!(
            "device_lists_remote_cache.content is not a JSON object: {e}"
        ))
    })
}

/// Device display name as carried inside a cached device dict
/// (`unsigned.device_display_name`, falling back to the flat keys).
fn cached_display_name(content: &JsonDict) -> Option<String> {
    content
        .get("unsigned")
        .and_then(|u| u.get("device_display_name"))
        .and_then(|v| v.as_str())
        .or_else(|| content.get("device_display_name").and_then(|v| v.as_str()))
        .or_else(|| content.get("display_name").and_then(|v| v.as_str()))
        .map(str::to_owned)
}

fn cached_row_to_device_row(row: device_lists_remote_cache::Model) -> Result<DeviceRow, DbErr> {
    let content = parse_cached_content(&row.content)?;
    Ok(DeviceRow {
        display_name: cached_display_name(&content),
        user_id: row.user_id,
        device_id: row.device_id,
        last_seen: None,
        ip: None,
        user_agent: None,
        hidden: false,
    })
}

fn device_model_to_row(model: devices::Model) -> DeviceRow {
    DeviceRow {
        user_id: model.user_id,
        device_id: model.device_id,
        display_name: model.display_name,
        last_seen: model.last_seen,
        ip: model.ip,
        user_agent: model.user_agent,
        hidden: model.hidden,
    }
}

fn parse_user_id(s: String) -> Result<OwnedUserId, DbErr> {
    OwnedUserId::try_from(s)
        .map_err(|e| DbErr::Custom(format!("invalid user_id in devices tables: {e}")))
}

fn parse_room_id(s: String) -> Result<OwnedRoomId, DbErr> {
    OwnedRoomId::try_from(s)
        .map_err(|e| DbErr::Custom(format!("invalid room_id in devices tables: {e}")))
}

/// SQL placeholder for 1-based parameter `idx`. PostgreSQL binds `$n`;
/// MySQL/MariaDB and SQLite bind `?`.
fn ph(backend: DbBackend, idx: usize) -> String {
    match backend {
        DbBackend::Postgres => format!("${idx}"),
        _ => "?".to_owned(),
    }
}

/// `INSERT` batching: stay under the SQLite 999-parameter ceiling even on
/// older builds (200 rows x 5 columns).
const INSERT_CHUNK: usize = 200;

/// `user_id IN (...)` batching: Synapse chunks at 100 (`make_in_list_sql_clause`
/// callers), which also keeps us clear of driver parameter limits.
const IN_CHUNK: usize = 100;

fn chunked<A: Clone>(models: Vec<A>) -> Vec<Vec<A>> {
    models.chunks(INSERT_CHUNK).map(<[_]>::to_vec).collect()
}

/// Synapse `store_device`: upsert a `devices` row at login/register.
///
/// * On insert the row gets `display_name = initial_device_display_name` and
///   `hidden = false`.
/// * If the row already exists the upsert is a **no-op** (Synapse
///   `simple_upsert` with empty `values`): an existing display name is left
///   alone. A pre-existing *hidden* reservation is an error.
/// * Returns whether the row was inserted.
pub async fn store_device(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
    initial_device_display_name: Option<&str>,
) -> Result<bool, DbErr> {
    let inserted = devices::Entity::insert(devices::ActiveModel {
        user_id: Set(user_id.to_string()),
        device_id: Set(device_id.to_string()),
        display_name: Set(initial_device_display_name.map(str::to_owned)),
        hidden: Set(false),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::columns([devices::Column::UserId, devices::Column::DeviceId])
            .do_nothing_on([devices::Column::UserId, devices::Column::DeviceId])
            .to_owned(),
    )
    .exec(conn)
    .await;

    match inserted {
        Ok(_) => Ok(true),
        // Conflict: the (user_id, device_id) already exists (or raced us).
        // Synapse then checks `hidden` and rejects reserved device ids.
        Err(DbErr::RecordNotInserted) => match find_device_row(conn, user_id, device_id).await? {
            Some(row) if row.hidden => Err(DbErr::Custom(HIDDEN_DEVICE_ERR.to_owned())),
            _ => Ok(false),
        },
        Err(e) => Err(e),
    }
}

async fn find_device_row(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
) -> Result<Option<devices::Model>, DbErr> {
    devices::Entity::find()
        .filter(devices::Column::UserId.eq(user_id.to_string()))
        .filter(devices::Column::DeviceId.eq(device_id.to_string()))
        .one(conn)
        .await
}

/// Synapse `get_device`: one non-hidden device (GET /devices/{deviceId}).
/// Hidden reservations are never returned to CS callers.
pub async fn get_device(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
) -> Result<Option<DeviceRow>, DbErr> {
    let row = devices::Entity::find()
        .filter(devices::Column::UserId.eq(user_id.to_string()))
        .filter(devices::Column::DeviceId.eq(device_id.to_string()))
        .filter(devices::Column::Hidden.eq(false))
        .one(conn)
        .await?;
    Ok(row.map(device_model_to_row))
}

/// Synapse `get_devices_by_user`: all non-hidden devices for a user
/// (GET /devices), ordered by `device_id` for deterministic output.
pub async fn get_devices_by_user(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<Vec<DeviceRow>, DbErr> {
    let rows = devices::Entity::find()
        .filter(devices::Column::UserId.eq(user_id.to_string()))
        .filter(devices::Column::Hidden.eq(false))
        .order_by_asc(devices::Column::DeviceId)
        .all(conn)
        .await?;
    Ok(rows.into_iter().map(device_model_to_row).collect())
}

/// Synapse `update_device` / `simple_update_one`: update `display_name` on a
/// non-hidden device (PUT /devices/{deviceId}). Returns rows affected; the
/// caller maps 0 to NotFound.
///
/// Semantics (Synapse `storage/databases/main/devices.py::update_device`
/// combined with the CS contract "0 rows -> NotFound"):
/// * `Some(name)` sets `display_name = name` on the non-hidden row.
/// * `None` leaves the value unchanged (Synapse skips the write entirely) but
///   still reports whether the non-hidden row exists, so a missing device is
///   still 0 rows -> NotFound whatever the request body carried.
pub async fn update_device(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
    new_display_name: Option<&str>,
) -> Result<u64, DbErr> {
    let backend = conn.get_database_backend();
    let (sql, values) = match new_display_name {
        Some(name) => (
            format!(
                "UPDATE devices SET display_name = {} WHERE user_id = {} AND device_id = {} AND hidden = {}",
                ph(backend, 1),
                ph(backend, 2),
                ph(backend, 3),
                ph(backend, 4),
            ),
            vec![
                Value::from(name.to_owned()),
                Value::from(user_id.to_string()),
                Value::from(device_id.to_string()),
                Value::from(false),
            ],
        ),
        None => (
            format!(
                "UPDATE devices SET display_name = display_name WHERE user_id = {} AND device_id = {} AND hidden = {}",
                ph(backend, 1),
                ph(backend, 2),
                ph(backend, 3),
            ),
            vec![
                Value::from(user_id.to_string()),
                Value::from(device_id.to_string()),
                Value::from(false),
            ],
        ),
    };
    let res = conn
        .execute_raw(crate::repo::sql_stmt(backend, sql, values))
        .await?;
    Ok(res.rows_affected())
}

/// The `devices` row keeps the `user_ips` last-seen denormalisation
/// (`devices.ip` / `devices.last_seen`) that device expiry reads. Synapse
/// merges `user_ips` into the device dict at read time
/// (`_update_device_from_client_ips`); this is the same write path as
/// `accounts::insert_user_ip`, one UPDATE per recorded request.
pub async fn update_device_last_seen(
    conn: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    ip: &str,
    last_seen: i64,
) -> Result<(), DbErr> {
    let backend = conn.get_database_backend();
    let sql = format!(
        "UPDATE devices SET ip = {}, last_seen = {} WHERE user_id = {} AND device_id = {}",
        ph(backend, 1),
        ph(backend, 2),
        ph(backend, 3),
        ph(backend, 4),
    );
    conn.execute_raw(crate::repo::sql_stmt(
        backend,
        sql,
        vec![
            Value::from(ip.to_owned()),
            Value::from(last_seen),
            Value::from(user_id.to_owned()),
            Value::from(device_id.to_owned()),
        ],
    ))
    .await?;
    Ok(())
}

/// Synapse `delete_devices`: delete non-hidden devices for a user (batched at
/// 1000 ids like Synapse). Returns the number of rows deleted.
///
/// Deliberately does NOT cascade: e2e keys, access tokens and to-device inbox
/// rows are other domains' tables; the handler opens the transaction and
/// calls those repos too (see `docs/design/placement.json` "Device delete
/// cascade").
pub async fn delete_devices(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_ids: &[OwnedDeviceId],
) -> Result<u64, DbErr> {
    let mut deleted = 0u64;
    for chunk in device_ids.chunks(1000) {
        let res = devices::Entity::delete_many()
            .filter(devices::Column::UserId.eq(user_id.to_string()))
            .filter(
                devices::Column::DeviceId
                    .is_in(chunk.iter().map(|d| d.to_string()).collect::<Vec<_>>()),
            )
            .filter(devices::Column::Hidden.eq(false))
            .exec(conn)
            .await?;
        deleted += res.rows_affected;
    }
    Ok(deleted)
}

/// Synapse `count_devices_by_users`: number of non-hidden devices across the
/// given users (registration device limits). Empty input counts 0.
pub async fn count_devices_by_users(
    conn: &impl ConnectionTrait,
    user_ids: &[OwnedUserId],
) -> Result<u64, DbErr> {
    if user_ids.is_empty() {
        return Ok(0);
    }
    let mut total = 0u64;
    for chunk in user_ids.chunks(IN_CHUNK) {
        let n = devices::Entity::find()
            .filter(devices::Column::Hidden.eq(false))
            .filter(
                devices::Column::UserId
                    .is_in(chunk.iter().map(|u| u.to_string()).collect::<Vec<_>>()),
            )
            .count(conn)
            .await?;
        total += n;
    }
    Ok(total)
}

/// Synapse `add_device_change_to_streams` with an explicit writer name.
///
/// Persists a local user's device-list poke inside the caller's transaction:
/// allocates stream ids, deletes obsolete `device_lists_stream` rows for the
/// poked devices, inserts one `device_lists_stream` row per device and one
/// `device_lists_changes_in_room` row per (room, device), then advances the
/// writer's `stream_positions` watermark. Returns the maximum stream id
/// written, or `None` when `device_ids` is empty (Synapse returns `None` when
/// there are no updates).
pub async fn add_device_change_to_streams_with_instance(
    txn: &DatabaseTransaction,
    user_id: &UserId,
    device_ids: &[OwnedDeviceId],
    room_ids: &[OwnedRoomId],
    instance_name: &str,
) -> Result<Option<i64>, DbErr> {
    if device_ids.is_empty() {
        return Ok(None);
    }

    // MultiWriterIdGenerator.get_next_mult_txn equivalent: the stream_sequences
    // row lock serializes allocation for the duration of this transaction, so
    // ids commit in allocation order and a rollback gives them back.
    let stream_ids = crate::repo::streams::stream_id_alloc::allocate_stream_ids(
        txn,
        DEVICE_LISTS_STREAM,
        device_ids.len() as u32,
    )
    .await?;
    if stream_ids.len() != device_ids.len() {
        return Err(DbErr::Custom(format!(
            "allocate_stream_ids returned {} ids for {} devices",
            stream_ids.len(),
            device_ids.len()
        )));
    }
    let min_stream_id = *stream_ids.iter().min().expect("non-empty id list");
    let max_stream_id = *stream_ids.iter().max().expect("non-empty id list");

    // Only the latest poke per (user, device) matters: drop older rows
    // (Synapse _add_device_change_to_stream_txn cleanup_obsolete_stmt).
    device_lists_stream::Entity::delete_many()
        .filter(device_lists_stream::Column::UserId.eq(user_id.to_string()))
        .filter(device_lists_stream::Column::StreamId.lt(min_stream_id))
        .filter(
            device_lists_stream::Column::DeviceId
                .is_in(device_ids.iter().map(|d| d.to_string()).collect::<Vec<_>>()),
        )
        .exec(txn)
        .await?;

    let mut stream_models = Vec::with_capacity(device_ids.len());
    for (stream_id, device_id) in stream_ids.iter().zip(device_ids.iter()) {
        stream_models.push(device_lists_stream::ActiveModel {
            stream_id: Set(*stream_id),
            user_id: Set(user_id.to_string()),
            device_id: Set(device_id.to_string()),
            instance_name: Set(Some(instance_name.to_owned())),
        });
    }
    for chunk in chunked(stream_models) {
        device_lists_stream::Entity::insert_many(chunk)
            .exec_without_returning(txn)
            .await?;
    }

    // Per-room rows share the per-device stream_id (Synapse
    // _add_device_outbound_room_poke_txn): all rows of one device update carry
    // the same stream_id across rooms.
    let mut room_models = Vec::with_capacity(room_ids.len().saturating_mul(device_ids.len()));
    for room_id in room_ids {
        for (stream_id, device_id) in stream_ids.iter().zip(device_ids.iter()) {
            room_models.push(device_lists_changes_in_room::ActiveModel {
                user_id: Set(user_id.to_string()),
                device_id: Set(device_id.to_string()),
                room_id: Set(room_id.to_string()),
                stream_id: Set(*stream_id),
                instance_name: Set(Some(instance_name.to_owned())),
            });
        }
    }
    for chunk in chunked(room_models) {
        device_lists_changes_in_room::Entity::insert_many(chunk)
            .exec_without_returning(txn)
            .await?;
    }

    // The writer's committed watermark; stream tokens read
    // MAX(stream_positions.stream_id) (RESOLVED.md multiwriter-gap-skip).
    crate::repo::streams::stream_positions::advance_stream_position(
        txn,
        DEVICE_LISTS_STREAM,
        instance_name,
        max_stream_id,
        true,
    )
    .await?;

    Ok(Some(max_stream_id))
}

/// Synapse `add_device_change_to_streams` (design signature).
///
/// See [`add_device_change_to_streams_with_instance`]: this variant attributes
/// the write to [`DEFAULT_WRITER_INSTANCE`] because the signature carries no
/// writer name.
pub async fn add_device_change_to_streams(
    txn: &DatabaseTransaction,
    user_id: &UserId,
    device_ids: &[OwnedDeviceId],
    room_ids: &[OwnedRoomId],
) -> Result<Option<i64>, DbErr> {
    add_device_change_to_streams_with_instance(
        txn,
        user_id,
        device_ids,
        room_ids,
        DEFAULT_WRITER_INSTANCE,
    )
    .await
}

/// Scan `device_lists_stream` in `(from_stream_id, to_stream_id]` — the sync
/// device_lists block and /keys/changes (Synapse `get_all_devices_changed`
/// row scan; the set-returning cache shortcut is memcached's job, not SQL's).
pub async fn get_all_devices_changed(
    conn: &impl ConnectionTrait,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<Vec<(OwnedUserId, OwnedDeviceId, i64)>, DbErr> {
    let rows = device_lists_stream::Entity::find()
        .filter(device_lists_stream::Column::StreamId.gt(from_stream_id))
        .filter(device_lists_stream::Column::StreamId.lte(to_stream_id))
        .order_by_asc(device_lists_stream::Column::StreamId)
        .order_by_asc(device_lists_stream::Column::UserId)
        .order_by_asc(device_lists_stream::Column::DeviceId)
        .all(conn)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((
            parse_user_id(row.user_id)?,
            row.device_id.into(),
            row.stream_id,
        ));
    }
    Ok(out)
}

/// Synapse `get_device_changes_for_users`: (user, device, stream_id) rows in
/// `(from_stream_id, to_stream_id]` restricted to `user_ids` (sync +
/// /keys/changes). Chunks at 100 users like Synapse.
pub async fn get_device_changes_for_users(
    conn: &impl ConnectionTrait,
    user_ids: &[OwnedUserId],
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<Vec<(OwnedUserId, OwnedDeviceId, i64)>, DbErr> {
    if user_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for chunk in user_ids.chunks(IN_CHUNK) {
        let rows = device_lists_stream::Entity::find()
            .filter(device_lists_stream::Column::StreamId.gt(from_stream_id))
            .filter(device_lists_stream::Column::StreamId.lte(to_stream_id))
            .filter(
                device_lists_stream::Column::UserId
                    .is_in(chunk.iter().map(|u| u.to_string()).collect::<Vec<_>>()),
            )
            .order_by_asc(device_lists_stream::Column::StreamId)
            .order_by_asc(device_lists_stream::Column::UserId)
            .order_by_asc(device_lists_stream::Column::DeviceId)
            .all(conn)
            .await?;
        for row in rows {
            out.push((
                parse_user_id(row.user_id)?,
                row.device_id.into(),
                row.stream_id,
            ));
        }
    }
    Ok(out)
}

/// Synapse `get_users_whose_devices_changed`: the subset of `user_ids` whose
/// device lists changed in `(from_stream_id, to_stream_id]`.
pub async fn get_users_whose_devices_changed(
    conn: &impl ConnectionTrait,
    user_ids: &[OwnedUserId],
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<Vec<OwnedUserId>, DbErr> {
    let changes =
        get_device_changes_for_users(conn, user_ids, from_stream_id, to_stream_id).await?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (user_id, _device_id, _stream_id) in changes {
        if seen.insert(user_id.clone()) {
            out.push(user_id);
        }
    }
    Ok(out)
}

/// GET /keys/changes — combines `device_lists_stream` with
/// `device_lists_changes_in_room` over rooms the caller is **currently**
/// joined to.
///
/// Structure mirrors Synapse `DeviceHandler.get_user_ids_changed` /
/// `get_device_changes_in_shared_rooms` at the storage layer:
/// * the caller's own changes always count (they may be in no rooms), read
///   from `device_lists_stream`;
/// * other users' changes count when a `device_lists_changes_in_room` row for
///   the `(from, to]` window sits in a room the caller currently shares —
///   Synapse's `joined_room_ids = get_rooms_for_user(user_id)` is the current
///   membership, never the historic `room_memberships` event log (that would
///   keep reporting users from rooms the caller left long ago).
///   The handler layer adds Synapse's membership-delta refinements (newly
///   joined/left rooms and users) on top.
///
/// `device_lists_changes_in_room` is the durable per-room record (rows are not
/// superseded the way `device_lists_stream` rows are), so the window is
/// complete even when a later poke deleted the matching stream row.
pub async fn get_user_ids_changed(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<HashSet<OwnedUserId>, DbErr> {
    let mut changed = HashSet::new();

    // (1) The caller's own device changes.
    let own =
        get_device_changes_for_users(conn, &[user_id.to_owned()], from_stream_id, to_stream_id)
            .await?;
    for (changed_user, _device_id, _stream_id) in own {
        changed.insert(changed_user);
    }

    // (2) Users whose device lists changed in rooms the caller is currently
    // joined to. Read-only join against `local_current_membership` (the
    // current-membership table, Synapse `get_rooms_for_user`'s source); no
    // cross-domain write.
    let backend = conn.get_database_backend();
    let sql = format!(
        "SELECT DISTINCT c.user_id \
         FROM device_lists_changes_in_room c \
         WHERE c.stream_id > {} AND c.stream_id <= {} \
         AND EXISTS (\
             SELECT 1 FROM local_current_membership m \
             WHERE m.room_id = c.room_id \
             AND m.user_id = {} \
             AND m.membership = 'join'\
         )",
        ph(backend, 1),
        ph(backend, 2),
        ph(backend, 3),
    );
    let rows = conn
        .query_all_raw(crate::repo::sql_stmt(
            backend,
            sql,
            vec![
                Value::from(from_stream_id),
                Value::from(to_stream_id),
                Value::from(user_id.to_string()),
            ],
        ))
        .await?;
    for row in rows {
        changed.insert(parse_user_id(row.try_get::<String>("", "user_id")?)?);
    }

    Ok(changed)
}

/// Synapse `get_device_list_changes_in_rooms`: users whose devices changed in
/// any of `room_ids` in `(from_stream_id, to_stream_id]`.
pub async fn get_device_list_changes_in_rooms(
    conn: &impl ConnectionTrait,
    room_ids: &[String],
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<HashSet<OwnedUserId>, DbErr> {
    let mut changed = HashSet::new();
    if room_ids.is_empty() {
        return Ok(changed);
    }
    for chunk in room_ids.chunks(IN_CHUNK) {
        let rows = device_lists_changes_in_room::Entity::find()
            .filter(device_lists_changes_in_room::Column::StreamId.gt(from_stream_id))
            .filter(device_lists_changes_in_room::Column::StreamId.lte(to_stream_id))
            .filter(device_lists_changes_in_room::Column::RoomId.is_in(chunk.to_vec()))
            .all(conn)
            .await?;
        for row in rows {
            changed.insert(parse_user_id(row.user_id)?);
        }
    }
    Ok(changed)
}

/// Synapse `get_device_list_changes_in_room`: (user, device) pairs whose
/// device lists changed in `room_id` after `min_stream_id`.
pub async fn get_device_list_changes_in_room(
    conn: &impl ConnectionTrait,
    room_id: &str,
    min_stream_id: i64,
) -> Result<Vec<(OwnedUserId, OwnedDeviceId)>, DbErr> {
    let rows = device_lists_changes_in_room::Entity::find()
        .filter(device_lists_changes_in_room::Column::RoomId.eq(room_id.to_owned()))
        .filter(device_lists_changes_in_room::Column::StreamId.gt(min_stream_id))
        .order_by_asc(device_lists_changes_in_room::Column::StreamId)
        .all(conn)
        .await?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let key = (row.user_id.clone(), row.device_id.clone());
        if seen.insert(key) {
            out.push((parse_user_id(row.user_id)?, row.device_id.into()));
        }
    }
    Ok(out)
}

/// Synapse `get_all_device_list_changes`: rooms where devices changed in
/// `(from_stream_id, to_stream_id]`.
pub async fn get_all_device_list_changes(
    conn: &impl ConnectionTrait,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<HashSet<OwnedRoomId>, DbErr> {
    let rows = device_lists_changes_in_room::Entity::find()
        .filter(device_lists_changes_in_room::Column::StreamId.gt(from_stream_id))
        .filter(device_lists_changes_in_room::Column::StreamId.lte(to_stream_id))
        .all(conn)
        .await?;
    let mut rooms = HashSet::new();
    for row in rows {
        rooms.insert(parse_room_id(row.room_id)?);
    }
    Ok(rooms)
}

/// Distinct `user_id`s whose device list moved after `from_stream_id`
/// (Synapse `get_user_ids_changed_on_device_list_stream`). Feeds
/// `/sync`'s `device_lists.changed`.
pub async fn get_user_ids_changed_on_device_list_stream<C: sea_orm::ConnectionTrait>(
    conn: &C,
    from_stream_id: i64,
) -> Result<Vec<String>, DbErr> {
    // Raw SQL: `select_only().column(UserId)` still materializes the whole
    // `Model`, which fails on the columns it did not select.
    let sql = "SELECT DISTINCT user_id FROM device_lists_stream WHERE stream_id > ?";
    let rows = conn
        .query_all_raw(crate::repo::sql_stmt(
            conn.get_database_backend(),
            sql,
            [from_stream_id.into()],
        ))
        .await?;
    let mut out: Vec<String> = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get::<String>("", "user_id")?);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Users who stopped sharing a room with `user_id` after `from_stream_id`
/// (Synapse `get_user_ids_changed`'s `left` half): a leave/ban membership
/// event in a room `user_id` is currently joined to, after the from token,
/// minus anyone still sharing any room and minus `user_id` itself. Feeds
/// `/sync`'s `device_lists.left`.
pub async fn get_users_left_shared_rooms<C: sea_orm::ConnectionTrait>(
    conn: &C,
    user_id: &str,
    from_stream_id: i64,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT DISTINCT rm.user_id FROM room_memberships rm \
               INNER JOIN local_current_membership mine \
                 ON mine.room_id = rm.room_id AND mine.user_id = ? \
                AND mine.membership = 'join' \
               WHERE rm.membership IN ('leave', 'ban') \
                 AND rm.event_stream_ordering > ? \
                 AND rm.user_id != ? \
                 AND rm.user_id NOT IN ( \
                     SELECT DISTINCT b.user_id FROM local_current_membership a \
                     INNER JOIN local_current_membership b ON b.room_id = a.room_id \
                     WHERE a.user_id = ? AND a.membership = 'join' \
                       AND b.membership = 'join')";
    let rows = conn
        .query_all_raw(crate::repo::sql_stmt(
            conn.get_database_backend(),
            sql,
            [
                user_id.into(),
                from_stream_id.into(),
                user_id.into(),
                user_id.into(),
            ],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get::<String>("", "user_id")?);
    }
    out.sort();
    out.dedup();
    Ok(out)
}
/// device-keys payload itself is served through
/// [`get_cached_device_content_for_user`]).
async fn cached_device_rows(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<Vec<DeviceRow>, DbErr> {
    let rows = device_lists_remote_cache::Entity::find()
        .filter(device_lists_remote_cache::Column::UserId.eq(user_id.to_string()))
        .order_by_asc(device_lists_remote_cache::Column::DeviceId)
        .all(conn)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(cached_row_to_device_row(row)?);
    }
    Ok(out)
}

/// Cached remote-user devices for POST /keys/query
/// (`device_lists_remote_cache`).
pub async fn get_user_devices_from_cache(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<Vec<DeviceRow>, DbErr> {
    cached_device_rows(conn, user_id).await
}

/// Synapse `get_cached_devices_for_user`: the replace-all cache of one remote
/// user's devices.
pub async fn get_cached_devices_for_user(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<Vec<DeviceRow>, DbErr> {
    cached_device_rows(conn, user_id).await
}

/// Raw cached device dicts (`device_lists_remote_cache.content`) keyed by
/// device id — the payload the keys domain serves for remote users.
pub async fn get_cached_device_content_for_user(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<HashMap<OwnedDeviceId, JsonDict>, DbErr> {
    let rows = device_lists_remote_cache::Entity::find()
        .filter(device_lists_remote_cache::Column::UserId.eq(user_id.to_string()))
        .order_by_asc(device_lists_remote_cache::Column::DeviceId)
        .all(conn)
        .await?;
    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        out.insert(row.device_id.into(), parse_cached_content(&row.content)?);
    }
    Ok(out)
}

/// Synapse `_get_cached_user_device`: one cached remote device dict.
pub async fn get_cached_device_content(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
) -> Result<Option<JsonDict>, DbErr> {
    let row = device_lists_remote_cache::Entity::find()
        .filter(device_lists_remote_cache::Column::UserId.eq(user_id.to_string()))
        .filter(device_lists_remote_cache::Column::DeviceId.eq(device_id.to_string()))
        .one(conn)
        .await?;
    row.map(|r| parse_cached_content(&r.content)).transpose()
}

async fn upsert_remote_extremity(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    stream_id: &str,
) -> Result<(), DbErr> {
    device_lists_remote_extremities::Entity::insert(device_lists_remote_extremities::ActiveModel {
        user_id: Set(user_id.to_string()),
        stream_id: Set(stream_id.to_owned()),
    })
    .on_conflict(
        OnConflict::columns([device_lists_remote_extremities::Column::UserId])
            .update_column(device_lists_remote_extremities::Column::StreamId)
            .to_owned(),
    )
    .exec_without_returning(conn)
    .await?;
    Ok(())
}

/// Synapse `update_remote_device_list_cache`: replace the entire remote-user
/// cache and upsert the extremity (`device_lists_remote_extremeties.stream_id`
/// is TEXT — the i64 is coerced to its decimal string, as Synapse coerces
/// `int` to `str`).
pub async fn update_remote_device_list_cache(
    txn: &DatabaseTransaction,
    user_id: &UserId,
    devices: &[JsonDict],
    stream_id: i64,
) -> Result<(), DbErr> {
    device_lists_remote_cache::Entity::delete_many()
        .filter(device_lists_remote_cache::Column::UserId.eq(user_id.to_string()))
        .exec(txn)
        .await?;

    let mut models = Vec::with_capacity(devices.len());
    for content in devices {
        let device_id = content
            .get("device_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DbErr::Custom("device_lists_remote_cache: device dict has no device_id".to_owned())
            })?;
        models.push(device_lists_remote_cache::ActiveModel {
            user_id: Set(user_id.to_string()),
            device_id: Set(device_id.to_owned()),
            content: Set(serde_json::to_string(content).map_err(|e| {
                DbErr::Custom(format!(
                    "device_lists_remote_cache: cannot encode content: {e}"
                ))
            })?),
        });
    }
    for chunk in chunked(models) {
        device_lists_remote_cache::Entity::insert_many(chunk)
            .exec_without_returning(txn)
            .await?;
    }

    upsert_remote_extremity(txn, user_id, &stream_id.to_string()).await
}

/// Synapse `update_remote_device_list_cache_entry`: upsert or delete one
/// remote device cache entry (`deleted: true` deletes) and upsert the
/// extremity (already a string stream id).
pub async fn update_remote_device_list_cache_entry(
    txn: &DatabaseTransaction,
    user_id: &UserId,
    device_id: &DeviceId,
    content: &JsonDict,
    stream_id: &str,
) -> Result<(), DbErr> {
    let deleted = content
        .get("deleted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if deleted {
        device_lists_remote_cache::Entity::delete_many()
            .filter(device_lists_remote_cache::Column::UserId.eq(user_id.to_string()))
            .filter(device_lists_remote_cache::Column::DeviceId.eq(device_id.to_string()))
            .exec(txn)
            .await?;
    } else {
        let encoded = serde_json::to_string(content).map_err(|e| {
            DbErr::Custom(format!(
                "device_lists_remote_cache: cannot encode content: {e}"
            ))
        })?;
        device_lists_remote_cache::Entity::insert(device_lists_remote_cache::ActiveModel {
            user_id: Set(user_id.to_string()),
            device_id: Set(device_id.to_string()),
            content: Set(encoded),
        })
        .on_conflict(
            OnConflict::columns([
                device_lists_remote_cache::Column::UserId,
                device_lists_remote_cache::Column::DeviceId,
            ])
            .update_column(device_lists_remote_cache::Column::Content)
            .to_owned(),
        )
        .exec_without_returning(txn)
        .await?;
    }

    upsert_remote_extremity(txn, user_id, stream_id).await
}

/// Synapse `get_device_list_last_stream_id_for_remote`: the remote extremity
/// for one user (`device_lists_remote_extremeties.stream_id`, TEXT).
pub async fn get_device_list_last_stream_id_for_remote(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<Option<String>, DbErr> {
    let row = device_lists_remote_extremities::Entity::find()
        .filter(device_lists_remote_extremities::Column::UserId.eq(user_id.to_string()))
        .one(conn)
        .await?;
    Ok(row.map(|r| r.stream_id))
}

/// Synapse `get_device_list_last_stream_id_for_remotes`: batch read of remote
/// extremities. Every requested user appears in the map (`None` when unknown),
/// matching Synapse's `dict.fromkeys(user_ids)`.
pub async fn get_device_list_last_stream_id_for_remotes(
    conn: &impl ConnectionTrait,
    user_ids: &[OwnedUserId],
) -> Result<HashMap<OwnedUserId, Option<String>>, DbErr> {
    let mut out = HashMap::with_capacity(user_ids.len());
    for user_id in user_ids {
        out.insert(user_id.clone(), None);
    }
    if user_ids.is_empty() {
        return Ok(out);
    }
    for chunk in user_ids.chunks(IN_CHUNK) {
        let rows = device_lists_remote_extremities::Entity::find()
            .filter(
                device_lists_remote_extremities::Column::UserId
                    .is_in(chunk.iter().map(|u| u.to_string()).collect::<Vec<_>>()),
            )
            .all(conn)
            .await?;
        for row in rows {
            out.insert(parse_user_id(row.user_id)?, Some(row.stream_id));
        }
    }
    Ok(out)
}

/// Synapse `get_user_ids_requiring_device_list_resync`: remote users whose
/// cache is marked stale. `None` returns every stale user; `Some(list)`
/// intersects with the list (empty list -> empty set).
pub async fn get_user_ids_requiring_device_list_resync(
    conn: &impl ConnectionTrait,
    user_ids: Option<&[OwnedUserId]>,
) -> Result<HashSet<OwnedUserId>, DbErr> {
    match user_ids {
        None => {
            let rows = device_lists_remote_resync::Entity::find().all(conn).await?;
            let mut out = HashSet::with_capacity(rows.len());
            for row in rows {
                out.insert(parse_user_id(row.user_id)?);
            }
            Ok(out)
        }
        Some(list) => {
            let mut out = HashSet::new();
            if list.is_empty() {
                return Ok(out);
            }
            for chunk in list.chunks(IN_CHUNK) {
                let rows = device_lists_remote_resync::Entity::find()
                    .filter(
                        device_lists_remote_resync::Column::UserId
                            .is_in(chunk.iter().map(|u| u.to_string()).collect::<Vec<_>>()),
                    )
                    .all(conn)
                    .await?;
                for row in rows {
                    out.insert(parse_user_id(row.user_id)?);
                }
            }
            Ok(out)
        }
    }
}

/// Synapse `mark_remote_users_device_caches_as_stale`: record that the cache
/// for these remote users is out of date. Idempotent — an existing row keeps
/// its original `added_ts` (Synapse upsert with empty `values`).
pub async fn mark_remote_users_device_caches_as_stale(
    txn: &DatabaseTransaction,
    user_ids: &[OwnedUserId],
    added_ts: i64,
) -> Result<(), DbErr> {
    for user_id in user_ids {
        device_lists_remote_resync::Entity::insert(device_lists_remote_resync::ActiveModel {
            user_id: Set(user_id.to_string()),
            added_ts: Set(added_ts),
        })
        .on_conflict(
            OnConflict::columns([device_lists_remote_resync::Column::UserId])
                .do_nothing_on([device_lists_remote_resync::Column::UserId])
                .to_owned(),
        )
        .exec_without_returning(txn)
        .await?;
    }
    Ok(())
}

/// Synapse `mark_remote_user_device_cache_as_valid`: clear the stale flag
/// after a resync.
pub async fn mark_remote_user_device_cache_as_valid(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
) -> Result<(), DbErr> {
    device_lists_remote_resync::Entity::delete_many()
        .filter(device_lists_remote_resync::Column::UserId.eq(user_id.to_string()))
        .exec(conn)
        .await?;
    Ok(())
}

/// Synapse `_set_e2e_cross_signing_key_txn` hidden-device reservation
/// (cross-domain contract: keys domain calls this inside its transaction).
///
/// Cross-signing public keys occupy the device-id namespace, so a `devices`
/// row with `hidden = true` is inserted to block collisions. Plain INSERT —
/// the id must not already exist (Synapse `simple_insert_txn`).
pub async fn reserve_hidden_device(
    conn: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: &DeviceId,
    display_name: Option<&str>,
) -> Result<(), DbErr> {
    devices::Entity::insert(devices::ActiveModel {
        user_id: Set(user_id.to_string()),
        device_id: Set(device_id.to_string()),
        display_name: Set(display_name.map(str::to_owned)),
        hidden: Set(true),
        ..Default::default()
    })
    .exec_without_returning(conn)
    .await?;
    Ok(())
}

/// Synapse `get_users_whose_devices_are_cached`: remote users with a known
/// extremity whose cache is not marked stale. Used by keys' remote
/// `queryDevices` path.
pub async fn get_users_whose_devices_are_cached(
    conn: &impl ConnectionTrait,
    user_ids: &[OwnedUserId],
) -> Result<HashSet<OwnedUserId>, DbErr> {
    let extremities = get_device_list_last_stream_id_for_remotes(conn, user_ids).await?;
    let needing_resync = get_user_ids_requiring_device_list_resync(conn, Some(user_ids)).await?;
    Ok(extremities
        .into_iter()
        .filter(|(user_id, stream_id)| stream_id.is_some() && !needing_resync.contains(user_id))
        .map(|(user_id, _)| user_id)
        .collect())
}

/// Read the durable high-water mark written by the federation to-device paths.
/// The shared `to_device` sequence remains the id allocator; this singleton is
/// the restart-stable federation position exposed to queue consumers.
pub async fn get_device_federation_position(conn: &impl ConnectionTrait) -> Result<i64, DbErr> {
    let row = conn
        .query_one_raw(crate::repo::sql_stmt(
            conn.get_database_backend(),
            "SELECT stream_id FROM device_federation_position",
            vec![],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("device_federation_position is not seeded".to_owned()))?;
    row.try_get::<i64>("", "stream_id")
}

/// Advance the federation to-device high-water mark without ever moving it
/// backwards. Called in the same transaction as the inbox/outbox write.
pub async fn advance_device_federation_position(
    txn: &DatabaseTransaction,
    stream_id: i64,
) -> Result<(), DbErr> {
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "UPDATE device_federation_position \
         SET stream_id = CASE WHEN stream_id < ? THEN ? ELSE stream_id END",
        vec![stream_id.into(), stream_id.into()],
    ))
    .await?;
    Ok(())
}

/// Synapse `add_remote_messages_from_client_to_device_inbox`: queue one EDU
/// JSON object per destination. All destinations in a client batch share one
/// id from the `to_device` stream. The caller mirrors those EDUs into the
/// generic regional `federation_outbox` in the same transaction for delivery.
pub async fn add_remote_messages_from_client_to_device_inbox(
    txn: &DatabaseTransaction,
    remote_messages_by_destination: &BTreeMap<String, JsonDict>,
    writer_instance: &str,
    queued_ts: i64,
) -> Result<i64, DbErr> {
    if remote_messages_by_destination.is_empty() {
        return crate::repo::streams::stream_id_alloc::get_max_allocated(
            txn,
            crate::repo::to_device::TO_DEVICE_STREAM,
        )
        .await;
    }
    let stream_id = crate::repo::streams::stream_id_alloc::allocate_stream_ids(
        txn,
        crate::repo::to_device::TO_DEVICE_STREAM,
        1,
    )
    .await?
    .first()
    .copied()
    .ok_or_else(|| DbErr::Custom("to_device sequence returned no id".to_owned()))?;

    for (destination, edu) in remote_messages_by_destination {
        let messages_json = serde_json::to_string(edu).map_err(|e| DbErr::Json(e.to_string()))?;
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "INSERT INTO device_federation_outbox \
             (destination, stream_id, queued_ts, messages_json, instance_name) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (destination, stream_id) DO NOTHING",
            vec![
                destination.clone().into(),
                stream_id.into(),
                queued_ts.into(),
                messages_json.into(),
                writer_instance.into(),
            ],
        ))
        .await?;
    }
    advance_device_federation_position(txn, stream_id).await?;
    Ok(stream_id)
}

/// Synapse `add_messages_from_remote_to_device_inbox`: dedupe an inbound EDU
/// by `(origin, message_id)` and atomically append its local device inbox rows.
/// `Ok(None)` is a replay; `Ok(Some(stream_id))` is the first delivery.
pub async fn add_messages_from_remote_to_device_inbox(
    txn: &DatabaseTransaction,
    origin: &str,
    message_id: &str,
    local_messages_by_user_then_device: &BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, JsonDict>>,
    writer_instance: &str,
    received_ts: i64,
) -> Result<Option<i64>, DbErr> {
    let inserted = txn
        .execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "INSERT INTO device_federation_inbox \
             (origin, message_id, received_ts, instance_name) \
             VALUES (?, ?, ?, ?) ON CONFLICT (origin, message_id) DO NOTHING",
            vec![
                origin.into(),
                message_id.into(),
                received_ts.into(),
                writer_instance.into(),
            ],
        ))
        .await?;
    if inserted.rows_affected() == 0 {
        return Ok(None);
    }

    let stream_id = crate::repo::to_device::add_local_messages_from_client_to_device_inbox(
        txn,
        local_messages_by_user_then_device,
        writer_instance,
    )
    .await?;
    advance_device_federation_position(txn, stream_id).await?;
    Ok(Some(stream_id))
}

/// Journal one inbound or outbound `m.device_list_update` and its per-user
/// high-water mark. Remote stream ids are scoped by `origin`, so identical ids
/// from two servers cannot overwrite one another.
pub async fn record_device_list_federation_update(
    txn: &DatabaseTransaction,
    origin: &str,
    user_id: &UserId,
    device_id: &DeviceId,
    stream_id: i64,
    content: &JsonDict,
    instance_name: &str,
) -> Result<(), DbErr> {
    let message_json = serde_json::to_string(content).map_err(|e| DbErr::Json(e.to_string()))?;
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "INSERT INTO device_federation_stream \
         (origin, stream_id, user_id, device_id, message_json, instance_name) \
         VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT (origin, stream_id, user_id, device_id) DO NOTHING",
        vec![
            origin.into(),
            stream_id.into(),
            user_id.as_str().into(),
            device_id.as_str().into(),
            message_json.into(),
            instance_name.into(),
        ],
    ))
    .await?;
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "INSERT INTO device_federation_last_update (origin, user_id, stream_id) \
         VALUES (?, ?, ?) ON CONFLICT (origin, user_id) DO UPDATE SET \
         stream_id = excluded.stream_id \
         WHERE excluded.stream_id > device_federation_last_update.stream_id",
        vec![origin.into(), user_id.as_str().into(), stream_id.into()],
    ))
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    fn uid(s: &str) -> OwnedUserId {
        OwnedUserId::try_from(s).unwrap()
    }

    fn did(s: &str) -> OwnedDeviceId {
        OwnedDeviceId::from(s)
    }

    fn rid(s: &str) -> OwnedRoomId {
        OwnedRoomId::try_from(s).unwrap()
    }

    /// Split a simple SQL script into single statements (this domain's DDL
    /// has no semicolons outside statement terminators; comment lines are
    /// stripped first).
    fn sql_statements(script: &str) -> Vec<String> {
        let mut body = String::new();
        for line in script.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("--") {
                continue;
            }
            body.push_str(line);
            body.push('\n');
        }
        body.split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }

    async fn test_db() -> DatabaseConnection {
        let mut opts = ConnectOptions::new("sqlite::memory:");
        opts.max_connections(1).min_connections(1);
        let db = Database::connect(opts)
            .await
            .expect("connect sqlite::memory:");

        for stmt in sql_statements(include_str!("../migrations/0300_devices.sql")) {
            db.execute_unprepared(&stmt).await.expect("devices DDL");
        }

        // Cross-domain READ dependency of get_user_ids_changed: rooms-domain
        // `room_memberships` (the membership event log) and
        // `local_current_membership` (current membership only — the table
        // Synapse's `get_rooms_for_user` reads) in Synapse shape. Only the
        // columns read here are required.
        db.execute_unprepared(
            "CREATE TABLE room_memberships (
                event_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                room_id TEXT NOT NULL,
                membership TEXT NOT NULL,
                forgotten INTEGER DEFAULT 0,
                display_name TEXT,
                avatar_url TEXT
            )",
        )
        .await
        .expect("room_memberships");
        db.execute_unprepared(
            "CREATE TABLE local_current_membership (
                room_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                membership TEXT NOT NULL,
                event_stream_ordering BIGINT
            )",
        )
        .await
        .expect("local_current_membership");

        // Shared stream allocator machinery (streams domain, RESOLVED.md
        // multiwriter-gap-skip). Production DDL is 0700_streams.sql; these
        // are the documented shapes so add_device_change_to_streams can run.
        db.execute_unprepared(
            "CREATE TABLE stream_sequences (stream_name TEXT PRIMARY KEY, last_id BIGINT NOT NULL)",
        )
        .await
        .expect("stream_sequences");
        db.execute_unprepared(
            "CREATE TABLE stream_positions (
                stream_name TEXT NOT NULL,
                instance_name TEXT NOT NULL,
                stream_id BIGINT NOT NULL
            )",
        )
        .await
        .expect("stream_positions");
        db.execute_unprepared(
            "CREATE UNIQUE INDEX stream_positions_idx ON stream_positions (stream_name, instance_name)",
        )
        .await
        .expect("stream_positions unique");
        db.execute_unprepared(
            "INSERT INTO stream_sequences (stream_name, last_id) VALUES ('device_lists_stream', 0)",
        )
        .await
        .expect("seed stream_sequences");

        for file in [
            include_str!("../migrations/1000_to_device.sql"),
            include_str!("../migrations/1010_device_federation.sql"),
        ] {
            for stmt in sql_statements(file) {
                db.execute_unprepared(&stmt)
                    .await
                    .expect("device federation DDL");
            }
        }

        db
    }

    async fn insert_stream_row(db: &DatabaseConnection, stream_id: i64, user: &str, device: &str) {
        device_lists_stream::Entity::insert(device_lists_stream::ActiveModel {
            stream_id: Set(stream_id),
            user_id: Set(user.to_owned()),
            device_id: Set(device.to_owned()),
            instance_name: Set(Some("master".to_owned())),
        })
        .exec_without_returning(db)
        .await
        .unwrap();
    }

    async fn insert_change_row(
        db: &DatabaseConnection,
        stream_id: i64,
        user: &str,
        device: &str,
        room: &str,
    ) {
        device_lists_changes_in_room::Entity::insert(device_lists_changes_in_room::ActiveModel {
            user_id: Set(user.to_owned()),
            device_id: Set(device.to_owned()),
            room_id: Set(room.to_owned()),
            stream_id: Set(stream_id),
            instance_name: Set(Some("master".to_owned())),
        })
        .exec_without_returning(db)
        .await
        .unwrap();
    }

    /// A historic membership event row (`room_memberships` keeps every
    /// membership event; a leave does not remove the join row).
    async fn insert_membership(db: &DatabaseConnection, user: &str, room: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO room_memberships (event_id, user_id, sender, room_id, membership) \
             VALUES ('{user}!{room}', '{user}', '{user}', '{room}', 'join')"
        ))
        .await
        .unwrap();
    }

    /// A *current* membership row (`local_current_membership` holds one row
    /// per (user, room) — what the user is right now).
    async fn insert_current_membership(db: &DatabaseConnection, user: &str, room: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO local_current_membership (room_id, user_id, event_id, membership) \
             VALUES ('{room}', '{user}', '{user}!{room}', 'join')"
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn store_and_get_device_round_trip() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");

        assert!(
            store_device(&db, &alice, &did("A1"), Some("Alice Phone"))
                .await
                .unwrap(),
            "new device is inserted"
        );

        let row = get_device(&db, &alice, &did("A1")).await.unwrap().unwrap();
        assert_eq!(row.user_id, "@alice:example.org");
        assert_eq!(row.device_id, "A1");
        assert_eq!(row.display_name.as_deref(), Some("Alice Phone"));
        assert!(!row.hidden);

        let all = get_devices_by_user(&db, &alice).await.unwrap();
        assert_eq!(all.len(), 1);

        // Re-store is a no-op upsert: not inserted, display name untouched.
        assert!(
            !store_device(&db, &alice, &did("A1"), Some("Renamed"))
                .await
                .unwrap()
        );
        let row = get_device(&db, &alice, &did("A1")).await.unwrap().unwrap();
        assert_eq!(row.display_name.as_deref(), Some("Alice Phone"));

        // A different device for the same user is a separate row.
        assert!(store_device(&db, &alice, &did("A2"), None).await.unwrap());
        assert_eq!(get_devices_by_user(&db, &alice).await.unwrap().len(), 2);
        assert_eq!(
            get_device(&db, &alice, &did("missing")).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn store_device_rejects_hidden_reservations() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");

        reserve_hidden_device(&db, &alice, &did("PUBKEY"), Some("master signing key"))
            .await
            .unwrap();
        assert!(
            get_device(&db, &alice, &did("PUBKEY"))
                .await
                .unwrap()
                .is_none(),
            "hidden rows are invisible to CS reads"
        );

        let err = store_device(&db, &alice, &did("PUBKEY"), None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(HIDDEN_DEVICE_ERR),
            "unexpected error: {err}"
        );

        // The reservation itself is still there and still hidden.
        let hidden = devices::Entity::find()
            .filter(devices::Column::UserId.eq(alice.to_string()))
            .filter(devices::Column::DeviceId.eq("PUBKEY"))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(hidden.hidden);
    }

    #[tokio::test]
    async fn update_device_semantics() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");
        store_device(&db, &alice, &did("A1"), Some("Old"))
            .await
            .unwrap();
        reserve_hidden_device(&db, &alice, &did("H1"), None)
            .await
            .unwrap();

        // Some(name): sets the name; 1 row affected.
        assert_eq!(
            update_device(&db, &alice, &did("A1"), Some("New"))
                .await
                .unwrap(),
            1
        );
        let row = get_device(&db, &alice, &did("A1")).await.unwrap().unwrap();
        assert_eq!(row.display_name.as_deref(), Some("New"));

        // None: leaves the value alone but still reports existence.
        assert_eq!(
            update_device(&db, &alice, &did("A1"), None).await.unwrap(),
            1
        );
        let row = get_device(&db, &alice, &did("A1")).await.unwrap().unwrap();
        assert_eq!(row.display_name.as_deref(), Some("New"));

        // Missing device -> 0 rows (handler maps to NotFound).
        assert_eq!(
            update_device(&db, &alice, &did("nope"), Some("X"))
                .await
                .unwrap(),
            0
        );
        // Hidden rows are not updatable via this path.
        assert_eq!(
            update_device(&db, &alice, &did("H1"), Some("X"))
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn delete_devices_only_touches_non_hidden() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");
        store_device(&db, &alice, &did("A1"), None).await.unwrap();
        store_device(&db, &alice, &did("A2"), None).await.unwrap();
        reserve_hidden_device(&db, &alice, &did("H1"), None)
            .await
            .unwrap();

        let deleted = delete_devices(&db, &alice, &[did("A1"), did("H1"), did("A2")])
            .await
            .unwrap();
        assert_eq!(deleted, 2, "only the two non-hidden devices are deleted");
        assert_eq!(get_devices_by_user(&db, &alice).await.unwrap().len(), 0);

        // The hidden reservation survives (Synapse hidden = false filter).
        let hidden = devices::Entity::find()
            .filter(devices::Column::UserId.eq(alice.to_string()))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(hidden.hidden);
    }

    #[tokio::test]
    async fn count_devices_by_users_semantics() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");
        let bob = uid("@bob:example.org");
        store_device(&db, &alice, &did("A1"), None).await.unwrap();
        store_device(&db, &alice, &did("A2"), None).await.unwrap();
        store_device(&db, &bob, &did("B1"), None).await.unwrap();
        reserve_hidden_device(&db, &bob, &did("H1"), None)
            .await
            .unwrap();

        assert_eq!(count_devices_by_users(&db, &[]).await.unwrap(), 0);
        assert_eq!(
            count_devices_by_users(&db, &[alice.clone(), bob.clone()])
                .await
                .unwrap(),
            3,
            "hidden rows are not counted"
        );
        assert_eq!(
            count_devices_by_users(&db, std::slice::from_ref(&bob))
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn add_device_change_to_streams_round_trip() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");
        let rooms = vec![rid("!r1:example.org"), rid("!r2:example.org")];
        let devices = vec![did("A1"), did("A2")];

        let txn = db.begin().await.unwrap();
        let max =
            add_device_change_to_streams_with_instance(&txn, &alice, &devices, &rooms, "worker-1")
                .await
                .unwrap();
        txn.commit().await.unwrap();
        let max = max.expect("non-empty device list writes");

        // 2 stream rows, 2 devices x 2 rooms = 4 changes rows.
        let all = get_all_devices_changed(&db, 0, max).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0, alice);
        assert_eq!(all[0].2, 1, "ids are allocated 1, 2 for two devices");
        assert_eq!(all[1].2, 2);
        assert_eq!(max, 2);

        // (from, to] is exclusive at the bottom, inclusive at the top.
        assert_eq!(get_all_devices_changed(&db, 1, 2).await.unwrap().len(), 1);
        assert_eq!(get_all_devices_changed(&db, 2, 2).await.unwrap().len(), 0);
        assert_eq!(get_all_devices_changed(&db, 0, 1).await.unwrap().len(), 1);

        let changes = get_device_changes_for_users(&db, std::slice::from_ref(&alice), 0, max)
            .await
            .unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(
            get_device_changes_for_users(&db, &[uid("@bob:example.org")], 0, max)
                .await
                .unwrap()
                .len(),
            0
        );

        let users = get_users_whose_devices_changed(&db, std::slice::from_ref(&alice), 0, max)
            .await
            .unwrap();
        assert_eq!(users, vec![alice.clone()]);

        // A second poke supersedes the first per device: only the latest row
        // per (user, device) survives, and room rows keep their history.
        let txn = db.begin().await.unwrap();
        let max2 = add_device_change_to_streams_with_instance(
            &txn,
            &alice,
            &[did("A1")],
            &rooms,
            "worker-1",
        )
        .await
        .unwrap()
        .unwrap();
        txn.commit().await.unwrap();
        assert!(max2 > max);

        let all = get_all_devices_changed(&db, 0, max2).await.unwrap();
        assert_eq!(
            all.len(),
            2,
            "one row per (user, device): A1 superseded, A2 kept"
        );
        for (_u, device, stream_id) in &all {
            if device.as_str() == "A1" {
                assert_eq!(*stream_id, max2);
            }
        }

        // Empty device list is a no-op returning None (Synapse).
        let txn = db.begin().await.unwrap();
        assert_eq!(
            add_device_change_to_streams(&txn, &alice, &[], &rooms)
                .await
                .unwrap(),
            None
        );
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn get_user_ids_changed_combines_stream_and_room_tables() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");
        let bob = uid("@bob:example.org");
        let carol = uid("@carol:example.org");

        insert_membership(&db, alice.as_str(), "!r1:example.org").await;
        insert_membership(&db, bob.as_str(), "!r1:example.org").await;
        insert_membership(&db, carol.as_str(), "!r2:example.org").await;
        insert_current_membership(&db, alice.as_str(), "!r1:example.org").await;
        insert_current_membership(&db, bob.as_str(), "!r1:example.org").await;
        insert_current_membership(&db, carol.as_str(), "!r2:example.org").await;
        // Alice was joined to Carol's room and left: her join history remains
        // in `room_memberships`, but Synapse scopes device changes to rooms
        // the caller *currently* shares, so Carol must not leak back in.
        insert_membership(&db, alice.as_str(), "!r2:example.org").await;

        // Bob changes devices in the shared room.
        insert_stream_row(&db, 1, bob.as_str(), "B1").await;
        insert_change_row(&db, 1, bob.as_str(), "B1", "!r1:example.org").await;
        // Carol changes devices in a room Alice has left.
        insert_stream_row(&db, 2, carol.as_str(), "C1").await;
        insert_change_row(&db, 2, carol.as_str(), "C1", "!r2:example.org").await;
        // Alice's own change (in no rooms) must still show up.
        insert_stream_row(&db, 3, alice.as_str(), "A1").await;

        let changed = get_user_ids_changed(&db, &alice, 0, 10).await.unwrap();
        assert!(
            changed.contains(&alice),
            "own changes always count: {changed:?}"
        );
        assert!(changed.contains(&bob), "shared-room change: {changed:?}");
        assert!(
            !changed.contains(&carol),
            "historic joins are not current rooms: {changed:?}"
        );

        // Range: only stream 1 is visible in (0, 1].
        let changed = get_user_ids_changed(&db, &alice, 0, 1).await.unwrap();
        assert_eq!(changed.len(), 1);
        assert!(changed.contains(&bob));

        // Carol's change in the room Alice left is never reported; Alice's
        // own drop-out of the window is respected.
        let changed = get_user_ids_changed(&db, &alice, 1, 2).await.unwrap();
        assert!(!changed.contains(&alice));
        assert!(!changed.contains(&carol));
        assert!(!changed.contains(&bob));
    }

    #[tokio::test]
    async fn device_list_change_room_readers() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");
        insert_stream_row(&db, 1, alice.as_str(), "A1").await;
        insert_change_row(&db, 1, alice.as_str(), "A1", "!r1:example.org").await;
        insert_change_row(&db, 1, alice.as_str(), "A1", "!r2:example.org").await;
        insert_stream_row(&db, 5, alice.as_str(), "A2").await;
        insert_change_row(&db, 5, alice.as_str(), "A2", "!r1:example.org").await;

        let in_rooms = get_device_list_changes_in_rooms(&db, &["!r1:example.org".to_owned()], 0, 5)
            .await
            .unwrap();
        assert!(in_rooms.contains(&alice));

        let pairs = get_device_list_changes_in_room(&db, "!r1:example.org", 0)
            .await
            .unwrap();
        assert_eq!(pairs.len(), 2);

        let rooms = get_all_device_list_changes(&db, 0, 5).await.unwrap();
        assert_eq!(rooms.len(), 2);
        let rooms = get_all_device_list_changes(&db, 0, 1).await.unwrap();
        assert_eq!(rooms.len(), 2, "both rooms carry the stream-1 change");
    }

    #[tokio::test]
    async fn remote_device_list_cache_round_trip() {
        let db = test_db().await;
        let remote = uid("@carol:remote.example");
        let d1 = did("C1");
        let d2 = did("C2");

        let txn = db.begin().await.unwrap();
        let mut content1 = JsonDict::new();
        content1.insert("device_id".to_owned(), "C1".into());
        content1.insert(
            "unsigned".to_owned(),
            serde_json::json!({ "device_display_name": "Carol Phone" }),
        );
        let mut content2 = JsonDict::new();
        content2.insert("device_id".to_owned(), "C2".into());
        update_remote_device_list_cache(&txn, &remote, &[content1.clone(), content2], 42)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let rows = get_cached_devices_for_user(&db, &remote).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].display_name.as_deref(), Some("Carol Phone"));
        let rows = get_user_devices_from_cache(&db, &remote).await.unwrap();
        assert_eq!(rows.len(), 2);

        let content = get_cached_device_content(&db, &remote, &d1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(content.get("device_id").unwrap().as_str(), Some("C1"));
        assert!(
            get_cached_device_content(&db, &remote, &d2)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            get_cached_device_content_for_user(&db, &remote)
                .await
                .unwrap()
                .len(),
            2
        );

        let ext = get_device_list_last_stream_id_for_remote(&db, &remote)
            .await
            .unwrap();
        assert_eq!(
            ext.as_deref(),
            Some("42"),
            "TEXT stream id keeps the decimal form"
        );

        let map = get_device_list_last_stream_id_for_remotes(
            &db,
            &[remote.clone(), uid("@nobody:remote.example")],
        )
        .await
        .unwrap();
        assert_eq!(map[&remote].as_deref(), Some("42"));
        assert_eq!(map[&uid("@nobody:remote.example")], None);

        // Entry-level update moves the extremity and replaces content.
        let txn = db.begin().await.unwrap();
        let mut new_content = JsonDict::new();
        new_content.insert("device_id".to_owned(), "C1".into());
        new_content.insert("display_name".to_owned(), "Renamed".into());
        update_remote_device_list_cache_entry(&txn, &remote, &d1, &new_content, "43")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let rows = get_cached_devices_for_user(&db, &remote).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].display_name.as_deref(), Some("Renamed"));
        assert_eq!(
            get_device_list_last_stream_id_for_remote(&db, &remote)
                .await
                .unwrap(),
            Some("43".to_owned())
        );

        // deleted:true removes the entry and still moves the extremity.
        let txn = db.begin().await.unwrap();
        let mut tombstone = JsonDict::new();
        tombstone.insert("deleted".to_owned(), true.into());
        update_remote_device_list_cache_entry(&txn, &remote, &d1, &tombstone, "44")
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let rows = get_cached_devices_for_user(&db, &remote).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].device_id, "C2");
        assert_eq!(
            get_device_list_last_stream_id_for_remote(&db, &remote)
                .await
                .unwrap(),
            Some("44".to_owned())
        );

        // Replace-all with a fresh list drops the old rows.
        let txn = db.begin().await.unwrap();
        let mut only = JsonDict::new();
        only.insert("device_id".to_owned(), "C9".into());
        update_remote_device_list_cache(&txn, &remote, &[only], 50)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let rows = get_cached_devices_for_user(&db, &remote).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].device_id, "C9");
    }

    #[tokio::test]
    async fn remote_resync_round_trip() {
        let db = test_db().await;
        let u1 = uid("@carol:remote.example");
        let u2 = uid("@dan:remote.example");

        let txn = db.begin().await.unwrap();
        mark_remote_users_device_caches_as_stale(&txn, &[u1.clone(), u2.clone()], 1000)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let stale = get_user_ids_requiring_device_list_resync(&db, None)
            .await
            .unwrap();
        assert_eq!(stale.len(), 2);
        assert!(stale.contains(&u1) && stale.contains(&u2));

        // Filtering works; an empty list asks for nobody.
        assert_eq!(
            get_user_ids_requiring_device_list_resync(&db, Some(std::slice::from_ref(&u1)))
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            get_user_ids_requiring_device_list_resync(&db, Some(&[]))
                .await
                .unwrap()
                .is_empty()
        );

        // Re-marking keeps the original added_ts (Synapse upsert no-op).
        let txn = db.begin().await.unwrap();
        mark_remote_users_device_caches_as_stale(&txn, std::slice::from_ref(&u1), 9999)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let row = device_lists_remote_resync::Entity::find()
            .filter(device_lists_remote_resync::Column::UserId.eq(u1.to_string()))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.added_ts, 1000);

        mark_remote_user_device_cache_as_valid(&db, &u1)
            .await
            .unwrap();
        let stale = get_user_ids_requiring_device_list_resync(&db, None)
            .await
            .unwrap();
        assert_eq!(stale, HashSet::from([u2.clone()]));

        // Users with an extremity and no stale mark are "cached".
        let txn = db.begin().await.unwrap();
        upsert_remote_extremity(&txn, &u1, "7").await.unwrap();
        upsert_remote_extremity(&txn, &u2, "8").await.unwrap();
        txn.commit().await.unwrap();
        let cached = get_users_whose_devices_are_cached(&db, &[u1.clone(), u2.clone()])
            .await
            .unwrap();
        assert_eq!(cached, HashSet::from([u1.clone()]), "u2 is still stale");
    }

    #[tokio::test]
    async fn federation_outbox_uses_the_shared_to_device_stream_and_position() {
        let db = test_db().await;
        let edu = serde_json::json!({
            "sender": "@alice:example.org",
            "type": "m.room.encrypted",
            "message_id": "message-1",
            "messages": {"@bob:remote.example": {"PHONE": {"ciphertext": "x"}}},
        })
        .as_object()
        .cloned()
        .unwrap();
        let messages = BTreeMap::from([("remote.example".to_owned(), edu.clone())]);
        let txn = db.begin().await.unwrap();
        let stream_id =
            add_remote_messages_from_client_to_device_inbox(&txn, &messages, "device-writer", 1234)
                .await
                .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(stream_id, 1);
        assert_eq!(get_device_federation_position(&db).await.unwrap(), 1);
        let row = db
            .query_one_raw(crate::repo::sql_stmt(
                db.get_database_backend(),
                "SELECT destination, stream_id, queued_ts, messages_json, instance_name \
                 FROM device_federation_outbox",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<String>(0).unwrap(), "remote.example");
        assert_eq!(row.try_get_by_index::<i64>(1).unwrap(), stream_id);
        assert_eq!(row.try_get_by_index::<i64>(2).unwrap(), 1234);
        let stored: serde_json::Value =
            serde_json::from_str(&row.try_get_by_index::<String>(3).unwrap()).unwrap();
        assert_eq!(stored, serde_json::Value::Object(edu));
        assert_eq!(row.try_get_by_index::<String>(4).unwrap(), "device-writer");
    }

    #[tokio::test]
    async fn federation_inbox_dedupes_before_writing_local_messages() {
        let db = test_db().await;
        let alice = uid("@alice:example.org");
        store_device(&db, &alice, &did("PHONE"), None)
            .await
            .unwrap();
        let message = serde_json::json!({
            "type": "m.room.encrypted",
            "sender": "@bob:remote.example",
            "content": {"ciphertext": "x"},
        })
        .as_object()
        .cloned()
        .unwrap();
        let messages = BTreeMap::from([(alice, BTreeMap::from([(did("PHONE"), message)]))]);

        for expected in [Some(1), None] {
            let txn = db.begin().await.unwrap();
            let inserted = add_messages_from_remote_to_device_inbox(
                &txn,
                "remote.example",
                "message-1",
                &messages,
                "device-writer",
                1234,
            )
            .await
            .unwrap();
            txn.commit().await.unwrap();
            assert_eq!(inserted, expected);
        }

        assert_eq!(get_device_federation_position(&db).await.unwrap(), 1);
        for table in ["device_federation_inbox", "device_inbox"] {
            let row = db
                .query_one_raw(crate::repo::sql_stmt(
                    db.get_database_backend(),
                    format!("SELECT COUNT(*) FROM {table}"),
                    vec![],
                ))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.try_get_by_index::<i64>(0).unwrap(), 1, "{table}");
        }
    }

    #[tokio::test]
    async fn device_list_federation_journal_is_origin_scoped_and_monotonic() {
        let db = test_db().await;
        let remote = uid("@bob:remote.example");
        let content = serde_json::json!({"deleted": false})
            .as_object()
            .cloned()
            .unwrap();
        for (origin, stream_id) in [("remote.example", 8), ("other.example", 3)] {
            let txn = db.begin().await.unwrap();
            record_device_list_federation_update(
                &txn,
                origin,
                &remote,
                &did("PHONE"),
                stream_id,
                &content,
                "device-writer",
            )
            .await
            .unwrap();
            txn.commit().await.unwrap();
        }
        // An older replay cannot move the user's position backwards.
        let txn = db.begin().await.unwrap();
        record_device_list_federation_update(
            &txn,
            "remote.example",
            &remote,
            &did("PHONE"),
            7,
            &content,
            "device-writer",
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let rows = db
            .query_all_raw(crate::repo::sql_stmt(
                db.get_database_backend(),
                "SELECT origin, stream_id FROM device_federation_last_update ORDER BY origin",
                vec![],
            ))
            .await
            .unwrap();
        let positions: Vec<(String, i64)> = rows
            .into_iter()
            .map(|row| {
                (
                    row.try_get_by_index(0).unwrap(),
                    row.try_get_by_index(1).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            positions,
            [
                ("other.example".to_owned(), 3),
                ("remote.example".to_owned(), 8)
            ]
        );
    }
}
