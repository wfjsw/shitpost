//! Repository free functions for the `keys` domain.
//!
//! Tables: `e2e_device_keys_json`, `e2e_one_time_keys_json`,
//! `e2e_fallback_keys_json`, `e2e_cross_signing_keys`,
//! `e2e_cross_signing_signatures`, `e2e_room_keys`, `e2e_room_keys_versions`
//! (see `docs/design/schema-keys.json` and the Synapse stores
//! `storage/databases/main/end_to_end_keys.py` and
//! `storage/databases/main/e2e_room_keys.py`).
//!
//! Free functions, no `&self`, no cached handles: every function is a pure
//! function of its connection and its arguments (the stateless contract).
//! Multi-statement writes take the caller's `&DatabaseTransaction` as their
//! `&impl ConnectionTrait` argument, so the caller composes the transaction.
//!
//! JSON storage: `key_json` / `keydata` / `session_data` / `auth_data` are
//! TEXT columns holding JSON text (Synapse parity). The API takes and returns
//! decoded [`JsonDict`] / [`JsonValue`].
//!
//! Error seam: "not found" surfaces as [`DbErr::RecordNotFound`] so handlers
//! map it to 404 (`ApiError::not_found`); malformed stored JSON surfaces as
//! [`DbErr::Custom`].
//!
//! Extra functions beyond `schema-keys.json`'s repo list (the ops layer may
//! need them; under-provisioning is a later blocker):
//! * [`set_e2e_cross_signing_key_with_instance`] — writes `instance_name`.
//! * [`reserve_cross_signing_device_id`] — the devices-namespace reservation
//!   Synapse composes in `_set_e2e_cross_signing_key_txn` (also called from
//!   [`set_e2e_cross_signing_key`]).
//! * [`claim_e2e_one_time_keys_with_missing`] — Synapse's `(results, missing)`
//!   pair; the design's [`claim_e2e_one_time_keys`] drops the missing list.
//! * [`count_e2e_one_time_keys_with_fallbacks`] — the folded
//!   `one_time_key_counts` reading of the design's purpose line.
//! * [`get_e2e_room_keys_cs`] — the nested `{"rooms": ...}` body of
//!   `GET /room_keys/keys`, exactly as Synapse's store builds it.
//! * [`put_e2e_room_key`] — race-safe upsert of one session's backup row.
//! * [`get_e2e_cross_signing_key_changes`] — `(stream_id, user_id)` rows in a
//!   cross-signing stream window (`/keys/changes` seam).

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{
    e2e_cross_signing_keys, e2e_cross_signing_signatures, e2e_device_keys_json,
    e2e_fallback_keys_json, e2e_one_time_keys_json, e2e_room_keys, e2e_room_keys_versions,
    user_signature_stream,
};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbBackend, DbErr, EntityTrait, ExprTrait,
    IntoActiveModel, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set, Value,
};
use shitpost_core::types::{DeviceKeysRow, JsonDict, JsonValue, RoomKey, SignatureListItem};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// `user_id -> device_id -> { "algorithm:key_id": key_json }` — the shape
/// `POST /keys/claim` returns (one level of nesting is added by the handler).
pub type ClaimedKeys = HashMap<String, HashMap<String, JsonDict>>;

/// `(user_id, device_id, algorithm) -> number of keys NOT claimed` —
/// Synapse's `missing` list folded into a map.
pub type MissingKeyCounts = HashMap<(String, String, String), u32>;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn dict_value(d: &JsonDict) -> JsonValue {
    JsonValue::Object(d.clone())
}

fn parse_json_text(s: &str) -> Result<JsonValue, DbErr> {
    serde_json::from_str(s)
        .map_err(|e| DbErr::Custom(format!("corrupt JSON in e2e keys table: {e}")))
}

fn json_text(v: &JsonValue) -> Result<String, DbErr> {
    serde_json::to_string(v).map_err(|e| DbErr::Custom(format!("cannot encode e2e key JSON: {e}")))
}

fn dict_from_value(v: JsonValue) -> Result<JsonDict, DbErr> {
    match v {
        JsonValue::Object(m) => Ok(m),
        _ => Err(DbErr::Custom(
            "expected a JSON object in e2e keys table".to_owned(),
        )),
    }
}

/// String field of a JSON object; `DbErr::Custom` when absent or not a string.
fn dict_str(d: &JsonDict, key: &str) -> Result<String, DbErr> {
    d.get(key)
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| DbErr::Custom(format!("missing JSON string field {key:?}")))
}

/// Bound-parameter placeholder for 0-based index `i` (1-based `$n` on
/// PostgreSQL, `?` elsewhere).
fn ph(backend: DbBackend, i: usize) -> String {
    match backend {
        DbBackend::Postgres => format!("${}", i + 1),
        _ => "?".to_owned(),
    }
}

fn str_values(items: &[String]) -> Vec<Value> {
    items.iter().map(|s| s.clone().into()).collect()
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The "not found" seam: handlers map this to 404 (`ApiError::not_found`).
fn not_found(what: &str) -> DbErr {
    DbErr::RecordNotFound(what.to_owned())
}

// ---------------------------------------------------------------------------
// device keys (e2e_device_keys_json)
// ---------------------------------------------------------------------------

/// Stores device keys for a device. Returns whether there was a change, i.e.
/// `false` is the no-op upload-suppression case (Synapse
/// `_set_e2e_device_keys_txn`: compare against the stored JSON, upsert only
/// when different). `time_now` is the Unix-ms timestamp to record.
pub async fn set_e2e_device_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    time_now: i64,
    device_keys: &JsonDict,
) -> Result<bool, DbErr> {
    let new_value = dict_value(device_keys);
    let new_key_json = json_text(&new_value)?;

    let existing = e2e_device_keys_json::Entity::find()
        .filter(e2e_device_keys_json::Column::UserId.eq(user_id))
        .filter(e2e_device_keys_json::Column::DeviceId.eq(device_id))
        .one(db)
        .await?;
    if let Some(row) = existing
        && parse_json_text(&row.key_json)? == new_value
    {
        return Ok(false);
    }

    let model = e2e_device_keys_json::ActiveModel {
        user_id: Set(user_id.to_owned()),
        device_id: Set(device_id.to_owned()),
        ts_added_ms: Set(time_now),
        key_json: Set(new_key_json),
    };
    e2e_device_keys_json::Entity::insert(model)
        .on_conflict(
            OnConflict::columns([
                e2e_device_keys_json::Column::UserId,
                e2e_device_keys_json::Column::DeviceId,
            ])
            .update_columns([
                e2e_device_keys_json::Column::TsAddedMs,
                e2e_device_keys_json::Column::KeyJson,
            ])
            .to_owned(),
        )
        .exec(db)
        .await?;
    Ok(true)
}

/// Visible (non-hidden) devices of the given users, with display names.
/// Cross-domain read of `devices` (owned by the devices domain) — hidden rows
/// are cross-signing-key namespace reservations and are excluded, matching
/// Synapse's `NOT d.hidden` join in `_get_e2e_device_keys`.
async fn visible_devices(
    db: &impl ConnectionTrait,
    user_ids: &[String],
) -> Result<HashMap<(String, String), Option<String>>, DbErr> {
    let mut map: HashMap<(String, String), Option<String>> = HashMap::new();
    if user_ids.is_empty() {
        return Ok(map);
    }
    let backend = db.get_database_backend();
    for chunk in user_ids.chunks(512) {
        let list = (0..chunk.len())
            .map(|i| ph(backend, i))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT user_id, device_id, display_name FROM devices \
             WHERE user_id IN ({list}) AND NOT hidden"
        );
        let stmt = crate::repo::sql_stmt(backend, sql, str_values(chunk));
        for row in db.query_all_raw(stmt).await? {
            let user_id: String = row.try_get_by(0)?;
            let device_id: String = row.try_get_by(1)?;
            let display_name: Option<String> = row.try_get_by(2)?;
            map.insert((user_id, device_id), display_name);
        }
    }
    Ok(map)
}

/// Self-signing-key signatures over the given devices (Synapse folds only
/// signatures made by the device owner: `_get_e2e_cross_signing_signatures_for_devices`
/// constrains `user_id = target_user_id`).
async fn self_signatures_for(
    db: &impl ConnectionTrait,
    user_id: &str,
    devices: &[(String, String)],
) -> Result<HashMap<(String, String), JsonDict>, DbErr> {
    let mut out: HashMap<(String, String), JsonDict> = HashMap::new();
    if devices.is_empty() {
        return Ok(out);
    }
    let backend = db.get_database_backend();
    let device_ids: Vec<String> = devices.iter().map(|(_, d)| d.clone()).collect();
    for chunk in device_ids.chunks(512) {
        let list = (0..chunk.len())
            .map(|i| ph(backend, i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT key_id, target_device_id, signature FROM e2e_cross_signing_signatures \
             WHERE user_id = {} AND target_user_id = {} AND target_device_id IN ({list})",
            ph(backend, 0),
            ph(backend, 1),
        );
        let mut values: Vec<Value> = vec![user_id.to_owned().into(), user_id.to_owned().into()];
        values.extend(str_values(chunk));
        let stmt = crate::repo::sql_stmt(backend, sql, values);
        for row in db.query_all_raw(stmt).await? {
            let key_id: String = row.try_get_by(0)?;
            let target_device_id: String = row.try_get_by(1)?;
            let signature: String = row.try_get_by(2)?;
            let entry = out
                .entry((user_id.to_owned(), target_device_id))
                .or_default();
            let signer = entry
                .entry(user_id.to_owned())
                .or_insert_with(|| JsonValue::Object(JsonDict::new()));
            if let JsonValue::Object(signer) = signer {
                signer.insert(key_id, JsonValue::String(signature));
            }
        }
    }
    Ok(out)
}

/// Core fetch of device key rows for a `(user_id, Option<device_id>)` list
/// (`None` device = every device of that user), joined against visible
/// `devices` rows as Synapse does. Returns the stored rows plus the display
/// name (may be `None`).
async fn fetch_device_key_rows(
    db: &impl ConnectionTrait,
    query_list: impl IntoIterator<Item = (String, Option<String>)>,
) -> Result<HashMap<(String, String), (e2e_device_keys_json::Model, Option<String>)>, DbErr> {
    let mut users: Vec<String> = Vec::new();
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (user_id, device_id) in query_list {
        match device_id {
            None => users.push(user_id),
            Some(device_id) => pairs.push((user_id, device_id)),
        }
    }
    if users.is_empty() && pairs.is_empty() {
        return Ok(HashMap::new());
    }

    let mut all_users: Vec<String> = users.clone();
    all_users.extend(pairs.iter().map(|(u, _)| u.clone()));
    all_users.sort();
    all_users.dedup();
    let devices = visible_devices(db, &all_users).await?;

    let mut rows: Vec<e2e_device_keys_json::Model> = Vec::new();
    if !users.is_empty() {
        rows.extend(
            e2e_device_keys_json::Entity::find()
                .filter(e2e_device_keys_json::Column::UserId.is_in(users))
                .all(db)
                .await?,
        );
    }
    if !pairs.is_empty() {
        let mut cond = Condition::any();
        for (user_id, device_id) in &pairs {
            cond = cond.add(
                e2e_device_keys_json::Column::UserId
                    .eq(user_id.clone())
                    .and(e2e_device_keys_json::Column::DeviceId.eq(device_id.clone())),
            );
        }
        rows.extend(
            e2e_device_keys_json::Entity::find()
                .filter(cond)
                .all(db)
                .await?,
        );
    }

    let mut out = HashMap::new();
    for row in rows {
        let key = (row.user_id.clone(), row.device_id.clone());
        if let Some(display_name) = devices.get(&key) {
            out.insert(key, (row, display_name.clone()));
        }
    }
    Ok(out)
}

fn group_by_user(devices: &[(String, String)]) -> Vec<(String, Vec<(String, String)>)> {
    let mut by_user: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for (u, d) in devices {
        by_user
            .entry(u.clone())
            .or_default()
            .push((u.clone(), d.clone()));
    }
    let mut out: Vec<(String, Vec<(String, String)>)> = by_user.into_iter().collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Fetch device `key_json` plus the owner's cross-signing signatures for a
/// list of `(user_id, device_id?)` pairs (`None` = all devices of the user).
/// Backs `query_local_devices` / `queryKeys`. Hidden devices are excluded.
///
/// `DeviceKeysRow.signatures` holds the signature block
/// (`{signer: {key_id: signature}}`) folded in from
/// `e2e_cross_signing_signatures`, exactly as Synapse's
/// `get_e2e_device_keys_and_signatures` does.
pub async fn get_e2e_device_keys_and_signatures(
    db: &impl ConnectionTrait,
    query_list: impl IntoIterator<Item = (String, Option<String>)>,
) -> Result<HashMap<(String, String), DeviceKeysRow>, DbErr> {
    let fetched = fetch_device_key_rows(db, query_list).await?;
    let device_keys: Vec<(String, String)> = fetched.keys().cloned().collect();
    let mut signatures: HashMap<(String, String), JsonDict> = HashMap::new();
    for (user_id, devices) in group_by_user(&device_keys) {
        signatures.extend(self_signatures_for(db, &user_id, &devices).await?);
    }

    let mut out = HashMap::new();
    for ((user_id, device_id), (row, _display)) in fetched {
        let key_json = parse_json_text(&row.key_json)?;
        let sigs = signatures
            .get(&(user_id.clone(), device_id.clone()))
            .cloned()
            .unwrap_or_default();
        out.insert(
            (user_id, device_id),
            DeviceKeysRow {
                user_id: row.user_id,
                device_id: row.device_id,
                ts_added_ms: row.ts_added_ms,
                key_json,
                signatures: JsonValue::Object(sigs),
            },
        );
    }
    Ok(out)
}

/// CS-shaped `device_keys` map: `key_json` with `signatures` folded in and an
/// `unsigned` block carrying `device_display_name` (Synapse
/// `get_e2e_device_keys_for_cs_api`). Keyed by `(user_id, device_id)` — the
/// handler re-nests it under `user_id`.
pub async fn get_e2e_device_keys_for_cs_api(
    db: &impl ConnectionTrait,
    query_list: impl IntoIterator<Item = (String, Option<String>)>,
) -> Result<HashMap<(String, String), JsonDict>, DbErr> {
    let fetched = fetch_device_key_rows(db, query_list).await?;
    let device_keys: Vec<(String, String)> = fetched.keys().cloned().collect();
    let mut signatures: HashMap<(String, String), JsonDict> = HashMap::new();
    for (user_id, devices) in group_by_user(&device_keys) {
        signatures.extend(self_signatures_for(db, &user_id, &devices).await?);
    }

    let mut out = HashMap::new();
    for ((user_id, device_id), (row, display_name)) in fetched {
        let mut r = dict_from_value(parse_json_text(&row.key_json)?)?;
        if let Some(sigs) = signatures.get(&(user_id.clone(), device_id.clone())) {
            // Fold into whatever `signatures` the upload carried (Synapse's
            // setdefault walk), never clobbering an existing entry.
            let block = r
                .entry("signatures".to_owned())
                .or_insert_with(|| JsonValue::Object(JsonDict::new()));
            if let JsonValue::Object(block) = block {
                for (signer, keyed) in sigs {
                    let signer_block = block
                        .entry(signer.clone())
                        .or_insert_with(|| JsonValue::Object(JsonDict::new()));
                    if let (JsonValue::Object(signer_block), JsonValue::Object(keyed)) =
                        (signer_block, keyed)
                    {
                        for (key_id, sig) in keyed {
                            signer_block
                                .entry(key_id.clone())
                                .or_insert_with(|| sig.clone());
                        }
                    }
                }
            }
        }
        let mut unsigned = JsonDict::new();
        if let Some(display_name) = display_name {
            unsigned.insert(
                "device_display_name".to_owned(),
                JsonValue::String(display_name),
            );
        }
        r.insert("unsigned".to_owned(), JsonValue::Object(unsigned));
        out.insert((user_id, device_id), r);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// one-time keys (e2e_one_time_keys_json)
// ---------------------------------------------------------------------------

/// Insert one-time keys `(algorithm, key_id, key_json)` for a device.
/// Duplicate `(user_id, device_id, algorithm, key_id)` rows are ignored
/// (upload-suppression — the design's no-op semantics; the spec discards
/// re-uploaded one-time keys).
pub async fn add_e2e_one_time_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    time_now: i64,
    keys: impl IntoIterator<Item = (String, String, JsonDict)>,
) -> Result<(), DbErr> {
    // Last entry wins for a repeated (algorithm, key_id) inside one upload.
    let mut seen: HashMap<(String, String), JsonDict> = HashMap::new();
    for (algorithm, key_id, key_json) in keys {
        seen.insert((algorithm, key_id), key_json);
    }
    if seen.is_empty() {
        return Ok(());
    }
    let mut models = Vec::with_capacity(seen.len());
    for ((algorithm, key_id), key_json) in seen {
        models.push(
            e2e_one_time_keys_json::Model {
                user_id: user_id.to_owned(),
                device_id: device_id.to_owned(),
                algorithm,
                key_id,
                ts_added_ms: time_now,
                key_json: json_text(&dict_value(&key_json))?,
            }
            .into_active_model(),
        );
    }
    // TryInsert: a re-uploaded (user, device, algorithm, key_id) is skipped
    // (upload-suppression) instead of surfacing RecordNotInserted.
    e2e_one_time_keys_json::Entity::insert_many(models)
        .on_conflict_do_nothing_on([
            e2e_one_time_keys_json::Column::UserId,
            e2e_one_time_keys_json::Column::DeviceId,
            e2e_one_time_keys_json::Column::Algorithm,
            e2e_one_time_keys_json::Column::KeyId,
        ])
        .exec(db)
        .await?;
    Ok(())
}

/// Per-algorithm one-time-key counts for a device. `signed_curve25519` is
/// always present (seeded at 0) so clients always see a count for it.
///
/// Synapse parity: OTK counts only — unused fallback keys are a separate
/// surface ([`get_e2e_unused_fallback_key_types`]); see
/// [`count_e2e_one_time_keys_with_fallbacks`] for the folded form.
pub async fn count_e2e_one_time_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
) -> Result<HashMap<String, i32>, DbErr> {
    let backend = db.get_database_backend();
    let sql = format!(
        "SELECT algorithm, COUNT(key_id) FROM e2e_one_time_keys_json \
         WHERE user_id = {} AND device_id = {} GROUP BY algorithm",
        ph(backend, 0),
        ph(backend, 1),
    );
    let stmt = crate::repo::sql_stmt(
        backend,
        sql,
        vec![user_id.to_owned().into(), device_id.to_owned().into()],
    );
    let mut result: HashMap<String, i32> = HashMap::new();
    result.insert("signed_curve25519".to_owned(), 0);
    for row in db.query_all_raw(stmt).await? {
        let algorithm: String = row.try_get_by(0)?;
        let count: i64 = row.try_get_by(1)?;
        result.insert(algorithm, count as i32);
    }
    Ok(result)
}

/// [`count_e2e_one_time_keys`] plus one per unused fallback key type — the
/// `(plus unused fallback keys)` reading of `one_time_key_counts` in
/// `schema-keys.json`. Synapse's `POST /keys/upload` response does **not**
/// fold (handlers/e2e_keys.py:899); `/sync` reports the fallback types
/// separately (handlers/sync.py:443-452). Handlers pick the shape they need.
pub async fn count_e2e_one_time_keys_with_fallbacks(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
) -> Result<HashMap<String, i32>, DbErr> {
    let mut counts = count_e2e_one_time_keys(db, user_id, device_id).await?;
    for algorithm in get_e2e_unused_fallback_key_types(db, user_id, device_id).await? {
        *counts.entry(algorithm).or_insert(0) += 1;
    }
    Ok(counts)
}

/// Read specific one-time keys without claiming them (Synapse
/// `get_e2e_one_time_keys`). Returns `key_id -> key_json` for the given
/// algorithm.
pub async fn get_e2e_one_time_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    algorithm: &str,
    key_ids: impl IntoIterator<Item = &str>,
) -> Result<HashMap<String, JsonDict>, DbErr> {
    let ids: Vec<String> = key_ids.into_iter().map(str::to_owned).collect();
    let mut out = HashMap::new();
    if ids.is_empty() {
        return Ok(out);
    }
    let rows = e2e_one_time_keys_json::Entity::find()
        .filter(e2e_one_time_keys_json::Column::UserId.eq(user_id))
        .filter(e2e_one_time_keys_json::Column::DeviceId.eq(device_id))
        .filter(e2e_one_time_keys_json::Column::Algorithm.eq(algorithm))
        .filter(e2e_one_time_keys_json::Column::KeyId.is_in(ids))
        .all(db)
        .await?;
    for row in rows {
        out.insert(
            row.key_id,
            dict_from_value(parse_json_text(&row.key_json)?)?,
        );
    }
    Ok(out)
}

/// Atomically claim the oldest one-time keys (`ORDER BY ts_added_ms`, Synapse
/// FIFO) for `(user_id, device_id, algorithm, count)` entries. The design's
/// signature: `user -> device -> { "algorithm:key_id": key_json }`; use
/// [`claim_e2e_one_time_keys_with_missing`] for the shortfall.
///
/// Backend split (Synapse `claim_e2e_one_time_keys`):
/// * Postgres — one `DELETE ... RETURNING` over a windowed CTE.
/// * SQLite / MySQL — SELECT-then-DELETE; each candidate is deleted by its
///   unique key and counted, so a concurrent claimer can never hand out the
///   same key twice (the delete's affected-row count is the claim).
pub async fn claim_e2e_one_time_keys(
    db: &impl ConnectionTrait,
    query_list: impl IntoIterator<Item = (String, String, String, u32)>,
) -> Result<ClaimedKeys, DbErr> {
    Ok(claim_e2e_one_time_keys_with_missing(db, query_list)
        .await?
        .0)
}

/// [`claim_e2e_one_time_keys`] plus Synapse's `missing` map:
/// `(user_id, device_id, algorithm) -> number of keys that could not be
/// claimed`. Repeated query entries for the same triple: the last `count`
/// wins (Synapse builds its working map the same way).
pub async fn claim_e2e_one_time_keys_with_missing(
    db: &impl ConnectionTrait,
    query_list: impl IntoIterator<Item = (String, String, String, u32)>,
) -> Result<(ClaimedKeys, MissingKeyCounts), DbErr> {
    let mut order: Vec<(String, String, String)> = Vec::new();
    let mut counts: HashMap<(String, String, String), u32> = HashMap::new();
    for (user_id, device_id, algorithm, count) in query_list {
        let key = (user_id, device_id, algorithm);
        if !counts.contains_key(&key) {
            order.push(key.clone());
        }
        counts.insert(key, count);
    }
    let mut results: ClaimedKeys = HashMap::new();
    let mut missing: MissingKeyCounts = HashMap::new();
    if order.is_empty() {
        return Ok((results, missing));
    }

    let backend = db.get_database_backend();
    if backend == DbBackend::Postgres {
        let mut values: Vec<Value> = Vec::new();
        let mut tuples = Vec::new();
        for (user_id, device_id, algorithm) in &order {
            let want = counts
                .get(&(user_id.clone(), device_id.clone(), algorithm.clone()))
                .copied()
                .unwrap_or(0);
            let n = values.len();
            tuples.push(format!(
                "({}::text, {}::text, {}::text, {}::bigint)",
                ph(backend, n),
                ph(backend, n + 1),
                ph(backend, n + 2),
                ph(backend, n + 3),
            ));
            values.push(user_id.clone().into());
            values.push(device_id.clone().into());
            values.push(algorithm.clone().into());
            values.push((want as i64).into());
        }
        let sql = format!(
            "WITH claims(user_id, device_id, algorithm, claim_count) AS (VALUES {}), \
             ranked_keys AS (\
               SELECT user_id, device_id, algorithm, key_id, claim_count, \
                      ROW_NUMBER() OVER (PARTITION BY user_id, device_id, algorithm ORDER BY ts_added_ms) AS r \
               FROM e2e_one_time_keys_json JOIN claims USING (user_id, device_id, algorithm)\
             ) \
             DELETE FROM e2e_one_time_keys_json \
             WHERE (user_id, device_id, algorithm, key_id) IN (\
               SELECT user_id, device_id, algorithm, key_id FROM ranked_keys WHERE r <= claim_count\
             ) \
             RETURNING user_id, device_id, algorithm, key_id, key_json",
            tuples.join(", ")
        );
        let stmt = crate::repo::sql_stmt(backend, sql, values);
        for row in db.query_all_raw(stmt).await? {
            let user_id: String = row.try_get_by(0)?;
            let device_id: String = row.try_get_by(1)?;
            let algorithm: String = row.try_get_by(2)?;
            let key_id: String = row.try_get_by(3)?;
            let key_json: String = row.try_get_by(4)?;
            results
                .entry(user_id)
                .or_default()
                .entry(device_id)
                .or_default()
                .insert(format!("{algorithm}:{key_id}"), parse_json_text(&key_json)?);
        }
    } else {
        for (user_id, device_id, algorithm) in &order {
            let want = counts
                .get(&(user_id.clone(), device_id.clone(), algorithm.clone()))
                .copied()
                .unwrap_or(0);
            let candidates = e2e_one_time_keys_json::Entity::find()
                .filter(e2e_one_time_keys_json::Column::UserId.eq(user_id))
                .filter(e2e_one_time_keys_json::Column::DeviceId.eq(device_id))
                .filter(e2e_one_time_keys_json::Column::Algorithm.eq(algorithm))
                .order_by_asc(e2e_one_time_keys_json::Column::TsAddedMs)
                .limit(want as u64)
                .all(db)
                .await?;
            let mut claimed = 0u32;
            for row in candidates {
                // DELETE by unique key; affected-rows is the claim ticket, so
                // a concurrent claimer of the same row simply loses this one.
                let res = e2e_one_time_keys_json::Entity::delete_many()
                    .filter(e2e_one_time_keys_json::Column::UserId.eq(user_id))
                    .filter(e2e_one_time_keys_json::Column::DeviceId.eq(device_id))
                    .filter(e2e_one_time_keys_json::Column::Algorithm.eq(algorithm))
                    .filter(e2e_one_time_keys_json::Column::KeyId.eq(&row.key_id))
                    .exec(db)
                    .await?;
                if res.rows_affected != 1 {
                    continue;
                }
                claimed += 1;
                results
                    .entry(user_id.clone())
                    .or_default()
                    .entry(device_id.clone())
                    .or_default()
                    .insert(
                        format!("{}:{}", algorithm, row.key_id),
                        parse_json_text(&row.key_json)?,
                    );
            }
            if claimed < want {
                missing.insert(
                    (user_id.clone(), device_id.clone(), algorithm.clone()),
                    want - claimed,
                );
            }
        }
    }

    if backend == DbBackend::Postgres {
        for (user_id, device_id, algorithm) in &order {
            let want = counts
                .get(&(user_id.clone(), device_id.clone(), algorithm.clone()))
                .copied()
                .unwrap_or(0);
            let prefix = format!("{algorithm}:");
            let got = results
                .get(user_id)
                .and_then(|d| d.get(device_id))
                .map(|k| k.keys().filter(|id| id.starts_with(&prefix)).count() as u32)
                .unwrap_or(0);
            if got < want {
                missing.insert(
                    (user_id.clone(), device_id.clone(), algorithm.clone()),
                    want - got,
                );
            }
        }
    }

    Ok((results, missing))
}

// ---------------------------------------------------------------------------
// fallback keys (e2e_fallback_keys_json)
// ---------------------------------------------------------------------------

/// Claim the fallback key of each `(user_id, device_id, algorithm)` entry and
/// optionally mark it used (`used = used OR mark_as_used`, Synapse
/// `_claim_e2e_fallback_keys_*`). A fallback key is returned even if it was
/// already used (Synapse parity) — "unused" only gates `one_time_key_counts`.
/// Returns `user -> device -> { "algorithm:key_id": key_json }`; entries only
/// for devices that actually had a fallback key.
pub async fn claim_e2e_fallback_keys(
    db: &impl ConnectionTrait,
    query_list: impl IntoIterator<Item = (String, String, String, bool)>,
) -> Result<ClaimedKeys, DbErr> {
    let mut results: ClaimedKeys = HashMap::new();
    for (user_id, device_id, algorithm, mark_as_used) in query_list {
        let row = e2e_fallback_keys_json::Entity::find()
            .filter(e2e_fallback_keys_json::Column::UserId.eq(&user_id))
            .filter(e2e_fallback_keys_json::Column::DeviceId.eq(&device_id))
            .filter(e2e_fallback_keys_json::Column::Algorithm.eq(&algorithm))
            .one(db)
            .await?;
        let Some(row) = row else {
            continue;
        };
        if mark_as_used && !row.used {
            e2e_fallback_keys_json::Entity::update_many()
                .filter(e2e_fallback_keys_json::Column::UserId.eq(&user_id))
                .filter(e2e_fallback_keys_json::Column::DeviceId.eq(&device_id))
                .filter(e2e_fallback_keys_json::Column::Algorithm.eq(&algorithm))
                .filter(e2e_fallback_keys_json::Column::KeyId.eq(&row.key_id))
                .set(e2e_fallback_keys_json::ActiveModel {
                    used: Set(true),
                    ..Default::default()
                })
                .exec(db)
                .await?;
        }
        results
            .entry(user_id)
            .or_default()
            .entry(device_id)
            .or_default()
            .insert(
                format!("{algorithm}:{}", row.key_id),
                parse_json_text(&row.key_json)?,
            );
    }
    Ok(results)
}

/// Replace fallback keys for a device. `fallback_keys` maps `"{algorithm}:{key_id}"`
/// to the key object (the CS `fallback_keys` upload block). At most one live
/// row per algorithm: a changed key replaces the row and resets `used = false`;
/// an unchanged key is a no-op so a re-upload never resurrects a used
/// fallback (Synapse `_set_e2e_fallback_keys_txn`).
pub async fn set_e2e_fallback_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    fallback_keys: &JsonDict,
) -> Result<(), DbErr> {
    for (full_key_id, fallback_key) in fallback_keys {
        let Some((algorithm, key_id)) = full_key_id.split_once(':') else {
            return Err(DbErr::Custom(format!(
                "fallback key id {full_key_id:?} must be \"algorithm:key_id\""
            )));
        };
        let existing = e2e_fallback_keys_json::Entity::find()
            .filter(e2e_fallback_keys_json::Column::UserId.eq(user_id))
            .filter(e2e_fallback_keys_json::Column::DeviceId.eq(device_id))
            .filter(e2e_fallback_keys_json::Column::Algorithm.eq(algorithm))
            .one(db)
            .await?;
        if let Some(row) = existing
            && parse_json_text(&row.key_json)? == *fallback_key
        {
            continue;
        }
        let model = e2e_fallback_keys_json::ActiveModel {
            user_id: Set(user_id.to_owned()),
            device_id: Set(device_id.to_owned()),
            algorithm: Set(algorithm.to_owned()),
            key_id: Set(key_id.to_owned()),
            key_json: Set(json_text(fallback_key)?),
            used: Set(false),
        };
        e2e_fallback_keys_json::Entity::insert(model)
            .on_conflict(
                OnConflict::columns([
                    e2e_fallback_keys_json::Column::UserId,
                    e2e_fallback_keys_json::Column::DeviceId,
                    e2e_fallback_keys_json::Column::Algorithm,
                ])
                .update_columns([
                    e2e_fallback_keys_json::Column::KeyId,
                    e2e_fallback_keys_json::Column::KeyJson,
                    e2e_fallback_keys_json::Column::Used,
                ])
                .to_owned(),
            )
            .exec(db)
            .await?;
    }
    Ok(())
}

/// Algorithm types with an unused fallback key (for `one_time_key_counts` /
/// `/sync`'s `device_unused_fallback_key_types`).
pub async fn get_e2e_unused_fallback_key_types(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = e2e_fallback_keys_json::Entity::find()
        .filter(e2e_fallback_keys_json::Column::UserId.eq(user_id))
        .filter(e2e_fallback_keys_json::Column::DeviceId.eq(device_id))
        .filter(e2e_fallback_keys_json::Column::Used.eq(false))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|r| r.algorithm).collect())
}

// ---------------------------------------------------------------------------
// lifecycle
// ---------------------------------------------------------------------------

/// Mark a formerly dehydrated device's identity keys as an ordinary device's
/// keys, preserving the key row and its original timestamp. Returns whether a
/// key row was changed. The caller removes the `dehydrated_devices` metadata in
/// the same transaction; one-time keys, fallback keys, and the to-device
/// backlog deliberately survive rehydration.
pub async fn mark_e2e_device_rehydrated(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
) -> Result<bool, DbErr> {
    let Some(row) = e2e_device_keys_json::Entity::find()
        .filter(e2e_device_keys_json::Column::UserId.eq(user_id))
        .filter(e2e_device_keys_json::Column::DeviceId.eq(device_id))
        .one(db)
        .await?
    else {
        return Ok(false);
    };
    let mut keys = dict_from_value(parse_json_text(&row.key_json)?)?;
    if keys.get("dehydrated").and_then(JsonValue::as_bool) == Some(false) {
        return Ok(false);
    }
    keys.insert("dehydrated".to_owned(), JsonValue::Bool(false));
    let model = e2e_device_keys_json::ActiveModel {
        user_id: Set(row.user_id),
        device_id: Set(row.device_id),
        key_json: Set(json_text(&dict_value(&keys))?),
        ..Default::default()
    };
    e2e_device_keys_json::Entity::update(model).exec(db).await?;
    Ok(true)
}

/// Delete the device keys, one-time keys, and fallback keys of one device
/// (device deletion / account deactivation), plus the `dehydrated_devices`
/// row when this device was the user's dehydrated device. Call inside the
/// caller's transaction together with the `devices` delete.
pub async fn delete_e2e_keys_by_device(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
) -> Result<(), DbErr> {
    e2e_device_keys_json::Entity::delete_many()
        .filter(e2e_device_keys_json::Column::UserId.eq(user_id))
        .filter(e2e_device_keys_json::Column::DeviceId.eq(device_id))
        .exec(db)
        .await?;
    e2e_one_time_keys_json::Entity::delete_many()
        .filter(e2e_one_time_keys_json::Column::UserId.eq(user_id))
        .filter(e2e_one_time_keys_json::Column::DeviceId.eq(device_id))
        .exec(db)
        .await?;
    e2e_fallback_keys_json::Entity::delete_many()
        .filter(e2e_fallback_keys_json::Column::UserId.eq(user_id))
        .filter(e2e_fallback_keys_json::Column::DeviceId.eq(device_id))
        .exec(db)
        .await?;
    crate::repo::dehydrated_devices::delete_dehydrated_device_by_device_id(db, user_id, device_id)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// cross-signing keys (e2e_cross_signing_keys)
// ---------------------------------------------------------------------------

/// Reserve a device-namespace id for a cross-signing public key.
///
/// Synapse's `_set_e2e_cross_signing_key_txn` inserts a `devices` row with
/// `hidden = true` and `display_name = "{key_type} signing key"` so a real
/// device can never take the pubkey as its device id. The write belongs to
/// the devices domain (docs/design/placement.json cross_domain_contracts:
/// "devices -> keys: hidden=true reservations for cross-signing pubkey device
/// ids"); it is kept here, in one labelled helper, because
/// `schema-devices.json` exposes no reservation function yet and the
/// composition must run in the same transaction as the key insert. Callers
/// pass local users only (the CS path; Synapse gates on `is_mine_id`).
///
/// * row missing → insert the hidden reservation
/// * row hidden → no-op (idempotent re-upload of the same pubkey)
/// * row visible → error: the namespace is taken by a real device
pub async fn reserve_cross_signing_device_id(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_id: &str,
    key_type: &str,
) -> Result<(), DbErr> {
    let backend = db.get_database_backend();
    let select = format!(
        "SELECT hidden FROM devices WHERE user_id = {} AND device_id = {}",
        ph(backend, 0),
        ph(backend, 1),
    );
    let stmt = crate::repo::sql_stmt(
        backend,
        select,
        vec![user_id.to_owned().into(), device_id.to_owned().into()],
    );
    match db.query_one_raw(stmt).await? {
        Some(row) => {
            let hidden: bool = row.try_get_by(0)?;
            if hidden {
                Ok(())
            } else {
                Err(DbErr::Custom(format!(
                    "device id {device_id:?} is already taken by a non-hidden device"
                )))
            }
        }
        None => {
            let display_name = format!("{key_type} signing key");
            let insert = format!(
                "INSERT INTO devices (user_id, device_id, display_name, hidden) VALUES ({}, {}, {}, TRUE)",
                ph(backend, 0),
                ph(backend, 1),
                ph(backend, 2),
            );
            let stmt = crate::repo::sql_stmt(
                backend,
                insert,
                vec![
                    user_id.to_owned().into(),
                    device_id.to_owned().into(),
                    display_name.into(),
                ],
            );
            db.execute_raw(stmt).await?;
            Ok(())
        }
    }
}

/// Store one cross-signing key (history row). `stream_id` is allocated by the
/// caller inside its transaction via `streams::allocate_stream_ids` on the
/// **device-list** sequence (Synapse's cross-signing/signature streams share
/// `_device_list_id_gen`; `/keys/changes` windows these rows against
/// `device_list_key` tokens) — never from process memory. Composes
/// Synapse's `_set_e2e_cross_signing_key_txn`: reserve the pubkey in the
/// `devices` namespace, then insert the key row. `instance_name` is left NULL
/// (use [`set_e2e_cross_signing_key_with_instance`] to record the writer).
pub async fn set_e2e_cross_signing_key(
    db: &impl ConnectionTrait,
    user_id: &str,
    key_type: &str,
    key: &JsonDict,
    stream_id: i64,
) -> Result<(), DbErr> {
    set_e2e_cross_signing_key_with_instance(db, user_id, key_type, key, stream_id, None).await
}

/// [`set_e2e_cross_signing_key`] with the multi-writer `instance_name` label
/// of the writer that allocated `stream_id` (Synapse delta 85/02).
pub async fn set_e2e_cross_signing_key_with_instance(
    db: &impl ConnectionTrait,
    user_id: &str,
    key_type: &str,
    key: &JsonDict,
    stream_id: i64,
    instance_name: Option<&str>,
) -> Result<(), DbErr> {
    // Synapse: the "keys" object has exactly one entry, the public key, and
    // that value is the device-namespace id.
    let pubkey = key
        .get("keys")
        .and_then(JsonValue::as_object)
        .and_then(|keys| keys.values().next())
        .and_then(JsonValue::as_str)
        .ok_or_else(|| DbErr::Custom("cross-signing key has no \"keys\" entry".to_owned()))?;
    reserve_cross_signing_device_id(db, user_id, pubkey, key_type).await?;

    let model = e2e_cross_signing_keys::Model {
        user_id: user_id.to_owned(),
        keytype: key_type.to_owned(),
        keydata: json_text(&dict_value(key))?,
        stream_id,
        updatable_without_uia_before_ms: None,
        instance_name: instance_name.map(str::to_owned),
    };
    e2e_cross_signing_keys::Entity::insert(model.into_active_model())
        .exec(db)
        .await?;
    Ok(())
}

/// Latest cross-signing key per keytype (ORDER BY `stream_id DESC`).
/// `key_type = None` returns every keytype. Missing keys are simply absent
/// from the map (Synapse returns `None` for a missing key).
pub async fn get_e2e_cross_signing_key(
    db: &impl ConnectionTrait,
    user_id: &str,
    key_type: Option<&str>,
) -> Result<HashMap<String, JsonDict>, DbErr> {
    let mut query = e2e_cross_signing_keys::Entity::find()
        .filter(e2e_cross_signing_keys::Column::UserId.eq(user_id))
        .order_by_desc(e2e_cross_signing_keys::Column::StreamId);
    if let Some(key_type) = key_type {
        query = query.filter(e2e_cross_signing_keys::Column::Keytype.eq(key_type));
    }
    let rows = query.all(db).await?;
    let mut out: HashMap<String, JsonDict> = HashMap::new();
    for row in rows {
        out.entry(row.keytype)
            .or_insert(dict_from_value(parse_json_text(&row.keydata)?)?);
    }
    Ok(out)
}

/// Bulk [`get_e2e_cross_signing_key`]: latest key per `(user, keytype)` for
/// many users (queryKeys). Users with no keys are absent from the map
/// (Synapse `_get_bare_e2e_cross_signing_keys_bulk`).
pub async fn get_e2e_cross_signing_keys_bulk(
    db: &impl ConnectionTrait,
    user_ids: impl IntoIterator<Item = &str>,
) -> Result<HashMap<String, HashMap<String, JsonDict>>, DbErr> {
    let user_ids: Vec<String> = user_ids.into_iter().map(str::to_owned).collect();
    let mut out: HashMap<String, HashMap<String, JsonDict>> = HashMap::new();
    if user_ids.is_empty() {
        return Ok(out);
    }
    let rows = e2e_cross_signing_keys::Entity::find()
        .filter(e2e_cross_signing_keys::Column::UserId.is_in(&user_ids))
        .order_by_desc(e2e_cross_signing_keys::Column::StreamId)
        .all(db)
        .await?;
    for row in rows {
        let user_entry = out.entry(row.user_id).or_default();
        user_entry
            .entry(row.keytype)
            .or_insert(dict_from_value(parse_json_text(&row.keydata)?)?);
    }
    Ok(out)
}

/// [`get_e2e_cross_signing_keys_bulk`] plus the signatures `from_user_id` has
/// made over the returned keys (Synapse `get_e2e_cross_signing_keys_bulk` →
/// `_get_e2e_cross_signing_signatures_txn`): each key's `signatures` block
/// gains `from_user_id -> { key_id: signature }` entries from
/// `e2e_cross_signing_signatures`, so a client can see which keys it has
/// already signed.
pub async fn get_e2e_cross_signing_keys_bulk_with_signatures(
    db: &impl ConnectionTrait,
    user_ids: impl IntoIterator<Item = &str>,
    from_user_id: &str,
) -> Result<HashMap<String, HashMap<String, JsonDict>>, DbErr> {
    let mut out = get_e2e_cross_signing_keys_bulk(db, user_ids).await?;
    fold_e2e_cross_signing_signatures(db, &mut out, from_user_id).await?;
    Ok(out)
}

/// Synapse `_get_e2e_cross_signing_signatures_txn`: merge the signatures
/// `from_user_id` made on `keys` (mutated in place) into each key's
/// `signatures` object. The key's device id is the value of its single
/// `keys` entry (the cross-signing convention).
pub async fn fold_e2e_cross_signing_signatures(
    db: &impl ConnectionTrait,
    keys: &mut HashMap<String, HashMap<String, JsonDict>>,
    from_user_id: &str,
) -> Result<(), DbErr> {
    // (target_user_id, target_device_id) -> key_type, the lookup the
    // signature rows are joined against.
    let mut devices: HashMap<(String, String), String> = HashMap::new();
    for (user_id, user_keys) in keys.iter() {
        for (key_type, key) in user_keys {
            let Some(device_id) = key
                .get("keys")
                .and_then(JsonValue::as_object)
                .and_then(|keys| keys.values().next())
                .and_then(JsonValue::as_str)
            else {
                continue;
            };
            devices.insert((user_id.clone(), device_id.to_owned()), key_type.clone());
        }
    }
    if devices.is_empty() {
        return Ok(());
    }

    let target_users: Vec<String> = keys.keys().cloned().collect();
    let rows = e2e_cross_signing_signatures::Entity::find()
        .filter(e2e_cross_signing_signatures::Column::UserId.eq(from_user_id))
        .filter(e2e_cross_signing_signatures::Column::TargetUserId.is_in(&target_users))
        .all(db)
        .await?;
    for row in rows {
        let Some(key_type) =
            devices.get(&(row.target_user_id.clone(), row.target_device_id.clone()))
        else {
            continue;
        };
        let user_keys = keys
            .get_mut(&row.target_user_id)
            .expect("row filtered to keys");
        let key = user_keys
            .get_mut(key_type)
            .expect("key_type from the same map");
        let signatures = key
            .entry("signatures".to_owned())
            .or_insert_with(|| JsonValue::Object(serde_json::Map::new()));
        if !signatures.is_object() {
            *signatures = JsonValue::Object(serde_json::Map::new());
        }
        let signer_sigs = signatures
            .as_object_mut()
            .expect("just ensured object")
            .entry(from_user_id.to_owned())
            .or_insert_with(|| JsonValue::Object(serde_json::Map::new()));
        if !signer_sigs.is_object() {
            *signer_sigs = JsonValue::Object(serde_json::Map::new());
        }
        signer_sigs
            .as_object_mut()
            .expect("just ensured object")
            .insert(row.key_id, JsonValue::String(row.signature));
    }
    Ok(())
}

/// Cross-signing key stream rows in `(from_stream_id, to_stream_id]` as
/// `(stream_id, user_id)` — the `/keys/changes` seam over the
/// `e2e_cross_signing_keys` stream (federation's
/// `get_all_user_signature_changes_for_remotes` is out of scope).
///
/// `e2e_cross_signing_keys.stream_id` is allocated from the **device-list**
/// sequence (Synapse's `user_signature_stream` shares `_device_list_id_gen`),
/// so these windows are the same id space as `device_list_key` tokens.
pub async fn get_e2e_cross_signing_key_changes(
    db: &impl ConnectionTrait,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<Vec<(i64, String)>, DbErr> {
    let rows = e2e_cross_signing_keys::Entity::find()
        .filter(e2e_cross_signing_keys::Column::StreamId.gt(from_stream_id))
        .filter(e2e_cross_signing_keys::Column::StreamId.lte(to_stream_id))
        .order_by_asc(e2e_cross_signing_keys::Column::StreamId)
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|r| (r.stream_id, r.user_id)).collect())
}

/// Did `user_id`'s own `user_signing` key change in
/// `(from_stream_id, to_stream_id]`?
pub async fn user_signing_key_changed_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<bool, DbErr> {
    let row = e2e_cross_signing_keys::Entity::find()
        .filter(e2e_cross_signing_keys::Column::UserId.eq(user_id))
        .filter(e2e_cross_signing_keys::Column::Keytype.eq("user_signing"))
        .filter(e2e_cross_signing_keys::Column::StreamId.gt(from_stream_id))
        .filter(e2e_cross_signing_keys::Column::StreamId.lte(to_stream_id))
        .one(db)
        .await?;
    Ok(row.is_some())
}

// ---------------------------------------------------------------------------
// user signature stream (user_signature_stream)
// ---------------------------------------------------------------------------

/// Record that `from_user_id` changed the cross-signing signatures of each
/// user in `user_ids` (Synapse `add_user_signature_change_to_streams`).
/// `stream_id` is allocated by the caller from the **device-list** sequence
/// inside the same transaction, so the rows land in `/keys/changes` windows.
/// Repeated users inside one call are collapsed (the natural key would
/// otherwise collide).
pub async fn add_user_signature_changes(
    db: &impl ConnectionTrait,
    stream_id: i64,
    from_user_id: &str,
    user_ids: impl IntoIterator<Item = &str>,
) -> Result<(), DbErr> {
    let mut seen = std::collections::HashSet::new();
    let models: Vec<user_signature_stream::ActiveModel> = user_ids
        .into_iter()
        .filter(|user_id| seen.insert(*user_id))
        .map(|user_id| user_signature_stream::ActiveModel {
            stream_id: Set(stream_id),
            user_id: Set(user_id.to_owned()),
            from_user_id: Set(from_user_id.to_owned()),
        })
        .collect();
    if models.is_empty() {
        return Ok(());
    }
    user_signature_stream::Entity::insert_many(models)
        .exec(db)
        .await?;
    Ok(())
}

/// Distinct users whose signatures changed in `(from_stream_id, to_stream_id]`
/// — those whose own keys were signed and those who signed (Synapse
/// `get_users_whose_signatures_changed`, which `/keys/changes` runs for the
/// caller). Returned in no particular order.
pub async fn get_users_whose_signatures_changed(
    db: &impl ConnectionTrait,
    user_id: &str,
    from_stream_id: i64,
    to_stream_id: i64,
) -> Result<Vec<String>, DbErr> {
    let rows = user_signature_stream::Entity::find()
        .filter(user_signature_stream::Column::StreamId.gt(from_stream_id))
        .filter(user_signature_stream::Column::StreamId.lte(to_stream_id))
        .filter(
            Condition::any()
                .add(user_signature_stream::Column::UserId.eq(user_id))
                .add(user_signature_stream::Column::FromUserId.eq(user_id)),
        )
        .all(db)
        .await?;
    let mut seen = std::collections::HashSet::new();
    Ok(rows
        .into_iter()
        .flat_map(|row| [row.user_id, row.from_user_id])
        .filter(|user_id| seen.insert(user_id.clone()))
        .collect())
}

// ---------------------------------------------------------------------------
// cross-signing signatures (e2e_cross_signing_signatures)
// ---------------------------------------------------------------------------

/// Upsert cross-signing signatures from `POST /keys/signatures/upload`.
/// One signer `(user_id, key_id)` per `(target_user_id, target_device_id)`;
/// `target_device_id` is `""` for user-signing signatures. The row's signer is
/// `SignatureListItem::user_id`, falling back to the `user_id` parameter
/// (Synapse uses the uploader for every row — pass consistent values).
pub async fn store_e2e_cross_signing_signatures(
    db: &impl ConnectionTrait,
    user_id: &str,
    signatures: impl IntoIterator<Item = SignatureListItem>,
) -> Result<(), DbErr> {
    for item in signatures {
        let signer = if item.user_id.is_empty() {
            user_id.to_owned()
        } else {
            item.user_id
        };
        let model = e2e_cross_signing_signatures::Model {
            user_id: signer,
            key_id: item.key_id,
            target_user_id: item.target_user_id,
            target_device_id: item.target_device_id,
            signature: item.signature,
        };
        e2e_cross_signing_signatures::Entity::insert(model.into_active_model())
            .on_conflict(
                OnConflict::columns([
                    e2e_cross_signing_signatures::Column::UserId,
                    e2e_cross_signing_signatures::Column::TargetUserId,
                    e2e_cross_signing_signatures::Column::TargetDeviceId,
                    e2e_cross_signing_signatures::Column::KeyId,
                ])
                .update_column(e2e_cross_signing_signatures::Column::Signature)
                .to_owned(),
            )
            .exec(db)
            .await?;
    }
    Ok(())
}

/// Signatures over the given devices of `user_id`, keyed
/// `device_id -> signer_user_id -> { key_id: signature }` — the CS `signatures`
/// block per device. Every signer is returned (the handler decides what to
/// fold into a `device_keys` response; Synapse's private
/// `_get_e2e_cross_signing_signatures_for_devices` only fetches the owner's
/// self-signatures).
pub async fn get_e2e_cross_signing_signatures_for_devices(
    db: &impl ConnectionTrait,
    user_id: &str,
    device_ids: impl IntoIterator<Item = &str>,
) -> Result<HashMap<String, HashMap<String, JsonDict>>, DbErr> {
    let device_ids: Vec<String> = device_ids.into_iter().map(str::to_owned).collect();
    let mut out: HashMap<String, HashMap<String, JsonDict>> = HashMap::new();
    if device_ids.is_empty() {
        return Ok(out);
    }
    let rows = e2e_cross_signing_signatures::Entity::find()
        .filter(e2e_cross_signing_signatures::Column::TargetUserId.eq(user_id))
        .filter(e2e_cross_signing_signatures::Column::TargetDeviceId.is_in(&device_ids))
        .all(db)
        .await?;
    for row in rows {
        let device_entry = out.entry(row.target_device_id).or_default();
        let signer_entry = device_entry.entry(row.user_id).or_default();
        signer_entry.insert(row.key_id, JsonValue::String(row.signature));
    }
    Ok(out)
}

/// UIAA gate for master-key replacement: `(exists, updatable_without_uia_before_ms)`
/// for the latest master key — `(false, None)` when the user has none,
/// `(true, None)` when the key exists without a grant, `(true, Some(ts))`
/// otherwise (Synapse `get_master_cross_signing_key_updatable_before`).
pub async fn get_master_cross_signing_key_updatable_before(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<(bool, Option<i64>), DbErr> {
    let row = e2e_cross_signing_keys::Entity::find()
        .filter(e2e_cross_signing_keys::Column::UserId.eq(user_id))
        .filter(e2e_cross_signing_keys::Column::Keytype.eq("master"))
        .order_by_desc(e2e_cross_signing_keys::Column::StreamId)
        .one(db)
        .await?;
    match row {
        None => Ok((false, None)),
        Some(row) => Ok((true, row.updatable_without_uia_before_ms)),
    }
}

/// Record a UIAA replacement window on the latest master key: the key may be
/// replaced without UIA until `now + duration_ms`. Returns the absolute
/// deadline, or `None` when the user has no master key (Synapse
/// `allow_master_cross_signing_key_replacement_without_uia`). `now` is read
/// from the system clock — the caller cannot pass one in this signature.
pub async fn allow_master_cross_signing_key_replacement_without_uia(
    db: &impl ConnectionTrait,
    user_id: &str,
    duration_ms: i64,
) -> Result<Option<i64>, DbErr> {
    let timestamp = now_ms().saturating_add(duration_ms);
    let latest = e2e_cross_signing_keys::Entity::find()
        .filter(e2e_cross_signing_keys::Column::UserId.eq(user_id))
        .filter(e2e_cross_signing_keys::Column::Keytype.eq("master"))
        .order_by_desc(e2e_cross_signing_keys::Column::StreamId)
        .one(db)
        .await?;
    let Some(latest) = latest else {
        return Ok(None);
    };
    let model = e2e_cross_signing_keys::ActiveModel {
        user_id: Set(user_id.to_owned()),
        keytype: Set("master".to_owned()),
        stream_id: Set(latest.stream_id),
        updatable_without_uia_before_ms: Set(Some(timestamp)),
        ..Default::default()
    };
    match e2e_cross_signing_keys::Entity::update(model).exec(db).await {
        Ok(_) => Ok(Some(timestamp)),
        // The row vanished between the read and the update (concurrent delete).
        Err(DbErr::RecordNotUpdated) => Ok(None),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// room-key backups (e2e_room_keys)
// ---------------------------------------------------------------------------

fn room_key_row(
    user_id: &str,
    version: i64,
    room_id: &str,
    session_id: &str,
    room_key: &RoomKey,
) -> Result<e2e_room_keys::Model, DbErr> {
    Ok(e2e_room_keys::Model {
        user_id: user_id.to_owned(),
        room_id: room_id.to_owned(),
        session_id: session_id.to_owned(),
        version,
        first_message_index: room_key.first_message_index,
        forwarded_count: room_key.forwarded_count,
        is_verified: room_key.is_verified,
        session_data: json_text(&room_key.session_data)?,
    })
}

fn opt_i32(v: Option<i32>) -> JsonValue {
    match v {
        Some(v) => JsonValue::from(v),
        None => JsonValue::Null,
    }
}

/// GET-shaped session object: `is_verified` coerced NULL → false (Synapse's
/// `get_e2e_room_keys` does Python `bool(is_verified)`).
fn room_key_fields(row: &e2e_room_keys::Model) -> Result<JsonDict, DbErr> {
    let mut m = JsonDict::new();
    m.insert(
        "first_message_index".to_owned(),
        opt_i32(row.first_message_index),
    );
    m.insert("forwarded_count".to_owned(), opt_i32(row.forwarded_count));
    m.insert(
        "is_verified".to_owned(),
        JsonValue::Bool(row.is_verified.unwrap_or(false)),
    );
    m.insert(
        "session_data".to_owned(),
        parse_json_text(&row.session_data)?,
    );
    Ok(m)
}

/// Merge-policy view (Synapse `get_e2e_room_keys_multi`): `is_verified` stays
/// JSON-null when the column is NULL.
fn room_key_fields_raw(row: &e2e_room_keys::Model) -> Result<JsonDict, DbErr> {
    let mut m = JsonDict::new();
    m.insert(
        "first_message_index".to_owned(),
        opt_i32(row.first_message_index),
    );
    m.insert("forwarded_count".to_owned(), opt_i32(row.forwarded_count));
    m.insert(
        "is_verified".to_owned(),
        match row.is_verified {
            Some(v) => JsonValue::Bool(v),
            None => JsonValue::Null,
        },
    );
    m.insert(
        "session_data".to_owned(),
        parse_json_text(&row.session_data)?,
    );
    Ok(m)
}

/// Bulk insert room-key backup rows `(room_id, session_id, room_key)` for a
/// version. Plain insert: a duplicate session is an error (Synapse
/// `add_e2e_room_keys`); the handler's merge path only inserts sessions it
/// has just seen to be absent. The version etag is bumped by
/// [`update_e2e_room_keys_version`] at the caller.
pub async fn add_e2e_room_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_keys: impl IntoIterator<Item = (String, String, RoomKey)>,
) -> Result<(), DbErr> {
    let mut models = Vec::new();
    for (room_id, session_id, room_key) in room_keys {
        models.push(
            room_key_row(user_id, version, &room_id, &session_id, &room_key)?.into_active_model(),
        );
    }
    if models.is_empty() {
        return Ok(());
    }
    e2e_room_keys::Entity::insert_many(models).exec(db).await?;
    Ok(())
}

/// Replace one session's backup row (Synapse `update_e2e_room_key`: UPDATE
/// only — a missing row is a silent no-op; the merge policy lives in the
/// handler). Use [`put_e2e_room_key`] for race-safe upsert semantics.
pub async fn update_e2e_room_key(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_id: &str,
    session_id: &str,
    room_key: &RoomKey,
) -> Result<(), DbErr> {
    // update_many (not update-by-PK): Synapse's simple_update_one does not
    // error when the row is missing.
    e2e_room_keys::Entity::update_many()
        .filter(e2e_room_keys::Column::UserId.eq(user_id))
        .filter(e2e_room_keys::Column::Version.eq(version))
        .filter(e2e_room_keys::Column::RoomId.eq(room_id))
        .filter(e2e_room_keys::Column::SessionId.eq(session_id))
        .set(e2e_room_keys::ActiveModel {
            first_message_index: Set(room_key.first_message_index),
            forwarded_count: Set(room_key.forwarded_count),
            is_verified: Set(room_key.is_verified),
            session_data: Set(json_text(&room_key.session_data)?),
            ..Default::default()
        })
        .exec(db)
        .await?;
    Ok(())
}

/// Race-safe replace-or-insert of one session's backup row (upsert on
/// `(user_id, version, room_id, session_id)`). Extra beyond the design list:
/// the Synapse-shaped fetch-then-add/update flow loses a concurrent write.
pub async fn put_e2e_room_key(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_id: &str,
    session_id: &str,
    room_key: &RoomKey,
) -> Result<(), DbErr> {
    let model = room_key_row(user_id, version, room_id, session_id, room_key)?;
    e2e_room_keys::Entity::insert(model.into_active_model())
        .on_conflict(
            OnConflict::columns([
                e2e_room_keys::Column::UserId,
                e2e_room_keys::Column::Version,
                e2e_room_keys::Column::RoomId,
                e2e_room_keys::Column::SessionId,
            ])
            .update_columns([
                e2e_room_keys::Column::FirstMessageIndex,
                e2e_room_keys::Column::ForwardedCount,
                e2e_room_keys::Column::IsVerified,
                e2e_room_keys::Column::SessionData,
            ])
            .to_owned(),
        )
        .exec(db)
        .await?;
    Ok(())
}

async fn select_room_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<Vec<e2e_room_keys::Model>, DbErr> {
    let mut query = e2e_room_keys::Entity::find()
        .filter(e2e_room_keys::Column::UserId.eq(user_id))
        .filter(e2e_room_keys::Column::Version.eq(version));
    if let Some(room_id) = room_id {
        query = query.filter(e2e_room_keys::Column::RoomId.eq(room_id));
        if let Some(session_id) = session_id {
            query = query.filter(e2e_room_keys::Column::SessionId.eq(session_id));
        }
    }
    query.all(db).await
}

/// GET `/room_keys/keys[/{roomId}[/{sessionId}]]` rows for a version, flat:
/// one object per session with `room_id`, `session_id`, `first_message_index`,
/// `forwarded_count`, `is_verified` (NULL coerced to false, Synapse GET), and
/// `session_data`. [`get_e2e_room_keys_cs`] returns the nested CS body.
pub async fn get_e2e_room_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<Vec<JsonDict>, DbErr> {
    let rows = select_room_keys(db, user_id, version, room_id, session_id).await?;
    rows.iter().map(room_key_fields).collect()
}

/// The nested body of `GET /room_keys/keys[/{roomId}[/{sessionId}]]` exactly
/// as Synapse's `get_e2e_room_keys` builds it:
/// `{"rooms": {room_id: {"sessions": {session_id: room_key}}}}`.
pub async fn get_e2e_room_keys_cs(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<JsonDict, DbErr> {
    let rows = select_room_keys(db, user_id, version, room_id, session_id).await?;
    let mut rooms: JsonDict = JsonDict::new();
    for row in &rows {
        let room_entry = rooms
            .entry(row.room_id.clone())
            .or_insert_with(|| JsonValue::Object(JsonDict::new()));
        if let JsonValue::Object(room_entry) = room_entry {
            let sessions = room_entry
                .entry("sessions".to_owned())
                .or_insert_with(|| JsonValue::Object(JsonDict::new()));
            if let JsonValue::Object(sessions) = sessions {
                sessions.insert(
                    row.session_id.clone(),
                    JsonValue::Object(room_key_fields(row)?),
                );
            }
        }
    }
    let mut out = JsonDict::new();
    out.insert("rooms".to_owned(), JsonValue::Object(rooms));
    Ok(out)
}

/// Fetch specific sessions at once: `room_id -> { session_id: room_key }` with
/// `is_verified` left JSON-null when the column is NULL (Synapse
/// `get_e2e_room_keys_multi`, the merge-policy view).
pub async fn get_e2e_room_keys_multi(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_and_session_ids: impl IntoIterator<Item = (String, String)>,
) -> Result<HashMap<String, JsonDict>, DbErr> {
    let pairs: Vec<(String, String)> = room_and_session_ids.into_iter().collect();
    let mut out: HashMap<String, JsonDict> = HashMap::new();
    if pairs.is_empty() {
        return Ok(out);
    }
    let mut cond = Condition::any();
    for (room_id, session_id) in &pairs {
        cond = cond.add(
            e2e_room_keys::Column::RoomId
                .eq(room_id.clone())
                .and(e2e_room_keys::Column::SessionId.eq(session_id.clone())),
        );
    }
    let rows = e2e_room_keys::Entity::find()
        .filter(e2e_room_keys::Column::UserId.eq(user_id))
        .filter(e2e_room_keys::Column::Version.eq(version))
        .filter(cond)
        .all(db)
        .await?;
    for row in rows {
        let room_entry = out.entry(row.room_id.clone()).or_default();
        room_entry.insert(
            row.session_id.clone(),
            JsonValue::Object(room_key_fields_raw(&row)?),
        );
    }
    Ok(out)
}

/// `COUNT(*)` of the backup rows of a version (version-info response).
pub async fn count_e2e_room_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
) -> Result<i64, DbErr> {
    Ok(e2e_room_keys::Entity::find()
        .filter(e2e_room_keys::Column::UserId.eq(user_id))
        .filter(e2e_room_keys::Column::Version.eq(version))
        .count(db)
        .await? as i64)
}

/// DELETE `/room_keys/keys[/{roomId}[/{sessionId}]]` scoped by version/room/session.
pub async fn delete_e2e_room_keys(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    room_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<(), DbErr> {
    let mut query = e2e_room_keys::Entity::delete_many()
        .filter(e2e_room_keys::Column::UserId.eq(user_id))
        .filter(e2e_room_keys::Column::Version.eq(version));
    if let Some(room_id) = room_id {
        query = query.filter(e2e_room_keys::Column::RoomId.eq(room_id));
        if let Some(session_id) = session_id {
            query = query.filter(e2e_room_keys::Column::SessionId.eq(session_id));
        }
    }
    query.exec(db).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// backup versions (e2e_room_keys_versions)
// ---------------------------------------------------------------------------

/// Unique-constraint collision: the backend-neutral reading of
/// `UNIQUE constraint failed` (SQLite) / `duplicate key value violates
/// unique constraint` (PostgreSQL) / `Duplicate entry` (MySQL).
fn is_unique_violation(error: &DbErr) -> bool {
    let message = error.to_string().to_lowercase();
    message.contains("unique constraint")
        || message.contains("duplicate key")
        || message.contains("duplicate entry")
}

/// INSERT a new version with `version = MAX(version) + 1` per user (Synapse
/// `_create_e2e_room_keys_version_txn`). `info` carries `algorithm` and
/// `auth_data`. Returns the new version.
///
/// One attempt only: the unique `(user_id, version)` constraint is the
/// concurrency backstop and a losing racer surfaces the violation as
/// [`DbErr`] (on PostgreSQL that poisons the surrounding transaction, so it
/// cannot be retried inside the same transaction). Concurrent creates retry
/// through [`create_e2e_room_keys_version_retrying`], which rolls back and
/// starts a fresh transaction per attempt — the `Linearizer` substitution.
pub async fn create_e2e_room_keys_version(
    db: &impl ConnectionTrait,
    user_id: &str,
    info: &JsonDict,
) -> Result<i64, DbErr> {
    let algorithm = dict_str(info, "algorithm")?;
    let auth_data = info
        .get("auth_data")
        .cloned()
        .ok_or_else(|| DbErr::Custom("missing JSON field auth_data".to_owned()))?;
    let current = e2e_room_keys_versions::Entity::find()
        .filter(e2e_room_keys_versions::Column::UserId.eq(user_id))
        .order_by_desc(e2e_room_keys_versions::Column::Version)
        .one(db)
        .await?;
    let new_version = current.map(|r| r.version).unwrap_or(0) + 1;
    let model = e2e_room_keys_versions::Model {
        user_id: user_id.to_owned(),
        version: new_version,
        algorithm,
        auth_data: json_text(&auth_data)?,
        deleted: 0,
        etag: None,
    };
    e2e_room_keys_versions::Entity::insert(model.into_active_model())
        .exec(db)
        .await?;
    Ok(new_version)
}

/// [`create_e2e_room_keys_version`] with the race handling Synapse's
/// per-user `ReadWriteLock` used to provide in-process: two processes
/// calling `POST /room_keys/version` for one user at the same time both read
/// `MAX(version)`, and the loser's unique violation is retried against a
/// fresh transaction (a fresh read of `MAX(version)`), so both callers get
/// the next version instead of a 500.
pub async fn create_e2e_room_keys_version_retrying(
    db: &sea_orm::DatabaseConnection,
    user_id: &str,
    info: &JsonDict,
) -> Result<i64, DbErr> {
    use sea_orm::TransactionTrait;
    const MAX_ATTEMPTS: usize = 5;
    let mut last_error: Option<DbErr> = None;
    for _ in 0..MAX_ATTEMPTS {
        let txn = db.begin().await?;
        match create_e2e_room_keys_version(&txn, user_id, info).await {
            Ok(new_version) => {
                txn.commit().await?;
                return Ok(new_version);
            }
            Err(error) if is_unique_violation(&error) => {
                // The insert lost the race. PostgreSQL aborts the
                // transaction on the constraint violation, so the retry must
                // roll back and re-read MAX(version) in a new transaction.
                let _ = txn.rollback().await;
                last_error = Some(error);
            }
            Err(error) => {
                let _ = txn.rollback().await;
                return Err(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        DbErr::Custom("create_e2e_room_keys_version: version allocation raced".to_owned())
    }))
}

/// The row the CS API reads. `None` picks the current version only
/// (`MAX(version) WHERE deleted = 0`); an explicit version is read without the
/// `deleted` predicate (Synapse `get_version_info` does the same, so a client
/// can still fetch the metadata of a backup it just deleted).
async fn version_row(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: Option<i64>,
) -> Result<e2e_room_keys_versions::Model, DbErr> {
    let this_version = match version {
        Some(v) => v,
        None => {
            let current = e2e_room_keys_versions::Entity::find()
                .filter(e2e_room_keys_versions::Column::UserId.eq(user_id))
                .filter(e2e_room_keys_versions::Column::Deleted.eq(0i16))
                .order_by_desc(e2e_room_keys_versions::Column::Version)
                .one(db)
                .await?;
            current
                .map(|r| r.version)
                .ok_or_else(|| not_found("no live e2e_room_keys_version"))?
        }
    };
    e2e_room_keys_versions::Entity::find()
        .filter(e2e_room_keys_versions::Column::UserId.eq(user_id))
        .filter(e2e_room_keys_versions::Column::Version.eq(this_version))
        .one(db)
        .await?
        .ok_or_else(|| not_found("no e2e_room_keys_version"))
}

/// Version metadata for the CS API. `version = None` selects the current
/// version (`MAX(version) WHERE deleted = 0`); an explicit version is read
/// whether or not it is deleted. A version that never existed is
/// [`DbErr::RecordNotFound`] (404).
///
/// The room-key read/upload paths additionally want a *live* version and use
/// [`require_live_e2e_room_keys_version`]; only `DELETE` and the explicit
/// version `GET` tolerate the `deleted` flag.
///
/// Returns Synapse's JSON exactly: `{"auth_data": ..., "version": "<n>",
/// "algorithm": ..., "etag": <n>}` — `version` is a string and `etag` is 0
/// when the column is NULL.
pub async fn get_e2e_room_keys_version_info(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: Option<i64>,
) -> Result<JsonDict, DbErr> {
    let row = version_row(db, user_id, version).await?;
    let mut out = JsonDict::new();
    out.insert("auth_data".to_owned(), parse_json_text(&row.auth_data)?);
    out.insert(
        "version".to_owned(),
        JsonValue::String(row.version.to_string()),
    );
    out.insert("algorithm".to_owned(), JsonValue::String(row.algorithm));
    out.insert("etag".to_owned(), JsonValue::from(row.etag.unwrap_or(0)));
    Ok(out)
}

/// The room-key read/upload paths' "make sure the backup version exists" step
/// (Synapse `get_room_keys`/`upload_room_keys`): a deleted or never-created
/// version is [`DbErr::RecordNotFound`] (404), never an empty 200 that a
/// client would mistake for a valid empty backup. `DELETE` does not call this
/// — deleting an already-deleted version stays idempotent.
pub async fn require_live_e2e_room_keys_version(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
) -> Result<(), DbErr> {
    e2e_room_keys_versions::Entity::find()
        .filter(e2e_room_keys_versions::Column::UserId.eq(user_id))
        .filter(e2e_room_keys_versions::Column::Version.eq(version))
        .filter(e2e_room_keys_versions::Column::Deleted.eq(0i16))
        .one(db)
        .await?
        .ok_or_else(|| not_found("no live e2e_room_keys_version"))?;
    Ok(())
}

/// PUT `/room_keys/version/{version}`: update `auth_data` (only when `info`
/// carries it — algorithm changes are rejected by the handler) and optionally
/// set the etag. Nothing to update is a no-op. When there is something to
/// write and the live version is missing, surfaces
/// [`DbErr::RecordNotFound`] (stricter than Synapse's silent 0-row update, so
/// a handler cannot believe it bumped an etag on a deleted version).
pub async fn update_e2e_room_keys_version(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
    info: &JsonDict,
    version_etag: Option<i64>,
) -> Result<(), DbErr> {
    let mut model = e2e_room_keys_versions::ActiveModel {
        user_id: Set(user_id.to_owned()),
        version: Set(version),
        ..Default::default()
    };
    let mut touched = false;
    if let Some(auth_data) = info.get("auth_data") {
        model.auth_data = Set(json_text(auth_data)?);
        touched = true;
    }
    if let Some(etag) = version_etag {
        model.etag = Set(Some(etag));
        touched = true;
    }
    if !touched {
        return Ok(());
    }
    match e2e_room_keys_versions::Entity::update(model).exec(db).await {
        Ok(_) => Ok(()),
        Err(DbErr::RecordNotUpdated) => Err(not_found("no live e2e_room_keys_version")),
        Err(e) => Err(e),
    }
}

/// Atomic etag increment for one backup version, returning the new value
/// (Synapse's `update_e2e_room_keys_version(..., etag + 1)` under its per-user
/// write lock). The increment happens in SQL — `etag = COALESCE(etag, 0) + 1`
/// — so two processes bumping concurrently serialize on the row lock and
/// neither increment is lost; the read-back runs in the same transaction and
/// sees the committed-by-us value. Missing or deleted versions are
/// [`DbErr::RecordNotFound`]. Call inside the caller's transaction.
pub async fn bump_e2e_room_keys_version_etag(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
) -> Result<i64, DbErr> {
    let backend = db.get_database_backend();
    let updated = db
        .execute_raw(crate::repo::sql_stmt(
            backend,
            format!(
                "UPDATE e2e_room_keys_versions SET etag = COALESCE(etag, 0) + 1 \
                 WHERE user_id = {} AND version = {} AND deleted = 0",
                ph(backend, 0),
                ph(backend, 1),
            ),
            vec![user_id.to_owned().into(), version.into()],
        ))
        .await?;
    if updated.rows_affected() == 0 {
        return Err(not_found("no live e2e_room_keys_version"));
    }
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            backend,
            format!(
                "SELECT etag FROM e2e_room_keys_versions WHERE user_id = {} AND version = {}",
                ph(backend, 0),
                ph(backend, 1),
            ),
            vec![user_id.to_owned().into(), version.into()],
        ))
        .await?
        .ok_or_else(|| not_found("no live e2e_room_keys_version"))?;
    let etag: Option<i64> = row.try_get_by_index(0)?;
    Ok(etag.unwrap_or(0))
}

/// DELETE `/room_keys/version/{version}`: delete the version's key rows, then
/// mark the version `deleted = 1`. The version row is looked up regardless of
/// its `deleted` flag, so deleting an already-deleted version succeeds; only a
/// version that never existed is [`DbErr::RecordNotFound`] (404). Call inside
/// the caller's transaction.
pub async fn delete_e2e_room_keys_version(
    db: &impl ConnectionTrait,
    user_id: &str,
    version: i64,
) -> Result<(), DbErr> {
    e2e_room_keys_versions::Entity::find()
        .filter(e2e_room_keys_versions::Column::UserId.eq(user_id))
        .filter(e2e_room_keys_versions::Column::Version.eq(version))
        .one(db)
        .await?
        .ok_or_else(|| not_found("no e2e_room_keys_version"))?;
    e2e_room_keys::Entity::delete_many()
        .filter(e2e_room_keys::Column::UserId.eq(user_id))
        .filter(e2e_room_keys::Column::Version.eq(version))
        .exec(db)
        .await?;
    let model = e2e_room_keys_versions::ActiveModel {
        user_id: Set(user_id.to_owned()),
        version: Set(version),
        deleted: Set(1),
        ..Default::default()
    };
    e2e_room_keys_versions::Entity::update(model)
        .exec(db)
        .await?;
    Ok(())
}

/// Wipe every backup key and version of a (deactivated) user — Synapse
/// `_delete_all_e2e_room_keys_and_versions_txn` / delta 74/04 semantics.
pub async fn bulk_delete_backup_keys_and_versions_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<(), DbErr> {
    e2e_room_keys::Entity::delete_many()
        .filter(e2e_room_keys::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    e2e_room_keys_versions::Entity::delete_many()
        .filter(e2e_room_keys_versions::Column::UserId.eq(user_id))
        .exec(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection};
    use serde_json::json;

    fn dict(v: JsonValue) -> JsonDict {
        v.as_object().cloned().expect("json object")
    }

    /// Strip `--` line comments and split on `;`.
    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => stripped.push_str(&line[..idx]),
                None => stripped.push_str(line),
            }
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// In-memory SQLite, one connection (so every statement shares the same
    /// scratch database), with 1100_keys.sql applied plus minimal fixtures
    /// for the cross-domain tables these queries read and write (`devices`
    /// from 0300_devices.sql, `stream_sequences` from 0700_streams.sql —
    /// owned by other domains; their real migrations are not this module's
    /// concern).
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        db.execute_unprepared(
            "CREATE TABLE stream_sequences (\
                stream_name TEXT NOT NULL PRIMARY KEY, \
                last_id BIGINT NOT NULL)",
        )
        .await
        .expect("stream_sequences");
        db.execute_unprepared(
            "CREATE TABLE devices (\
                user_id TEXT NOT NULL, \
                device_id TEXT NOT NULL, \
                display_name TEXT, \
                last_seen BIGINT, \
                ip TEXT, \
                user_agent TEXT, \
                hidden BOOLEAN NOT NULL DEFAULT FALSE, \
                PRIMARY KEY (user_id, device_id))",
        )
        .await
        .expect("devices");
        for statement in split_sql(include_str!("../migrations/1100_keys.sql")) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        for statement in split_sql(include_str!("../migrations/2600_dehydrated_devices.sql")) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        db
    }

    async fn add_device(db: &DatabaseConnection, user_id: &str, device_id: &str, hidden: bool) {
        let name = format!("display of {device_id}");
        db.execute_unprepared(&format!(
            "INSERT INTO devices (user_id, device_id, display_name, hidden) \
             VALUES ('{user_id}', '{device_id}', '{name}', {hidden})"
        ))
        .await
        .expect("device fixture");
    }

    fn otk(algorithm: &str, key_id: &str, seed: &str) -> (String, String, JsonDict) {
        (
            algorithm.to_owned(),
            key_id.to_owned(),
            dict(json!({ "key": seed })),
        )
    }

    fn room_key(index: i32, seed: &str) -> RoomKey {
        RoomKey {
            first_message_index: Some(index),
            forwarded_count: Some(0),
            is_verified: Some(false),
            session_data: json!({ "ciphertext": seed }),
        }
    }

    // ---------------------------------------------------------------- devices

    #[tokio::test]
    async fn device_keys_round_trip() {
        let db = test_db().await;
        let user = "@alice:example.com";
        add_device(&db, user, "D1", false).await;
        add_device(&db, user, "HH", true).await;

        let keys = dict(json!({
            "user_id": user, "device_id": "D1",
            "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
            "keys": {"curve25519:D1": "pubkey"},
            "signatures": {user: {"ed25519:D1": "sig"}}
        }));
        assert!(
            set_e2e_device_keys(&db, user, "D1", 100, &keys)
                .await
                .unwrap()
        );
        // No-op re-upload: same content, unchanged ts.
        assert!(
            !set_e2e_device_keys(&db, user, "D1", 200, &keys)
                .await
                .unwrap()
        );
        let rows =
            get_e2e_device_keys_and_signatures(&db, [(user.to_owned(), Some("D1".to_owned()))])
                .await
                .unwrap();
        let row = rows.get(&(user.to_owned(), "D1".to_owned())).unwrap();
        assert_eq!(row.ts_added_ms, 100);
        assert_eq!(row.key_json, dict_value(&keys));

        // Changed content writes and bumps ts_added_ms.
        let mut keys2 = keys.clone();
        keys2.insert("unsigned".to_owned(), json!({"x": 1}));
        assert!(
            set_e2e_device_keys(&db, user, "D1", 300, &keys2)
                .await
                .unwrap()
        );
        let rows = get_e2e_device_keys_and_signatures(&db, [(user.to_owned(), None)])
            .await
            .unwrap();
        assert_eq!(
            rows.get(&(user.to_owned(), "D1".to_owned()))
                .unwrap()
                .ts_added_ms,
            300
        );

        // Hidden devices never appear; a second device with keys is visible.
        add_device(&db, user, "D2", false).await;
        set_e2e_device_keys(&db, user, "HH", 400, &keys)
            .await
            .unwrap();
        set_e2e_device_keys(&db, user, "D2", 500, &keys)
            .await
            .unwrap();
        let rows = get_e2e_device_keys_and_signatures(&db, [(user.to_owned(), None)])
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.contains_key(&(user.to_owned(), "D1".to_owned())));
        assert!(rows.contains_key(&(user.to_owned(), "D2".to_owned())));

        // CS shape: unsigned carries the devices.display_name cross-domain read.
        let cs = get_e2e_device_keys_for_cs_api(&db, [(user.to_owned(), Some("D1".to_owned()))])
            .await
            .unwrap();
        let info = cs.get(&(user.to_owned(), "D1".to_owned())).unwrap();
        assert_eq!(
            info["unsigned"]["device_display_name"],
            json!("display of D1")
        );
        assert_eq!(info["signatures"][user]["ed25519:D1"], json!("sig"));
    }

    #[tokio::test]
    async fn device_keys_fold_only_self_signatures() {
        let db = test_db().await;
        let user = "@alice:example.com";
        let other = "@bob:example.com";
        add_device(&db, user, "D1", false).await;
        let keys = dict(json!({"user_id": user, "device_id": "D1", "keys": {}}));
        set_e2e_device_keys(&db, user, "D1", 1, &keys)
            .await
            .unwrap();

        // Owner's self-signature and another user's signature of the same device.
        store_e2e_cross_signing_signatures(
            &db,
            user,
            [
                SignatureListItem {
                    user_id: user.to_owned(),
                    key_id: "ed25519:SS".to_owned(),
                    target_user_id: user.to_owned(),
                    target_device_id: "D1".to_owned(),
                    signature: "self-sig".to_owned(),
                },
                SignatureListItem {
                    user_id: other.to_owned(),
                    key_id: "ed25519:US".to_owned(),
                    target_user_id: user.to_owned(),
                    target_device_id: "D1".to_owned(),
                    signature: "other-sig".to_owned(),
                },
            ],
        )
        .await
        .unwrap();

        let rows =
            get_e2e_device_keys_and_signatures(&db, [(user.to_owned(), Some("D1".to_owned()))])
                .await
                .unwrap();
        let row = rows.get(&(user.to_owned(), "D1".to_owned())).unwrap();
        assert_eq!(
            row.signatures,
            json!({user: {"ed25519:SS": "self-sig"}}),
            "Synapse folds only the owner's self-signatures into device keys"
        );

        // The dedicated accessor returns every signer, keyed device -> signer.
        let all = get_e2e_cross_signing_signatures_for_devices(&db, user, ["D1"])
            .await
            .unwrap();
        let for_device = all.get("D1").unwrap();
        assert_eq!(for_device[user]["ed25519:SS"], json!("self-sig"));
        assert_eq!(for_device[other]["ed25519:US"], json!("other-sig"));
    }

    // ------------------------------------------------------------- one-time keys

    #[tokio::test]
    async fn otk_add_count_get_and_duplicate_suppression() {
        let db = test_db().await;
        let (user, device) = ("@alice:example.com", "D1");

        let mut counts = count_e2e_one_time_keys(&db, user, device).await.unwrap();
        assert_eq!(counts.remove("signed_curve25519"), Some(0));
        assert!(counts.is_empty());

        add_e2e_one_time_keys(
            &db,
            user,
            device,
            10,
            [
                otk("signed_curve25519", "A", "ka"),
                otk("signed_curve25519", "B", "kb"),
                otk("curve25519", "C", "kc"),
            ],
        )
        .await
        .unwrap();
        // Duplicate (algorithm, key_id) is a no-op even with different content.
        add_e2e_one_time_keys(
            &db,
            user,
            device,
            20,
            [otk("signed_curve25519", "A", "other")],
        )
        .await
        .unwrap();

        let counts = count_e2e_one_time_keys(&db, user, device).await.unwrap();
        assert_eq!(counts.get("signed_curve25519"), Some(&2));
        assert_eq!(counts.get("curve25519"), Some(&1));

        let got = get_e2e_one_time_keys(&db, user, device, "signed_curve25519", ["A", "B", "Z"])
            .await
            .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got["A"], dict(json!({"key": "ka"})));
    }

    #[tokio::test]
    async fn otk_claim_is_fifo_and_reports_missing() {
        let db = test_db().await;
        let (user, device) = ("@alice:example.com", "D1");
        add_e2e_one_time_keys(
            &db,
            user,
            device,
            1,
            [otk("signed_curve25519", "first", "k1")],
        )
        .await
        .unwrap();
        add_e2e_one_time_keys(
            &db,
            user,
            device,
            2,
            [otk("signed_curve25519", "second", "k2")],
        )
        .await
        .unwrap();
        add_e2e_one_time_keys(
            &db,
            user,
            device,
            3,
            [otk("signed_curve25519", "third", "k3")],
        )
        .await
        .unwrap();

        let (claimed, missing) = claim_e2e_one_time_keys_with_missing(
            &db,
            [(
                user.to_owned(),
                device.to_owned(),
                "signed_curve25519".to_owned(),
                2,
            )],
        )
        .await
        .unwrap();
        let for_device = &claimed[user][device];
        assert_eq!(for_device["signed_curve25519:first"], json!({"key": "k1"}));
        assert_eq!(for_device["signed_curve25519:second"], json!({"key": "k2"}));
        assert_eq!(for_device.len(), 2);
        assert!(missing.is_empty());

        // Only the newest remains; asking for two yields one plus a shortfall.
        let (claimed, missing) = claim_e2e_one_time_keys_with_missing(
            &db,
            [(
                user.to_owned(),
                device.to_owned(),
                "signed_curve25519".to_owned(),
                2,
            )],
        )
        .await
        .unwrap();
        assert_eq!(claimed[user][device].len(), 1);
        assert_eq!(
            claimed[user][device]["signed_curve25519:third"],
            json!({"key": "k3"})
        );
        assert_eq!(
            missing.get(&(
                user.to_owned(),
                device.to_owned(),
                "signed_curve25519".to_owned()
            )),
            Some(&1)
        );

        // Claimed keys are gone.
        let counts = count_e2e_one_time_keys(&db, user, device).await.unwrap();
        assert_eq!(counts.get("signed_curve25519"), Some(&0));
    }

    // ------------------------------------------------------------- fallback keys

    #[tokio::test]
    async fn fallback_set_claim_and_unused_types() {
        let db = test_db().await;
        let (user, device) = ("@alice:example.com", "D1");

        let fb = dict(json!({"signed_curve25519:FB1": {"key": "fb"}}));
        set_e2e_fallback_keys(&db, user, device, &fb).await.unwrap();
        assert_eq!(
            get_e2e_unused_fallback_key_types(&db, user, device)
                .await
                .unwrap(),
            vec!["signed_curve25519".to_owned()]
        );

        // Claim without marking used leaves the fallback available.
        let claimed = claim_e2e_fallback_keys(
            &db,
            [(
                user.to_owned(),
                device.to_owned(),
                "signed_curve25519".to_owned(),
                false,
            )],
        )
        .await
        .unwrap();
        assert_eq!(
            claimed[user][device]["signed_curve25519:FB1"],
            json!({"key": "fb"})
        );
        assert_eq!(
            get_e2e_unused_fallback_key_types(&db, user, device)
                .await
                .unwrap()
                .len(),
            1
        );

        // Claim marking used clears it from the unused list.
        claim_e2e_fallback_keys(
            &db,
            [(
                user.to_owned(),
                device.to_owned(),
                "signed_curve25519".to_owned(),
                true,
            )],
        )
        .await
        .unwrap();
        assert!(
            get_e2e_unused_fallback_key_types(&db, user, device)
                .await
                .unwrap()
                .is_empty()
        );

        // Re-uploading the same key must NOT reset `used`.
        set_e2e_fallback_keys(&db, user, device, &fb).await.unwrap();
        assert!(
            get_e2e_unused_fallback_key_types(&db, user, device)
                .await
                .unwrap()
                .is_empty()
        );

        // A different key replaces the row and resets `used`.
        let fb2 = dict(json!({"signed_curve25519:FB2": {"key": "fb2"}}));
        set_e2e_fallback_keys(&db, user, device, &fb2)
            .await
            .unwrap();
        assert_eq!(
            get_e2e_unused_fallback_key_types(&db, user, device)
                .await
                .unwrap(),
            vec!["signed_curve25519".to_owned()]
        );

        // Folded counts: one OTK-less device reports 1 for the fallback algorithm.
        let counts = count_e2e_one_time_keys_with_fallbacks(&db, user, device)
            .await
            .unwrap();
        assert_eq!(counts.get("signed_curve25519"), Some(&1));
    }

    #[tokio::test]
    async fn delete_e2e_keys_by_device_wipes_all_three_tables() {
        let db = test_db().await;
        let (user, device) = ("@alice:example.com", "D1");
        let keys = dict(json!({"keys": {"curve25519:D1": "p"}}));
        set_e2e_device_keys(&db, user, device, 1, &keys)
            .await
            .unwrap();
        add_e2e_one_time_keys(&db, user, device, 1, [otk("signed_curve25519", "A", "k")])
            .await
            .unwrap();
        set_e2e_fallback_keys(
            &db,
            user,
            device,
            &dict(json!({"signed_curve25519:F": {"key": "f"}})),
        )
        .await
        .unwrap();

        delete_e2e_keys_by_device(&db, user, device).await.unwrap();

        assert!(
            get_e2e_device_keys_and_signatures(&db, [(user.to_owned(), Some(device.to_owned()))])
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            count_e2e_one_time_keys(&db, user, device).await.unwrap()["signed_curve25519"],
            0
        );
        assert!(
            get_e2e_unused_fallback_key_types(&db, user, device)
                .await
                .unwrap()
                .is_empty()
        );
    }

    // ---------------------------------------------------------- cross-signing keys

    fn signing_key(user: &str, usage: &str, pubkey: &str) -> JsonDict {
        dict(json!({
            "user_id": user,
            "usage": [usage],
            "keys": {format!("ed25519:{pubkey}"): pubkey},
        }))
    }

    #[tokio::test]
    async fn cross_signing_keys_latest_wins_and_reserve_device_namespace() {
        let db = test_db().await;
        let user = "@alice:example.com";

        set_e2e_cross_signing_key(&db, user, "master", &signing_key(user, "master", "M1"), 1)
            .await
            .unwrap();
        // Replacement is a new history row; the pubkey reservation is idempotent.
        set_e2e_cross_signing_key(&db, user, "master", &signing_key(user, "master", "M1"), 3)
            .await
            .unwrap();
        set_e2e_cross_signing_key(
            &db,
            user,
            "self_signing",
            &signing_key(user, "self_signing", "S1"),
            2,
        )
        .await
        .unwrap();

        let row: sea_orm::QueryResult = {
            let backend = db.get_database_backend();
            let stmt = crate::repo::sql_stmt(
                backend,
                "SELECT hidden, display_name FROM devices WHERE user_id = ? AND device_id = ?",
                vec![user.to_owned().into(), "M1".to_owned().into()],
            );
            db.query_one_raw(stmt).await.unwrap().unwrap()
        };
        assert!(row.try_get_by::<bool, _>(0).unwrap());
        assert_eq!(
            row.try_get_by::<String, _>(1).unwrap(),
            "master signing key"
        );

        let keys = get_e2e_cross_signing_key(&db, user, None).await.unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys["master"]["keys"]["ed25519:M1"], json!("M1"));

        let master_only = get_e2e_cross_signing_key(&db, user, Some("master"))
            .await
            .unwrap();
        assert_eq!(master_only.len(), 1);

        let bulk = get_e2e_cross_signing_keys_bulk(&db, [user, "@nobody:example.com"])
            .await
            .unwrap();
        assert_eq!(bulk.len(), 1);
        assert_eq!(
            bulk[user]["self_signing"]["keys"]["ed25519:S1"],
            json!("S1")
        );

        // A real device already holding the pubkey blocks the reservation.
        add_device(&db, user, "TAKEN", false).await;
        let err = reserve_cross_signing_device_id(&db, user, "TAKEN", "master").await;
        assert!(err.is_err());

        let changes = get_e2e_cross_signing_key_changes(&db, 1, 2).await.unwrap();
        assert_eq!(
            changes,
            vec![(2, user.to_owned())],
            "stream window is (from, to]"
        );
    }

    #[tokio::test]
    async fn cross_signing_signatures_upsert() {
        let db = test_db().await;
        let user = "@alice:example.com";
        let item = |sig: &str| SignatureListItem {
            user_id: user.to_owned(),
            key_id: "ed25519:SS".to_owned(),
            target_user_id: user.to_owned(),
            target_device_id: "".to_owned(), // user-signing signature shape
            signature: sig.to_owned(),
        };
        store_e2e_cross_signing_signatures(&db, user, [item("one")])
            .await
            .unwrap();
        store_e2e_cross_signing_signatures(&db, user, [item("two")])
            .await
            .unwrap();

        let all = get_e2e_cross_signing_signatures_for_devices(&db, user, [""])
            .await
            .unwrap();
        assert_eq!(all[""][user]["ed25519:SS"], json!("two"), "upsert replaced");
    }

    #[tokio::test]
    async fn master_key_uia_window() {
        let db = test_db().await;
        let user = "@alice:example.com";

        assert_eq!(
            get_master_cross_signing_key_updatable_before(&db, user)
                .await
                .unwrap(),
            (false, None)
        );
        assert_eq!(
            allow_master_cross_signing_key_replacement_without_uia(&db, user, 1000)
                .await
                .unwrap(),
            None
        );

        set_e2e_cross_signing_key(&db, user, "master", &signing_key(user, "master", "M1"), 1)
            .await
            .unwrap();
        let (exists, before) = get_master_cross_signing_key_updatable_before(&db, user)
            .await
            .unwrap();
        assert!(exists);
        assert_eq!(before, None);

        let deadline = allow_master_cross_signing_key_replacement_without_uia(&db, user, 60_000)
            .await
            .unwrap()
            .expect("grant recorded");
        assert!(deadline >= now_ms());
        let (exists, before) = get_master_cross_signing_key_updatable_before(&db, user)
            .await
            .unwrap();
        assert_eq!((exists, before), (true, Some(deadline)));
    }

    // ------------------------------------------------------------- room-key backup

    #[tokio::test]
    async fn room_keys_version_lifecycle() {
        let db = test_db().await;
        let user = "@alice:example.com";
        let info =
            |algo: &str, auth: &str| dict(json!({"algorithm": algo, "auth_data": {"pub": auth}}));

        assert!(matches!(
            get_e2e_room_keys_version_info(&db, user, None).await,
            Err(DbErr::RecordNotFound(_))
        ));

        let v1 = create_e2e_room_keys_version(&db, user, &info("m.megolm_backup.v1", "a"))
            .await
            .unwrap();
        assert_eq!(v1, 1);
        let v2 = create_e2e_room_keys_version(&db, user, &info("m.megolm_backup.v1", "b"))
            .await
            .unwrap();
        assert_eq!(v2, 2);

        let current = get_e2e_room_keys_version_info(&db, user, None)
            .await
            .unwrap();
        assert_eq!(current["version"], json!("2"), "version is a CS string");
        assert_eq!(current["etag"], json!(0), "NULL etag reads as 0");
        assert_eq!(current["algorithm"], json!("m.megolm_backup.v1"));

        let one = get_e2e_room_keys_version_info(&db, user, Some(1))
            .await
            .unwrap();
        assert_eq!(one["version"], json!("1"));
        assert_eq!(one["auth_data"], json!({"pub": "a"}));

        update_e2e_room_keys_version(&db, user, 2, &info("m.megolm_backup.v1", "c"), Some(7))
            .await
            .unwrap();
        let current = get_e2e_room_keys_version_info(&db, user, None)
            .await
            .unwrap();
        assert_eq!(current["etag"], json!(7));
        assert_eq!(current["auth_data"], json!({"pub": "c"}));

        // Nothing to update is a no-op even for a missing version...
        update_e2e_room_keys_version(&db, user, 99, &dict(json!({})), None)
            .await
            .unwrap();
        // ...but a real write against a missing version is 404.
        assert!(matches!(
            update_e2e_room_keys_version(&db, user, 99, &info("x", "y"), Some(1)).await,
            Err(DbErr::RecordNotFound(_))
        ));

        // Delete the current version: its keys go, the row flips to deleted.
        add_e2e_room_keys(
            &db,
            user,
            2,
            [(
                "!r:example.com".to_owned(),
                "s".to_owned(),
                room_key(0, "x"),
            )],
        )
        .await
        .unwrap();
        delete_e2e_room_keys_version(&db, user, 2).await.unwrap();
        assert_eq!(count_e2e_room_keys(&db, user, 2).await.unwrap(), 0);
        // A deleted version is still readable by its explicit number...
        let deleted = get_e2e_room_keys_version_info(&db, user, Some(2))
            .await
            .unwrap();
        assert_eq!(deleted["version"], json!("2"));
        assert_eq!(deleted["etag"], json!(7), "the delete keeps the last etag");
        // ...but the read/upload paths require a live version.
        assert!(matches!(
            require_live_e2e_room_keys_version(&db, user, 2).await,
            Err(DbErr::RecordNotFound(_))
        ));
        assert!(
            require_live_e2e_room_keys_version(&db, user, 1)
                .await
                .is_ok()
        );
        // Deleting the same version again succeeds (the row still exists);
        // only a version that never existed is a 404.
        delete_e2e_room_keys_version(&db, user, 2).await.unwrap();
        assert!(matches!(
            delete_e2e_room_keys_version(&db, user, 99).await,
            Err(DbErr::RecordNotFound(_))
        ));
        let current = get_e2e_room_keys_version_info(&db, user, None)
            .await
            .unwrap();
        assert_eq!(current["version"], json!("1"), "current ignores deleted");
    }

    #[tokio::test]
    async fn room_keys_sessions_round_trip() {
        let db = test_db().await;
        let user = "@alice:example.com";
        create_e2e_room_keys_version(
            &db,
            user,
            &dict(json!({"algorithm": "m.megolm_backup.v1", "auth_data": {}})),
        )
        .await
        .unwrap();

        let mut unverified = room_key(1, "s3");
        unverified.is_verified = None;
        add_e2e_room_keys(
            &db,
            user,
            1,
            [
                (
                    "!r1:example.com".to_owned(),
                    "s1".to_owned(),
                    room_key(0, "s1"),
                ),
                (
                    "!r1:example.com".to_owned(),
                    "s2".to_owned(),
                    room_key(1, "s2"),
                ),
                ("!r2:example.com".to_owned(), "s3".to_owned(), unverified),
            ],
        )
        .await
        .unwrap();
        assert_eq!(count_e2e_room_keys(&db, user, 1).await.unwrap(), 3);

        let rows = get_e2e_room_keys(&db, user, 1, None, None).await.unwrap();
        assert_eq!(rows.len(), 3);
        for row in &rows {
            assert_eq!(
                row["is_verified"],
                json!(false),
                "GET coerces NULL is_verified to false"
            );
        }

        let one = get_e2e_room_keys(&db, user, 1, Some("!r1:example.com"), Some("s2"))
            .await
            .unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0]["session_data"], json!({"ciphertext": "s2"}));

        let cs = get_e2e_room_keys_cs(&db, user, 1, Some("!r1:example.com"), None)
            .await
            .unwrap();
        let sessions = cs["rooms"]["!r1:example.com"]["sessions"].clone();
        assert_eq!(sessions.as_object().unwrap().len(), 2);
        assert_eq!(
            sessions["s1"]["first_message_index"],
            json!(0),
            "nested CS body"
        );

        // Multi-fetch keeps NULL is_verified as JSON null (merge-policy view).
        let multi = get_e2e_room_keys_multi(
            &db,
            user,
            1,
            [
                ("!r1:example.com".to_owned(), "s1".to_owned()),
                ("!r2:example.com".to_owned(), "s3".to_owned()),
                ("!r2:example.com".to_owned(), "nope".to_owned()),
            ],
        )
        .await
        .unwrap();
        assert_eq!(multi.len(), 2);
        assert_eq!(
            multi["!r2:example.com"]["s3"]["is_verified"],
            JsonValue::Null
        );

        // UPDATE replaces in place and is silent for a missing row.
        update_e2e_room_key(
            &db,
            user,
            1,
            "!r1:example.com",
            "s1",
            &room_key(0, "s1-new"),
        )
        .await
        .unwrap();
        update_e2e_room_key(&db, user, 1, "!r1:example.com", "ghost", &room_key(0, "g"))
            .await
            .unwrap();
        let rows = get_e2e_room_keys(&db, user, 1, Some("!r1:example.com"), Some("s1"))
            .await
            .unwrap();
        assert_eq!(rows[0]["session_data"], json!({"ciphertext": "s1-new"}));

        // put_ is replace-or-insert.
        put_e2e_room_key(
            &db,
            user,
            1,
            "!r1:example.com",
            "s1",
            &room_key(9, "s1-put"),
        )
        .await
        .unwrap();
        put_e2e_room_key(&db, user, 1, "!r1:example.com", "s4", &room_key(0, "s4"))
            .await
            .unwrap();
        assert_eq!(count_e2e_room_keys(&db, user, 1).await.unwrap(), 4);

        // Duplicate session in add_ is an error (Synapse insert semantics).
        assert!(
            add_e2e_room_keys(
                &db,
                user,
                1,
                [(
                    "!r1:example.com".to_owned(),
                    "s2".to_owned(),
                    room_key(0, "dup")
                )]
            )
            .await
            .is_err()
        );

        // Scoped deletes: s4, then the rest of !r1 (s1, s2).
        delete_e2e_room_keys(&db, user, 1, Some("!r1:example.com"), Some("s4"))
            .await
            .unwrap();
        assert_eq!(count_e2e_room_keys(&db, user, 1).await.unwrap(), 3);
        delete_e2e_room_keys(&db, user, 1, Some("!r1:example.com"), None)
            .await
            .unwrap();
        assert_eq!(count_e2e_room_keys(&db, user, 1).await.unwrap(), 1);

        bulk_delete_backup_keys_and_versions_for_user(&db, user)
            .await
            .unwrap();
        assert_eq!(count_e2e_room_keys(&db, user, 1).await.unwrap(), 0);
        assert!(matches!(
            get_e2e_room_keys_version_info(&db, user, None).await,
            Err(DbErr::RecordNotFound(_))
        ));
    }
}
