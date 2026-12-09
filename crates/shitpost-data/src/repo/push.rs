//! Repository free functions for the `push` domain: `pushers`,
//! `deleted_pushers`, `push_rules*`, `event_push_*`.
//!
//! Ports `synapse/storage/databases/main/{pusher,push_rule,event_push_actions}.py`
//! (and `_set_push_actions_for_event_and_users_txn` from `events.py`) with
//! Synapse's SQL semantics: upsert conflict targets, row locking, ordering,
//! batch limits, and the "no-op if the row already exists" behaviour. Multi-
//! statement writes are documented "the caller opens the transaction": pass a
//! `&DatabaseTransaction` (it implements [`ConnectionTrait`]) so the statements
//! commit together. Nothing here hides a Linearizer or a process-local cache.
//!
//! # Pushers stream (MultiWriterIdGenerator)
//!
//! `pushers.id` and `deleted_pushers.stream_id` ARE the pushers-stream
//! positions. They are allocated from the shared `stream_sequences` row named
//! [`PUSHERS_STREAM_SEQUENCE`] (Synapse `sequence_name="pushers_sequence"`),
//! the same allocator row `streams::stream_id_alloc::allocate_stream_ids`
//! bumps — never `MAX(id)+1` on these tables and never a process-local
//! counter. [`allocate_pushers_stream_ids`] is the one helper that does it
//! from a plain [`ConnectionTrait`] (the `streams` allocator takes
//! `&DatabaseTransaction`); callers that need pushers-stream ids should go
//! through it so every id comes from one place. `push_rules_stream.stream_id`
//! likewise comes from [`PUSH_RULES_STREAM_SEQUENCE`] and callers that already
//! hold a stream id pass it in (Synapse allocates inside the store; our design
//! signatures take it as a parameter).
//!
//! # Push rule ids and `priority_class`
//!
//! `push_rules.id` / `push_rules_enable.id` were Synapse in-memory
//! `IdGenerator`s (process-local `MAX+1`) — forbidden here. They are allocated
//! as `max(id) + 1` inside the caller's transaction (the sanctioned durable
//! form; see `docs/design/schema-push.json` `dropped`).
//!
//! `priority_class` is Synapse's numbering (`synapse/push/rulekinds.py`
//! `PRIORITY_CLASS_MAP`): underride=1, sender=2, room=3, content=4,
//! override=5. Higher class runs first; within a class higher `priority` runs
//! first. (`docs/design/schema-push.json` prose says override=0..underride=4 —
//! that is wrong, Synapse wins; use [`priority_class_for_kind`] /
//! [`kind_for_priority_class`] rather than hard-coding either.) Default-rule
//! action overrides are stored with `priority_class = -1`
//! (Synapse `_upsert_push_rule_txn`).
//!
//! # `FilteredPushRules.rules` shape
//!
//! `get_push_rules_for_user` / `bulk_get_push_rules` return the **DB rows**
//! (the user's rules, sorted `priority_class DESC, priority DESC`) as
//!
//! ```json
//! { "user_rules": [ { "rule_id", "priority_class", "priority",
//!                     "conditions", "actions" }, ... ] }
//! ```
//!
//! with `conditions` / `actions` already parsed to JSON values. The baked-in
//! server-default ruleset lives in `shitpost-handlers::push::base_rules`
//! (Synapse `rust/src/push/base_rules.rs`) and is merged one layer up in
//! Synapse's exact execution order (`master` first, then user rules, then the
//! append-base rules) by the handler/evaluator — the data layer does not bake
//! in a second copy of the ruleset. `enabled` is the raw
//! `push_rules_enable` override map (`rule_id -> bool`; absent = the rule's
//! default), matching Synapse `get_push_rules_enabled_for_user`.
//!
//! # Cross-domain reads
//!
//! These queries read `events` (stream_ordering / received_ts) and
//! `receipts_linearized` / `local_current_membership` exactly as Synapse's
//! joins do. Reads of other domains are fine (Synapse's stores do the same);
//! this module never writes outside its own tables except bumping the shared
//! `stream_sequences` allocator rows.

#![allow(clippy::too_many_arguments)] // signatures match the design

use sea_orm::{ConnectionTrait, DatabaseBackend, DbErr, Statement, Value};
use shitpost_core::Result;
use shitpost_core::types::{
    FilteredPushRules, HttpPushAction, PushRuleStreamRow, PusherConfig, PusherDelta,
    RoomNotifCounts, UserPushAction,
};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/// `stream_sequences` row that allocates pushers-stream ids
/// (Synapse `MultiWriterIdGenerator(sequence_name="pushers_sequence")`).
pub const PUSHERS_STREAM_SEQUENCE: &str = "pushers_sequence";

/// `stream_sequences` row that allocates push-rules-stream ids
/// (Synapse `sequence_name="push_rules_stream_sequence"`).
pub const PUSH_RULES_STREAM_SEQUENCE: &str = "push_rules_stream_sequence";

/// Synapse `MAIN_TIMELINE`: the `thread_id` of unthreaded timeline actions.
pub const MAIN_TIMELINE: &str = "main";

/// Synapse `ReceiptTypes.READ`.
pub const RECEIPT_TYPE_READ: &str = "m.read";
/// Synapse `ReceiptTypes.READ_PRIVATE`.
pub const RECEIPT_TYPE_READ_PRIVATE: &str = "m.private_read";

/// Synapse `_insert_push_rules_update_txn` op vocabulary.
pub const OP_ADD: &str = "ADD";
/// See [`OP_ADD`].
pub const OP_DELETE: &str = "DELETE";
/// See [`OP_ADD`].
pub const OP_ENABLE: &str = "ENABLE";
/// See [`OP_ADD`].
pub const OP_DISABLE: &str = "DISABLE";
/// See [`OP_ADD`].
pub const OP_ACTIONS: &str = "ACTIONS";

/// Synapse `DEFAULT_NOTIF_ACTION`: most notif rules store exactly this and it
/// is compressed to the empty string by `_serialize_action`.
pub fn default_notif_action() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!("notify"),
        serde_json::json!({"set_tweak": "highlight", "value": false}),
    ]
}

/// Synapse `DEFAULT_HIGHLIGHT_ACTION`, compressed the same way.
pub fn default_highlight_action() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!("notify"),
        serde_json::json!({"set_tweak": "sound", "value": "default"}),
        serde_json::json!({"set_tweak": "highlight"}),
    ]
}

/// Synapse `PRIORITY_CLASS_MAP` (`synapse/push/rulekinds.py`): Matrix rule kind
/// -> storage integer. `postcontent` (MSC4306) sits between `content` and
/// `room` in evaluation order.
pub fn priority_class_for_kind(kind: &str) -> Option<i16> {
    match kind {
        "underride" => Some(1),
        "sender" => Some(2),
        "room" => Some(3),
        "postcontent" => Some(6),
        "content" => Some(4),
        "override" => Some(5),
        _ => None,
    }
}

/// Inverse of [`priority_class_for_kind`]. `priority_class = -1` (default-rule
/// action overrides) has no kind and returns `None`.
pub fn kind_for_priority_class(priority_class: i16) -> Option<&'static str> {
    match priority_class {
        1 => Some("underride"),
        2 => Some("sender"),
        3 => Some("room"),
        4 => Some("content"),
        5 => Some("override"),
        6 => Some("postcontent"),
        _ => None,
    }
}

/// One `push_rules` row in evaluation order (before base-rule merge).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PushRuleRow {
    pub rule_id: String,
    pub priority_class: i16,
    pub priority: i32,
    pub conditions: serde_json::Value,
    pub actions: serde_json::Value,
}

/// Synapse `NotifCounts`: per-user/room/thread counts. `highlight_count` is
/// never summarised (always counted live from `event_push_actions`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotifCounts {
    pub notify_count: i64,
    pub unread_count: i64,
    pub highlight_count: i64,
}

/// Synapse `RoomNotifCounts` (the full shape): main timeline plus per-thread
/// counts. Used for `/sync` `unread_notifications` +
/// `unread_thread_notifications` (MSC3773). The cross-domain
/// [`RoomNotifCounts`] type is the flattened main-timeline view.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RoomThreadNotifCounts {
    pub main_timeline: NotifCounts,
    /// Thread root event_id -> counts. The `'main'` pseudo-thread is not in
    /// this map; it is `main_timeline`.
    pub threads: HashMap<String, NotifCounts>,
}

/// Synapse `EmailPushAction`: HTTP action plus `received_ts` from `events`.
#[derive(Clone, Debug, PartialEq)]
pub struct EmailPushAction {
    pub room_id: String,
    pub event_id: String,
    pub stream_ordering: i64,
    pub actions: Vec<serde_json::Value>,
    pub received_ts: Option<i64>,
    pub user_id: String,
    pub profile_tag: Option<String>,
}

/// Candidate row of the HTTP range query before the receipt filter:
/// `(event_id, room_id, thread_id, stream_ordering, actions, highlight, profile_tag)`.
type HttpCandidate = (String, String, String, i64, String, bool, Option<String>);

/// Candidate row of the email range query before the receipt filter (adds
/// `received_ts`): `(event_id, room_id, thread_id, stream_ordering, actions,
/// highlight, received_ts, profile_tag)`.
type EmailCandidate = (
    String,
    String,
    String,
    i64,
    String,
    bool,
    Option<i64>,
    Option<String>,
);

/// A local read receipt to fold into `event_push_summary`
/// (`handle_new_receipts_for_notifs` rows, threaded).
#[derive(Clone, Debug, PartialEq)]
pub struct ReceiptForNotifs {
    pub room_id: String,
    pub user_id: String,
    /// `None` = unthreaded receipt (clears every thread's counts).
    pub thread_id: Option<String>,
    /// `receipts_linearized.event_stream_ordering` of the receipted event.
    pub event_stream_ordering: i64,
    /// `receipts_linearized.stream_id` (for bookkeeping callers).
    pub stream_id: i64,
}

// ---------------------------------------------------------------------------
// Small SQL helpers (raw SQL so conflict targets match Synapse exactly)
// ---------------------------------------------------------------------------

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

fn v(s: &str) -> Value {
    Value::from(s.to_owned())
}

fn v_opt(s: Option<&str>) -> Value {
    match s {
        Some(s) => Value::from(s.to_owned()),
        None => Value::String(None),
    }
}

fn v_i64(x: i64) -> Value {
    Value::from(x)
}

fn v_opt_i64(x: Option<i64>) -> Value {
    match x {
        Some(x) => Value::from(x),
        None => Value::BigInt(None),
    }
}

fn v_opt_i16(x: Option<i16>) -> Value {
    match x {
        Some(x) => Value::from(x),
        None => Value::SmallInt(None),
    }
}

/// `column IN (?, ?, ...)` plus its arguments; `None` when `values` is empty
/// (callers substitute a contradiction such as `0 = 1`).
fn in_list(column: &str, values: &[String]) -> Option<(String, Vec<Value>)> {
    if values.is_empty() {
        return None;
    }
    let placeholders = vec!["?"; values.len()].join(", ");
    let args = values.iter().map(|x| Value::from(x.clone())).collect();
    Some((format!("{column} IN ({placeholders})"), args))
}

/// Synapse `_serialize_action`: common action lists compress to the empty
/// string (which is not valid JSON, so no collision).
pub fn serialize_action(actions: &[serde_json::Value], is_highlight: bool) -> String {
    if is_highlight && *actions == default_highlight_action() {
        return String::new();
    }
    if !is_highlight && *actions == default_notif_action() {
        return String::new();
    }
    serde_json::to_string(actions).unwrap_or_else(|_| "[]".to_owned())
}

/// Synapse `_deserialize_action`: undo the empty-string compression.
pub fn deserialize_action(actions: &str, is_highlight: bool) -> Vec<serde_json::Value> {
    if actions.is_empty() {
        return if is_highlight {
            default_highlight_action()
        } else {
            default_notif_action()
        };
    }
    serde_json::from_str(actions).unwrap_or_else(|_| vec![serde_json::json!("notify")])
}

/// Synapse `_action_has_highlight`: a `set_tweak: highlight` action whose
/// `value` is absent or truthy. `value: false` does not highlight.
pub fn action_has_highlight(actions: &[serde_json::Value]) -> bool {
    for action in actions {
        let Some(obj) = action.as_object() else {
            continue;
        };
        if obj.get("set_tweak").and_then(|x| x.as_str()) != Some("highlight") {
            continue;
        }
        let value = obj
            .get("value")
            .cloned()
            .unwrap_or(serde_json::Value::Bool(true));
        if value != serde_json::Value::Bool(false) {
            return true;
        }
    }
    false
}

/// Synapse `add_push_actions_to_staging`: `notif = 1` iff the literal string
/// `"notify"` is one of the actions.
fn action_has_notify(actions: &[serde_json::Value]) -> bool {
    actions.iter().any(|a| a == &serde_json::json!("notify"))
}

// ---------------------------------------------------------------------------
// Stream id allocation
// ---------------------------------------------------------------------------

/// Allocate `n` pushers-stream ids from [`PUSHERS_STREAM_SEQUENCE`].
///
/// Same statements as `streams::stream_id_alloc::allocate_stream_ids`
/// (which takes `&DatabaseTransaction`): the `stream_sequences` row is
/// provisioned at 0 on first use, then bumped by `n`; the ids are
/// `last_id - n + 1 ..= last_id` of the new watermark. Pass a
/// `&DatabaseTransaction` so a rollback hands the ids back — the row lock is
/// the only serialisation point and it is held for that transaction.
pub async fn allocate_pushers_stream_ids<C: ConnectionTrait>(
    db: &C,
    n: u32,
) -> Result<Vec<i64>, DbErr> {
    allocate_stream_ids(db, PUSHERS_STREAM_SEQUENCE, n).await
}

/// Allocate `n` push-rules-stream ids from [`PUSH_RULES_STREAM_SEQUENCE`].
/// See [`allocate_pushers_stream_ids`].
pub async fn allocate_push_rules_stream_ids<C: ConnectionTrait>(
    db: &C,
    n: u32,
) -> Result<Vec<i64>, DbErr> {
    allocate_stream_ids(db, PUSH_RULES_STREAM_SEQUENCE, n).await
}

async fn allocate_stream_ids<C: ConnectionTrait>(
    db: &C,
    sequence_name: &str,
    n: u32,
) -> Result<Vec<i64>, DbErr> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let n = i64::from(n);
    // Provision on first use without aborting a concurrent transaction.
    match db.get_database_backend() {
        DatabaseBackend::MySql => {
            db.execute_raw(stmt(
                db,
                "INSERT IGNORE INTO stream_sequences (stream_name, last_id) VALUES (?, 0)",
                vec![v(sequence_name)],
            ))
            .await?;
        }
        _ => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO stream_sequences (stream_name, last_id) VALUES (?, 0)
                 ON CONFLICT (stream_name) DO NOTHING",
                vec![v(sequence_name)],
            ))
            .await?;
        }
    }
    let delta = "UPDATE stream_sequences SET last_id = last_id + ? WHERE stream_name = ?";
    let last_id: i64 = match db.get_database_backend() {
        DatabaseBackend::MySql => {
            let updated = db
                .execute_raw(stmt(db, delta, vec![v_i64(n), v(sequence_name)]))
                .await?;
            if updated.rows_affected() == 0 {
                return Err(DbErr::RecordNotFound(format!(
                    "stream_sequences: {sequence_name}"
                )));
            }
            let row = db
                .query_one_raw(stmt(
                    db,
                    "SELECT last_id FROM stream_sequences WHERE stream_name = ?",
                    vec![v(sequence_name)],
                ))
                .await?
                .ok_or_else(|| {
                    DbErr::RecordNotFound(format!("stream_sequences: {sequence_name}"))
                })?;
            row.try_get_by_index(0)?
        }
        _ => {
            let row = db
                .query_one_raw(stmt(
                    db,
                    &format!("{delta} RETURNING last_id"),
                    vec![v_i64(n), v(sequence_name)],
                ))
                .await?
                .ok_or_else(|| {
                    DbErr::RecordNotFound(format!("stream_sequences: {sequence_name}"))
                })?;
            row.try_get_by_index(0)?
        }
    };
    Ok((last_id - n + 1..=last_id).collect())
}

// ---------------------------------------------------------------------------
// Pushers (PusherStore / PusherWorkerStore)
// ---------------------------------------------------------------------------

fn decode_pusher_row(row: &sea_orm::QueryResult) -> Result<Option<PusherConfig>, DbErr> {
    let id: i64 = row.try_get_by_index(0)?;
    let data: Option<String> = row.try_get_by_index(10)?;
    let data_json = match data.as_deref() {
        None | Some("") => None,
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(json) => Some(json),
            Err(_) => {
                // Synapse `_decode_pushers_rows` drops rows with broken JSON.
                let _ = id;
                return Ok(None);
            }
        },
    };
    Ok(Some(PusherConfig {
        user_name: row.try_get_by_index(1)?,
        profile_tag: row.try_get_by_index(2)?,
        kind: row.try_get_by_index(3)?,
        app_id: row.try_get_by_index(4)?,
        app_display_name: row.try_get_by_index(5)?,
        device_display_name: row.try_get_by_index(6)?,
        pushkey: row.try_get_by_index(7)?,
        ts: row.try_get_by_index(8)?,
        lang: row.try_get_by_index(9)?,
        data: data_json,
        enabled: row.try_get_by_index(11)?,
        device_id: row.try_get_by_index(12)?,
        last_stream_ordering: row.try_get_by_index(13)?,
    }))
}

const PUSHER_COLUMNS: &str = "id, user_name, profile_tag, kind, app_id, app_display_name, \
     device_display_name, pushkey, ts, lang, data, enabled, device_id, last_stream_ordering";

async fn get_pushers_where<C: ConnectionTrait>(
    db: &C,
    where_sql: &str,
    args: Vec<Value>,
) -> Result<Vec<PusherConfig>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!("SELECT {PUSHER_COLUMNS} FROM pushers WHERE {where_sql}"),
            args,
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        if let Some(cfg) = decode_pusher_row(row)? {
            out.push(cfg);
        }
    }
    Ok(out)
}

/// Synapse `PusherStore.add_pusher` (`simple_upsert` on
/// `(app_id, pushkey, user_name)`): every update also bumps `id` to a freshly
/// allocated pushers-stream id, which is how the pushers stream advances.
/// `last_success` / `failing_since` are NOT reset by an upsert (Synapse does
/// not include them in `values`). `instance_name` is left `NULL` here — see
/// [`add_pusher_with_instance`].
///
/// The caller opens the transaction: allocation + upsert must commit together.
pub async fn add_pusher<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    kind: &str,
    app_id: &str,
    app_display_name: &str,
    device_display_name: &str,
    pushkey: &str,
    pushkey_ts: i64,
    lang: Option<&str>,
    data: Option<&serde_json::Value>,
    last_stream_ordering: i64,
    profile_tag: &str,
    enabled: bool,
    device_id: Option<&str>,
) -> Result<(), DbErr> {
    add_pusher_with_instance(
        db,
        user_id,
        kind,
        app_id,
        app_display_name,
        device_display_name,
        pushkey,
        pushkey_ts,
        lang,
        data,
        last_stream_ordering,
        profile_tag,
        enabled,
        device_id,
        None,
    )
    .await
}

/// [`add_pusher`] with an explicit `instance_name` (the MultiWriterIdGenerator
/// writer label). Use this when the caller is a named stream writer.
pub async fn add_pusher_with_instance<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    kind: &str,
    app_id: &str,
    app_display_name: &str,
    device_display_name: &str,
    pushkey: &str,
    pushkey_ts: i64,
    lang: Option<&str>,
    data: Option<&serde_json::Value>,
    last_stream_ordering: i64,
    profile_tag: &str,
    enabled: bool,
    device_id: Option<&str>,
    instance_name: Option<&str>,
) -> Result<(), DbErr> {
    let ids = allocate_pushers_stream_ids(db, 1).await?;
    let stream_id = ids[0];
    let data_text = data.map(|d| serde_json::to_string(d).unwrap_or_else(|_| "null".to_owned()));
    let params = || {
        vec![
            v_i64(stream_id),
            v(user_id),
            v(profile_tag),
            v(kind),
            v(app_id),
            v(app_display_name),
            v(device_display_name),
            v(pushkey),
            v_i64(pushkey_ts),
            v_opt(lang),
            v_opt(data_text.as_deref()),
            Value::from(enabled),
            v_opt(device_id),
            v_i64(last_stream_ordering),
            v_opt(instance_name),
        ]
    };
    match db.get_database_backend() {
        DatabaseBackend::MySql => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO pushers (id, user_name, profile_tag, kind, app_id, app_display_name,
                     device_display_name, pushkey, ts, lang, data, enabled, device_id,
                     last_stream_ordering, instance_name)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                     id = VALUES(id), profile_tag = VALUES(profile_tag), kind = VALUES(kind),
                     app_display_name = VALUES(app_display_name),
                     device_display_name = VALUES(device_display_name), ts = VALUES(ts),
                     lang = VALUES(lang), data = VALUES(data),
                     last_stream_ordering = VALUES(last_stream_ordering),
                     enabled = VALUES(enabled), device_id = VALUES(device_id),
                     instance_name = VALUES(instance_name)",
                params(),
            ))
            .await?;
        }
        _ => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO pushers (id, user_name, profile_tag, kind, app_id, app_display_name,
                     device_display_name, pushkey, ts, lang, data, enabled, device_id,
                     last_stream_ordering, instance_name)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT (app_id, pushkey, user_name) DO UPDATE SET
                     id = excluded.id, profile_tag = excluded.profile_tag,
                     kind = excluded.kind, app_display_name = excluded.app_display_name,
                     device_display_name = excluded.device_display_name, ts = excluded.ts,
                     lang = excluded.lang, data = excluded.data,
                     last_stream_ordering = excluded.last_stream_ordering,
                     enabled = excluded.enabled, device_id = excluded.device_id,
                     instance_name = excluded.instance_name",
                params(),
            ))
            .await?;
        }
    }
    Ok(())
}

/// Synapse `PusherStore.delete_pusher_by_app_id_pushkey_user_id`: delete every
/// pusher matching the key (Synapse deletes all, "if there are multiple delete
/// them all") and insert one `deleted_pushers` tombstone carrying the caller's
/// allocated `stream_id`. Duplicates in `deleted_pushers` are allowed.
///
/// The caller opens the transaction and allocates `stream_id` with
/// [`allocate_pushers_stream_ids`].
pub async fn delete_pusher_by_app_id_pushkey_user_id<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
    stream_id: i64,
) -> Result<(), DbErr> {
    delete_pusher_with_instance(db, app_id, pushkey, user_id, stream_id, None).await
}

/// [`delete_pusher_by_app_id_pushkey_user_id`] with an explicit writer label.
pub async fn delete_pusher_with_instance<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
    stream_id: i64,
    instance_name: Option<&str>,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "DELETE FROM pushers WHERE app_id = ? AND pushkey = ? AND user_name = ?",
        vec![v(app_id), v(pushkey), v(user_id)],
    ))
    .await?;
    insert_deleted_pusher(db, stream_id, app_id, pushkey, user_id, instance_name).await
}

async fn insert_deleted_pusher<C: ConnectionTrait>(
    db: &C,
    stream_id: i64,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
    instance_name: Option<&str>,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "INSERT INTO deleted_pushers (stream_id, app_id, pushkey, user_id, instance_name)
         VALUES (?, ?, ?, ?, ?)",
        vec![
            v_i64(stream_id),
            v(app_id),
            v(pushkey),
            v(user_id),
            v_opt(instance_name),
        ],
    ))
    .await?;
    Ok(())
}

/// Synapse `PusherStore.delete_all_pushers_for_user`: account deactivation /
/// device deletion. One `deleted_pushers` tombstone per deleted pusher; the
/// stream ids are allocated here (the design signature carries none).
/// Synapse accepts the small race where a pusher is added mid-delete ("the
/// worst case is we don't stop a pusher until the next restart").
///
/// The caller opens the transaction.
pub async fn delete_all_pushers_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<(), DbErr> {
    delete_all_pushers_for_user_with_instance(db, user_id, None).await
}

/// [`delete_all_pushers_for_user`] with an explicit writer label.
pub async fn delete_all_pushers_for_user_with_instance<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    instance_name: Option<&str>,
) -> Result<(), DbErr> {
    let pushers = get_pushers_by_user_id(db, user_id).await?;
    if pushers.is_empty() {
        return Ok(());
    }
    let ids =
        allocate_pushers_stream_ids(db, u32::try_from(pushers.len()).unwrap_or(u32::MAX)).await?;
    db.execute_raw(stmt(
        db,
        "DELETE FROM pushers WHERE user_name = ?",
        vec![v(user_id)],
    ))
    .await?;
    for (stream_id, pusher) in ids.into_iter().zip(pushers.iter()) {
        insert_deleted_pusher(
            db,
            stream_id,
            &pusher.app_id,
            &pusher.pushkey,
            user_id,
            instance_name,
        )
        .await?;
    }
    Ok(())
}

/// Synapse `PusherWorkerStore.get_pushers_by_user_id`.
pub async fn get_pushers_by_user_id<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<Vec<PusherConfig>, DbErr> {
    get_pushers_where(db, "user_name = ?", vec![v(user_id)]).await
}

/// Synapse `PusherWorkerStore.get_pushers_by_app_id_and_pushkey`: all users
/// sharing an `(app_id, pushkey)` (postPusher / push-gateway lookup).
pub async fn get_pushers_by_app_id_and_pushkey<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
) -> Result<Vec<PusherConfig>, DbErr> {
    get_pushers_where(
        db,
        "app_id = ? AND pushkey = ?",
        vec![v(app_id), v(pushkey)],
    )
    .await
}

/// Single pusher by its natural key, if present.
pub async fn get_pusher_by_app_id_pushkey_user_id<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
) -> Result<Option<PusherConfig>, DbErr> {
    let mut rows = get_pushers_where(
        db,
        "app_id = ? AND pushkey = ? AND user_name = ?",
        vec![v(app_id), v(pushkey), v(user_id)],
    )
    .await?;
    Ok(rows.pop())
}

/// Synapse `PusherWorkerStore.get_enabled_pushers`: only `enabled` pushers are
/// started by the pusher worker. (`COALESCE(enabled, TRUE)` in Synapse; our
/// column is NOT NULL DEFAULT TRUE.)
pub async fn get_enabled_pushers<C: ConnectionTrait>(db: &C) -> Result<Vec<PusherConfig>, DbErr> {
    get_pushers_where(db, "enabled = TRUE", vec![]).await
}

/// Synapse `PusherWorkerStore.get_all_updated_pushers_rows`: the pushers
/// replication stream, reading `pushers.id` and `deleted_pushers.stream_id` as
/// one stream. `(updates, upper_bound, limited)`; when limited the upper bound
/// is the last returned id so the caller can resume. Each table is queried
/// with its own `LIMIT` and the two lists are merged by id (Synapse's exact
/// batching behaviour, including `>= limit` marking limited).
pub async fn get_all_updated_pushers_rows<C: ConnectionTrait>(
    db: &C,
    last_id: i64,
    current_id: i64,
    limit: i64,
) -> Result<(Vec<(i64, PusherDelta)>, i64, bool), DbErr> {
    if last_id == current_id {
        return Ok((Vec::new(), current_id, false));
    }
    let add_rows = db
        .query_all_raw(stmt(
            db,
            "SELECT id, user_name, app_id, pushkey, kind
             FROM pushers
             WHERE ? < id AND id <= ?
             ORDER BY id ASC LIMIT ?",
            vec![v_i64(last_id), v_i64(current_id), v_i64(limit)],
        ))
        .await?;
    let mut updates: Vec<(i64, PusherDelta)> = Vec::with_capacity(add_rows.len());
    for row in &add_rows {
        updates.push((
            row.try_get_by_index(0)?,
            PusherDelta {
                user_name: row.try_get_by_index(1)?,
                app_id: row.try_get_by_index(2)?,
                pushkey: row.try_get_by_index(3)?,
                kind: row.try_get_by_index(4)?,
                deleted: false,
            },
        ));
    }
    let del_rows = db
        .query_all_raw(stmt(
            db,
            "SELECT stream_id, user_id, app_id, pushkey
             FROM deleted_pushers
             WHERE ? < stream_id AND stream_id <= ?
             ORDER BY stream_id ASC LIMIT ?",
            vec![v_i64(last_id), v_i64(current_id), v_i64(limit)],
        ))
        .await?;
    for row in &del_rows {
        updates.push((
            row.try_get_by_index(0)?,
            PusherDelta {
                user_name: row.try_get_by_index(1)?,
                app_id: row.try_get_by_index(2)?,
                pushkey: row.try_get_by_index(3)?,
                kind: None,
                deleted: true,
            },
        ));
    }
    updates.sort_by_key(|(id, _)| *id);
    let mut upper_bound = current_id;
    let mut limited = false;
    if updates.len() as i64 >= limit {
        limited = true;
        upper_bound = updates.last().map(|(id, _)| *id).unwrap_or(current_id);
    }
    Ok((updates, upper_bound, limited))
}

/// Synapse `PusherWorkerStore.get_if_user_has_pusher` (the SQL behind the
/// `@cached` decorator; the cache becomes memcached and is not load-bearing).
pub async fn get_if_user_has_pusher<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<bool, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT 1 FROM pushers WHERE user_name = ? LIMIT 1",
            vec![v(user_id)],
        ))
        .await?;
    Ok(row.is_some())
}

/// Synapse `update_pusher_last_stream_ordering`: the pusher worker's success
/// watermark after a delivery.
pub async fn update_pusher_last_stream_ordering<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
    last_stream_ordering: i64,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "UPDATE pushers SET last_stream_ordering = ?
         WHERE app_id = ? AND pushkey = ? AND user_name = ?",
        vec![
            v_i64(last_stream_ordering),
            v(app_id),
            v(pushkey),
            v(user_id),
        ],
    ))
    .await?;
    Ok(())
}

/// Synapse `update_pusher_last_stream_ordering_and_success`: also stamps
/// `last_success`. Returns `false` when the pusher has been deleted meanwhile
/// (Synapse's "does the pusher still exist" answer).
pub async fn update_pusher_last_stream_ordering_and_success<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
    last_stream_ordering: i64,
    last_success: i64,
) -> Result<bool, DbErr> {
    let res = db
        .execute_raw(stmt(
            db,
            "UPDATE pushers SET last_stream_ordering = ?, last_success = ?
             WHERE app_id = ? AND pushkey = ? AND user_name = ?",
            vec![
                v_i64(last_stream_ordering),
                v_i64(last_success),
                v(app_id),
                v(pushkey),
                v(user_id),
            ],
        ))
        .await?;
    Ok(res.rows_affected() > 0)
}

/// Synapse `update_pusher_failing_since`: the failure watermark (CS-visible
/// via getPushers `failing_since`).
pub async fn update_pusher_failing_since<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
    failing_since: Option<i64>,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "UPDATE pushers SET failing_since = ?
         WHERE app_id = ? AND pushkey = ? AND user_name = ?",
        vec![v_opt_i64(failing_since), v(app_id), v(pushkey), v(user_id)],
    ))
    .await?;
    Ok(())
}

/// The pusher's `failing_since` watermark — the durable half of Synapse's
/// delivery-failure state (the delivery loop derives its backoff from it).
pub async fn get_pusher_failing_since<C: ConnectionTrait>(
    db: &C,
    app_id: &str,
    pushkey: &str,
    user_id: &str,
) -> Result<Option<i64>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT failing_since FROM pushers
             WHERE app_id = ? AND pushkey = ? AND user_name = ?",
            vec![v(app_id), v(pushkey), v(user_id)],
        ))
        .await?;
    match row {
        Some(row) => Ok(row.try_get_by_index::<Option<i64>>(0)?),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Push rules (PushRulesWorkerStore / PushRulesStore)
// ---------------------------------------------------------------------------

fn row_to_push_rule(row: &sea_orm::QueryResult) -> Result<(String, PushRuleRow), DbErr> {
    let user_name: String = row.try_get_by_index(0)?;
    let rule = PushRuleRow {
        rule_id: row.try_get_by_index(1)?,
        priority_class: row.try_get_by_index(2)?,
        priority: row.try_get_by_index(3)?,
        conditions: parse_json_text(row.try_get_by_index::<String>(4)?),
        actions: parse_json_text(row.try_get_by_index::<String>(5)?),
    };
    Ok((user_name, rule))
}

fn parse_json_text(raw: String) -> serde_json::Value {
    serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null)
}

/// Synapse `get_push_rules_for_user` + `_load_rules` DB half: the user's
/// `push_rules` rows sorted by `(-priority_class, -priority)`, merged with the
/// `push_rules_enable` override map. Baked-in defaults are merged one layer up
/// (`shitpost-handlers::push::base_rules`) — see the module docs.
pub async fn get_push_rules_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<FilteredPushRules, DbErr> {
    let rows = get_push_rules_rows_for_user(db, user_id).await?;
    let enabled = get_push_rules_enabled_for_user(db, user_id).await?;
    Ok(FilteredPushRules {
        rules: rules_json(&rows),
        enabled,
    })
}

/// The user's `push_rules` rows in evaluation order
/// (`ORDER BY priority_class DESC, priority DESC`, Synapse's sort).
pub async fn get_push_rules_rows_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<Vec<PushRuleRow>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT user_name, rule_id, priority_class, priority, conditions, actions
             FROM push_rules
             WHERE user_name = ?
             ORDER BY priority_class DESC, priority DESC",
            vec![v(user_id)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(row_to_push_rule(row)?.1);
    }
    Ok(out)
}

fn rules_json(rows: &[PushRuleRow]) -> serde_json::Value {
    let user_rules: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "rule_id": r.rule_id,
                "priority_class": r.priority_class,
                "priority": r.priority,
                "conditions": r.conditions,
                "actions": r.actions,
            })
        })
        .collect();
    serde_json::json!({ "user_rules": user_rules })
}

/// Synapse `get_push_rules_enabled_for_user`: raw override map. An absent rule
/// means "use the rule's default"; a present row is `bool(enabled)` exactly as
/// Synapse computes it (`NULL` -> `false`, matching Python `bool(None)`).
pub async fn get_push_rules_enabled_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<HashMap<String, bool>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT rule_id, enabled FROM push_rules_enable WHERE user_name = ?",
            vec![v(user_id)],
        ))
        .await?;
    let mut out = HashMap::with_capacity(rows.len());
    for row in &rows {
        let rule_id: String = row.try_get_by_index(0)?;
        let enabled: Option<i16> = row.try_get_by_index(1)?;
        out.insert(rule_id, enabled.unwrap_or(0) != 0);
    }
    Ok(out)
}

/// Synapse `have_push_rules_changed_for_user` (the SQL half — Synapse's
/// `StreamChangeCache` pre-filter is process-local and forbidden; the SQL is
/// authoritative). True when the user's `push_rules_stream` advanced past
/// `stream_id`.
pub async fn have_push_rules_changed_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    stream_id: i64,
) -> Result<bool, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT COUNT(stream_id) FROM push_rules_stream WHERE user_id = ? AND ? < stream_id",
            vec![v(user_id), v_i64(stream_id)],
        ))
        .await?;
    let count: i64 = match row {
        Some(row) => row.try_get_by_index(0)?,
        None => 0,
    };
    Ok(count > 0)
}

/// Synapse `bulk_get_push_rules` (the `@cachedList` bulk path used by
/// `BulkPushRuleEvaluator` at persist time).
pub async fn bulk_get_push_rules<C: ConnectionTrait>(
    db: &C,
    user_ids: &[String],
) -> Result<HashMap<String, FilteredPushRules>, DbErr> {
    let mut out = HashMap::new();
    if user_ids.is_empty() {
        return Ok(out);
    }
    let enabled_by_user = bulk_get_push_rules_enabled(db, user_ids).await?;
    // Rows for every requested user in one query, sorted the same way, then
    // grouped (Synapse sorts the combined row list before grouping).
    let mut all: Vec<(String, PushRuleRow)> = Vec::new();
    for chunk in user_ids.chunks(1000) {
        let Some((clause, args)) = in_list("user_name", chunk) else {
            continue;
        };
        let rows = db
            .query_all_raw(stmt(
                db,
                &format!(
                    "SELECT user_name, rule_id, priority_class, priority, conditions, actions
                     FROM push_rules
                     WHERE {clause}
                     ORDER BY priority_class DESC, priority DESC"
                ),
                args,
            ))
            .await?;
        for row in &rows {
            all.push(row_to_push_rule(row)?);
        }
    }
    for user_id in user_ids {
        let rows: Vec<PushRuleRow> = all
            .iter()
            .filter(|(u, _)| u == user_id)
            .map(|(_, r)| r.clone())
            .collect();
        out.insert(
            user_id.clone(),
            FilteredPushRules {
                rules: rules_json(&rows),
                enabled: enabled_by_user.get(user_id).cloned().unwrap_or_default(),
            },
        );
    }
    Ok(out)
}

/// Synapse `bulk_get_push_rules_enabled`.
pub async fn bulk_get_push_rules_enabled<C: ConnectionTrait>(
    db: &C,
    user_ids: &[String],
) -> Result<HashMap<String, HashMap<String, bool>>, DbErr> {
    let mut out: HashMap<String, HashMap<String, bool>> = HashMap::new();
    if user_ids.is_empty() {
        return Ok(out);
    }
    for user_id in user_ids {
        out.insert(user_id.clone(), HashMap::new());
    }
    for chunk in user_ids.chunks(1000) {
        let Some((clause, args)) = in_list("user_name", chunk) else {
            continue;
        };
        let rows = db
            .query_all_raw(stmt(
                db,
                &format!(
                    "SELECT user_name, rule_id, enabled FROM push_rules_enable WHERE {clause}"
                ),
                args,
            ))
            .await?;
        for row in &rows {
            let user_name: String = row.try_get_by_index(0)?;
            let rule_id: String = row.try_get_by_index(1)?;
            let enabled: Option<i16> = row.try_get_by_index(2)?;
            out.entry(user_name)
                .or_default()
                .insert(rule_id, enabled.unwrap_or(0) != 0);
        }
    }
    Ok(out)
}

/// Synapse `get_all_push_rule_updates`: replication stream over
/// `push_rules_stream` (full rows — richer than Synapse's replication tuple,
/// which only carries the user id). Limited when exactly `limit` rows came
/// back (Synapse's `== limit` test).
pub async fn get_all_push_rule_updates<C: ConnectionTrait>(
    db: &C,
    last_id: i64,
    current_id: i64,
    limit: i64,
) -> Result<(Vec<(i64, PushRuleStreamRow)>, i64, bool), DbErr> {
    if last_id == current_id {
        return Ok((Vec::new(), current_id, false));
    }
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT stream_id, event_stream_ordering, user_id, rule_id, op,
                    priority_class, priority, conditions, actions
             FROM push_rules_stream
             WHERE ? < stream_id AND stream_id <= ?
             ORDER BY stream_id ASC
             LIMIT ?",
            vec![v_i64(last_id), v_i64(current_id), v_i64(limit)],
        ))
        .await?;
    let mut updates = Vec::with_capacity(rows.len());
    for row in &rows {
        let conditions: Option<String> = row.try_get_by_index(7)?;
        let actions: Option<String> = row.try_get_by_index(8)?;
        updates.push((
            row.try_get_by_index::<i64>(0)?,
            PushRuleStreamRow {
                stream_id: row.try_get_by_index(0)?,
                event_stream_ordering: row.try_get_by_index(1)?,
                user_id: row.try_get_by_index(2)?,
                rule_id: row.try_get_by_index(3)?,
                op: row.try_get_by_index(4)?,
                priority_class: row.try_get_by_index(5)?,
                priority: row.try_get_by_index(6)?,
                conditions: conditions.map(parse_json_text),
                actions: actions.map(parse_json_text),
            },
        ));
    }
    let mut upper_bound = current_id;
    let mut limited = false;
    if updates.len() as i64 == limit {
        limited = true;
        upper_bound = updates.last().map(|(id, _)| *id).unwrap_or(current_id);
    }
    Ok((updates, upper_bound, limited))
}

/// `events.stream_ordering` as of now — Synapse writes
/// `push_rules_stream.event_stream_ordering = self._stream_id_gen.get_current_token()`.
/// We use the committed maximum of `events.stream_ordering` (cross-domain
/// read); 0 when no events have been persisted.
async fn current_event_stream_ordering<C: ConnectionTrait>(db: &C) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(stmt(db, "SELECT MAX(stream_ordering) FROM events", vec![]))
        .await?;
    match row {
        Some(row) => Ok(row.try_get_by_index::<Option<i64>>(0)?.unwrap_or(0)),
        None => Ok(0),
    }
}

/// Synapse `_insert_push_rules_update_txn`: one `push_rules_stream` row. The
/// trailing `data` is per-op: ADD carries all four columns, ACTIONS only
/// `actions`, the rest none.
async fn insert_push_rules_update<C: ConnectionTrait>(
    db: &C,
    stream_id: i64,
    event_stream_ordering: i64,
    user_id: &str,
    rule_id: &str,
    op: &str,
    data: (Option<i16>, Option<i32>, Option<&str>, Option<&str>),
) -> Result<(), DbErr> {
    let (priority_class, priority, conditions, actions) = data;
    db.execute_raw(stmt(
        db,
        "INSERT INTO push_rules_stream (stream_id, event_stream_ordering, user_id, rule_id, op,
             priority_class, priority, conditions, actions, instance_name)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
        vec![
            v_i64(stream_id),
            v_i64(event_stream_ordering),
            v(user_id),
            v(rule_id),
            v(op),
            v_opt_i16(priority_class),
            match priority {
                Some(p) => Value::Int(Some(p)),
                None => Value::Int(None),
            },
            v_opt(conditions),
            v_opt(actions),
        ],
    ))
    .await?;
    Ok(())
}

/// Synapse `_upsert_push_rule_txn`: UPDATE first, INSERT (with a fresh
/// `max(id)+1`) only when no row matched, always write `push_rules_stream`
/// with `op=ADD` (Synapse uses ADD for both add and update), and ensure a
/// `push_rules_enable` row exists (`INSERT ... ON CONFLICT DO NOTHING`,
/// enabled=1).
async fn upsert_push_rule_txn<C: ConnectionTrait>(
    db: &C,
    stream_id: i64,
    event_stream_ordering: i64,
    user_id: &str,
    rule_id: &str,
    priority_class: i16,
    priority: i32,
    conditions_json: &str,
    actions_json: &str,
    update_stream: bool,
) -> Result<(), DbErr> {
    let updated = db
        .execute_raw(stmt(
            db,
            "UPDATE push_rules
             SET priority_class = ?, priority = ?, conditions = ?, actions = ?
             WHERE user_name = ? AND rule_id = ?",
            vec![
                Value::from(priority_class),
                Value::from(priority),
                v(conditions_json),
                v(actions_json),
                v(user_id),
                v(rule_id),
            ],
        ))
        .await?;
    if updated.rows_affected() == 0 {
        let id = next_push_rule_id(db, "push_rules").await?;
        db.execute_raw(stmt(
            db,
            "INSERT INTO push_rules (id, user_name, rule_id, priority_class, priority, conditions, actions)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            vec![
                v_i64(id),
                v(user_id),
                v(rule_id),
                Value::from(priority_class),
                Value::from(priority),
                v(conditions_json),
                v(actions_json),
            ],
        ))
        .await?;
    }
    if update_stream {
        insert_push_rules_update(
            db,
            stream_id,
            event_stream_ordering,
            user_id,
            rule_id,
            OP_ADD,
            (
                Some(priority_class),
                Some(priority),
                Some(conditions_json),
                Some(actions_json),
            ),
        )
        .await?;
    }
    // Enabledness defaults to true; Synapse ignores conflicts.
    let enable_id = next_push_rule_id(db, "push_rules_enable").await?;
    match db.get_database_backend() {
        DatabaseBackend::MySql => {
            db.execute_raw(stmt(
                db,
                "INSERT IGNORE INTO push_rules_enable (id, user_name, rule_id, enabled)
                 VALUES (?, ?, ?, 1)",
                vec![v_i64(enable_id), v(user_id), v(rule_id)],
            ))
            .await?;
        }
        _ => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO push_rules_enable (id, user_name, rule_id, enabled)
                 VALUES (?, ?, ?, 1)
                 ON CONFLICT (user_name, rule_id) DO NOTHING",
                vec![v_i64(enable_id), v(user_id), v(rule_id)],
            ))
            .await?;
        }
    }
    Ok(())
}

/// Durable `IdGenerator` substitution: `max(id) + 1` over the table, inside
/// the caller's transaction (the PK rejects racing duplicates).
async fn next_push_rule_id<C: ConnectionTrait>(db: &C, table: &str) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            &format!("SELECT COALESCE(MAX(id), 0) + 1 FROM {table}"),
            vec![],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom(format!("no id row for {table}")))?;
    row.try_get_by_index(0)
}

/// Synapse `PushRulesStore.add_push_rule` (`_add_push_rule_highest_priority_txn`
/// when neither anchor is given, `_add_push_rule_relative_txn` otherwise):
/// renumber `priority` within the class, upsert the rule, write
/// `push_rules_stream` (op=ADD).
///
/// `stream_id` is allocated by the caller
/// ([`allocate_push_rules_stream_ids`]); `event_stream_ordering` is stamped
/// from `events` internally (the design signature does not carry it).
/// The caller opens the transaction: the anchor `SELECT ... FOR UPDATE` is
/// the serialisation point on PostgreSQL (SQLite serialises write
/// transactions wholesale).
pub async fn add_push_rule<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    rule_id: &str,
    priority_class: i16,
    conditions: &[serde_json::Value],
    actions: &[serde_json::Value],
    before: Option<&str>,
    after: Option<&str>,
    stream_id: i64,
) -> Result<(), DbErr> {
    let event_stream_ordering = current_event_stream_ordering(db).await?;
    let conditions_json = serde_json::to_string(conditions).unwrap_or_else(|_| "[]".to_owned());
    let actions_json = serde_json::to_string(actions).unwrap_or_else(|_| "[]".to_owned());
    if before.is_some() || after.is_some() {
        let relative_to = before.or(after).unwrap_or_default();
        let for_update = if db.get_database_backend() == DatabaseBackend::Postgres {
            " FOR UPDATE"
        } else {
            ""
        };
        let row = db
            .query_one_raw(stmt(
                db,
                &format!(
                    "SELECT priority, priority_class FROM push_rules
                     WHERE user_name = ? AND rule_id = ?{for_update}"
                ),
                vec![v(user_id), v(relative_to)],
            ))
            .await?;
        let Some(row) = row else {
            return Err(DbErr::RecordNotFound(format!(
                "before/after rule not found: {relative_to}"
            )));
        };
        let base_priority: i32 = row.try_get_by_index(0)?;
        let base_class: i16 = row.try_get_by_index(1)?;
        if base_class != priority_class {
            return Err(DbErr::Custom(
                "Given priority class does not match class of relative rule".to_owned(),
            ));
        }
        // Higher priority runs first: `before` => one above the anchor,
        // `after` => take the anchor's priority and shift the anchor (and
        // everything at or above it) up by one.
        let new_priority = if before.is_some() {
            base_priority + 1
        } else {
            base_priority
        };
        db.execute_raw(stmt(
            db,
            "UPDATE push_rules SET priority = priority + 1
             WHERE user_name = ? AND priority_class = ? AND priority >= ?",
            vec![
                v(user_id),
                Value::from(priority_class),
                Value::from(new_priority),
            ],
        ))
        .await?;
        upsert_push_rule_txn(
            db,
            stream_id,
            event_stream_ordering,
            user_id,
            rule_id,
            priority_class,
            new_priority,
            &conditions_json,
            &actions_json,
            true,
        )
        .await
    } else {
        let for_update = if db.get_database_backend() == DatabaseBackend::Postgres {
            " FOR UPDATE"
        } else {
            ""
        };
        if db.get_database_backend() == DatabaseBackend::Postgres {
            // Lock the class's rows; aggregates cannot be selected FOR UPDATE.
            db.query_all_raw(stmt(
                db,
                &format!(
                    "SELECT id FROM push_rules
                     WHERE user_name = ? AND priority_class = ?{for_update}"
                ),
                vec![v(user_id), Value::from(priority_class)],
            ))
            .await?;
        }
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT COUNT(*), COALESCE(MAX(priority), -1) FROM push_rules
                 WHERE user_name = ? AND priority_class = ?",
                vec![v(user_id), Value::from(priority_class)],
            ))
            .await?
            .ok_or_else(|| DbErr::Custom("count push rules".to_owned()))?;
        let how_many: i64 = row.try_get_by_index(0)?;
        let highest: i32 = row.try_get_by_index(1)?;
        let new_priority = if how_many > 0 { highest + 1 } else { 0 };
        upsert_push_rule_txn(
            db,
            stream_id,
            event_stream_ordering,
            user_id,
            rule_id,
            priority_class,
            new_priority,
            &conditions_json,
            &actions_json,
            true,
        )
        .await
    }
}

/// Synapse `delete_push_rule`: drop the `push_rules_enable` row (no error if
/// absent), delete the `push_rules` row (Synapse's `simple_delete_one` errors
/// when the rule does not exist — [`DbErr::RecordNotFound`] here; CS maps it
/// to 404), and write `push_rules_stream` op=DELETE.
///
/// The caller opens the transaction and passes its [`PUSH_RULES_STREAM_SEQUENCE`] id.
pub async fn delete_push_rule<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    rule_id: &str,
    stream_id: i64,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "DELETE FROM push_rules_enable WHERE user_name = ? AND rule_id = ?",
        vec![v(user_id), v(rule_id)],
    ))
    .await?;
    let deleted = db
        .execute_raw(stmt(
            db,
            "DELETE FROM push_rules WHERE user_name = ? AND rule_id = ?",
            vec![v(user_id), v(rule_id)],
        ))
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(DbErr::RecordNotFound(format!("push rule: {rule_id}")));
    }
    let event_stream_ordering = current_event_stream_ordering(db).await?;
    insert_push_rules_update(
        db,
        stream_id,
        event_stream_ordering,
        user_id,
        rule_id,
        OP_DELETE,
        (None, None, None, None),
    )
    .await
}

/// Synapse `set_push_rule_enabled` (`_set_push_rule_enabled_txn`): check the
/// rule exists, upsert a `push_rules_enable` row with a fresh `max(id)+1` id,
/// write `push_rules_stream` op=ENABLE/DISABLE.
///
/// `is_default_rule` selects Synapse's two branches exactly: a server-default
/// rule (id starts with `.`) has no `push_rules` row and skips the check, while
/// a user rule is verified **inside the write transaction** with
/// `SELECT 1 FROM push_rules … FOR KEY SHARE` — the lock that makes a
/// concurrent DELETE of the rule conflict instead of leaving a dangling
/// `push_rules_enable` row (Synapse `_set_push_rule_enabled_txn`). Raises
/// [`DbErr::RecordNotFound`] when a non-default rule has no row.
///
/// The caller opens the transaction.
pub async fn set_push_rule_enabled<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    rule_id: &str,
    enabled: bool,
    stream_id: i64,
    is_default_rule: bool,
) -> Result<(), DbErr> {
    if !is_default_rule {
        // Synapse: "we need to lock for key share so that a transaction that
        // deletes the push rule will conflict with this one". FOR KEY SHARE is
        // Postgres-only (Synapse swaps in "" for SQLite, whose write
        // transaction already serialises).
        let for_key_share = if db.get_database_backend() == DatabaseBackend::Postgres {
            " FOR KEY SHARE"
        } else {
            ""
        };
        let row = db
            .query_one_raw(stmt(
                db,
                &format!(
                    "SELECT 1 FROM push_rules WHERE user_name = ? AND rule_id = ?{for_key_share}"
                ),
                vec![v(user_id), v(rule_id)],
            ))
            .await?;
        if row.is_none() {
            return Err(DbErr::RecordNotFound(format!("push rule: {rule_id}")));
        }
    }
    let new_id = next_push_rule_id(db, "push_rules_enable").await?;
    let enabled_value: i16 = if enabled { 1 } else { 0 };
    // Synapse `simple_upsert_txn`: the UPDATE path touches only `enabled` —
    // the row keeps its id (only a fresh insert burns `new_id`).
    match db.get_database_backend() {
        DatabaseBackend::MySql => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO push_rules_enable (id, user_name, rule_id, enabled)
                 VALUES (?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE enabled = VALUES(enabled)",
                vec![
                    v_i64(new_id),
                    v(user_id),
                    v(rule_id),
                    Value::from(enabled_value),
                ],
            ))
            .await?;
        }
        _ => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO push_rules_enable (id, user_name, rule_id, enabled)
                 VALUES (?, ?, ?, ?)
                 ON CONFLICT (user_name, rule_id) DO UPDATE SET
                     enabled = excluded.enabled",
                vec![
                    v_i64(new_id),
                    v(user_id),
                    v(rule_id),
                    Value::from(enabled_value),
                ],
            ))
            .await?;
        }
    }
    let event_stream_ordering = current_event_stream_ordering(db).await?;
    insert_push_rules_update(
        db,
        stream_id,
        event_stream_ordering,
        user_id,
        rule_id,
        if enabled { OP_ENABLE } else { OP_DISABLE },
        (None, None, None, None),
    )
    .await
}

/// Synapse `set_push_rule_actions` (`_set_push_rule_actions_txn`): update the
/// actions of an existing rule.
///
/// `is_default_rule` selects Synapse's two branches exactly: a server-default
/// rule gets its actions-override dummy row (`priority_class = -1`,
/// `priority = 1`, `conditions = "[]"`) upserted, while a user rule is updated
/// in place — and when the UPDATE touches no row the call raises
/// [`DbErr::RecordNotFound`] instead of inventing a ghost rule. The
/// non-default branch first takes the same `FOR KEY SHARE` lock Synapse's
/// `simple_select_one_onecol_txn` runs under, so a concurrent DELETE of the
/// rule conflicts rather than letting the check and the write disagree.
/// Writes `push_rules_stream` op=ACTIONS.
///
/// The caller opens the transaction. CS size limits (`rule_size`) are
/// enforced at the handler edge; this returns `DbErr` only.
pub async fn set_push_rule_actions<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    rule_id: &str,
    actions: &[serde_json::Value],
    stream_id: i64,
    is_default_rule: bool,
) -> Result<(), DbErr> {
    let actions_json = serde_json::to_string(actions).unwrap_or_else(|_| "[]".to_owned());
    if is_default_rule {
        // Synapse: "Add a dummy rule to the rules table with the user
        // specified actions."
        let event_stream_ordering = current_event_stream_ordering(db).await?;
        upsert_push_rule_txn(
            db,
            stream_id,
            event_stream_ordering,
            user_id,
            rule_id,
            -1,
            1,
            "[]",
            &actions_json,
            false,
        )
        .await?;
    } else {
        // Lock + existence check in the same transaction as the write
        // (Synapse's `simple_select_one_onecol_txn` raises 404 when the rule
        // is gone — that must stay a 404, never an insert).
        let for_key_share = if db.get_database_backend() == DatabaseBackend::Postgres {
            " FOR KEY SHARE"
        } else {
            ""
        };
        let row = db
            .query_one_raw(stmt(
                db,
                &format!(
                    "SELECT 1 FROM push_rules WHERE user_name = ? AND rule_id = ?{for_key_share}"
                ),
                vec![v(user_id), v(rule_id)],
            ))
            .await?;
        if row.is_none() {
            return Err(DbErr::RecordNotFound(format!("push rule: {rule_id}")));
        }
        let updated = db
            .execute_raw(stmt(
                db,
                "UPDATE push_rules SET actions = ? WHERE user_name = ? AND rule_id = ?",
                vec![v(&actions_json), v(user_id), v(rule_id)],
            ))
            .await?;
        if updated.rows_affected() == 0 {
            return Err(DbErr::RecordNotFound(format!("push rule: {rule_id}")));
        }
    }
    let event_stream_ordering = current_event_stream_ordering(db).await?;
    insert_push_rules_update(
        db,
        stream_id,
        event_stream_ordering,
        user_id,
        rule_id,
        OP_ACTIONS,
        (None, None, None, Some(&actions_json)),
    )
    .await
}

/// Synapse `copy_push_rules_from_room_to_room_for_user` (room upgrade): copy
/// every rule of the user whose conditions key `room_id` matches
/// `old_room_id` to a rule targeting `new_room_id` (rule_id path suffix
/// replaced, `pattern` rewritten).
///
/// Synapse allocates one push-rules-stream id per copied rule; this takes a
/// single `stream_id` and uses `stream_id + i` for the i-th copy, so the
/// caller should allocate a block with
/// [`allocate_push_rules_stream_ids`] sized generously (one rule is the
/// common case — the room-kind rule).
///
/// The caller opens the transaction.
pub async fn copy_push_rule_from_room_to_room<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    old_room_id: &str,
    new_room_id: &str,
    stream_id: i64,
) -> Result<(), DbErr> {
    let rows = get_push_rules_rows_for_user(db, user_id).await?;
    let mut copied = 0i64;
    for rule in rows {
        let references_old_room = rule.conditions.as_array().is_some_and(|conds| {
            conds.iter().any(|c| {
                c.get("key").and_then(|k| k.as_str()) == Some("room_id")
                    && c.get("pattern").and_then(|p| p.as_str()) == Some(old_room_id)
            })
        });
        if !references_old_room {
            continue;
        }
        // Synapse `copy_push_rule_from_room_to_room`: rule_id scope + new
        // room id, every room_id condition pattern rewritten.
        let scope: String = rule
            .rule_id
            .split('/')
            .take(rule.rule_id.split('/').count().saturating_sub(1))
            .collect::<Vec<_>>()
            .join("/");
        let new_rule_id = if scope.is_empty() {
            new_room_id.to_owned()
        } else {
            format!("{scope}/{new_room_id}")
        };
        let mut new_conditions: Vec<serde_json::Value> = Vec::new();
        if let Some(conds) = rule.conditions.as_array() {
            for condition in conds {
                if condition.get("key").and_then(|k| k.as_str()) == Some("room_id") {
                    let mut rewritten = condition.clone();
                    if let Some(obj) = rewritten.as_object_mut() {
                        obj.insert(
                            "pattern".to_owned(),
                            serde_json::Value::String(new_room_id.to_owned()),
                        );
                    }
                    new_conditions.push(rewritten);
                } else {
                    new_conditions.push(condition.clone());
                }
            }
        }
        let actions: Vec<serde_json::Value> = rule
            .actions
            .as_array()
            .cloned()
            .unwrap_or_else(default_notif_action);
        add_push_rule(
            db,
            user_id,
            &new_rule_id,
            rule.priority_class,
            &new_conditions,
            &actions,
            None,
            None,
            stream_id + copied,
        )
        .await?;
        copied += 1;
    }
    Ok(())
}

/// Number of `push_rules` rows a user holds (CS `rule_count` limit check at
/// the handler edge).
pub async fn count_push_rules_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<u64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT COUNT(*) FROM push_rules WHERE user_name = ?",
            vec![v(user_id)],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("count push rules".to_owned()))?;
    Ok(row.try_get_by_index::<i64>(0)?.max(0) as u64)
}

// ---------------------------------------------------------------------------
// Event push actions (EventPushActionsWorkerStore)
// ---------------------------------------------------------------------------

/// Synapse `add_push_actions_to_staging`: stage per-user push actions for an
/// uncommitted event during `persist_events`. Empty `user_id_actions` is a
/// no-op. `inserted_ts` is stamped by the caller (ms).
pub async fn add_push_actions_to_staging<C: ConnectionTrait>(
    db: &C,
    event_id: &str,
    user_id_actions: &[(String, Vec<serde_json::Value>, bool)],
    count_as_unread: bool,
    thread_id: &str,
    inserted_ts: i64,
) -> Result<(), DbErr> {
    if user_id_actions.is_empty() {
        return Ok(());
    }
    for (user_id, actions, user_count_as_unread) in user_id_actions {
        let is_highlight = action_has_highlight(actions);
        let notif = if action_has_notify(actions) { 1 } else { 0 };
        let highlight = if is_highlight { 1 } else { 0 };
        db.execute_raw(stmt(
            db,
            "INSERT INTO event_push_actions_staging (event_id, user_id, actions, notif, highlight,
                 unread, thread_id, inserted_ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                v(event_id),
                v(user_id),
                v(&serialize_action(actions, is_highlight)),
                Value::from(notif),
                Value::from(highlight),
                Value::from(if count_as_unread && *user_count_as_unread {
                    1i16
                } else {
                    0i16
                }),
                v(thread_id),
                v_i64(inserted_ts),
            ],
        ))
        .await?;
    }
    Ok(())
}

/// Synapse `remove_push_actions_from_staging`: drop stale staging rows when
/// persist fails. Swallows nothing — the caller owns the error path (Synapse
/// logs and continues; a stateless handler must see the error).
pub async fn remove_push_actions_from_staging<C: ConnectionTrait>(
    db: &C,
    event_id: &str,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "DELETE FROM event_push_actions_staging WHERE event_id = ?",
        vec![v(event_id)],
    ))
    .await?;
    Ok(())
}

/// Synapse `_set_push_actions_for_event_and_users_txn` (the flush half of
/// persist): copy the event's staged rows into `event_push_actions` and clear
/// the staging area. `repo/persist` calls this inside the persist
/// transaction; the caller has already decided the event is notifiable
/// (Synapse filters on `is_notifiable()` before inserting).
///
/// `profile_tag` is not staged and stays NULL (Synapse parity).
pub async fn flush_staging_txn<C: ConnectionTrait>(
    db: &C,
    room_id: &str,
    event_id: &str,
    stream_ordering: i64,
    topological_ordering: i64,
) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, stream_ordering,
             topological_ordering, notif, highlight, unread, thread_id)
         SELECT ?, event_id, user_id, actions, ?, ?, notif, highlight, unread, thread_id
         FROM event_push_actions_staging
         WHERE event_id = ?",
        vec![
            v(room_id),
            v_i64(stream_ordering),
            v_i64(topological_ordering),
            v(event_id),
        ],
    ))
    .await?;
    db.execute_raw(stmt(
        db,
        "DELETE FROM event_push_actions_staging WHERE event_id = ?",
        vec![v(event_id)],
    ))
    .await?;
    Ok(())
}

/// Synapse `get_push_actions_for_user` (GET /notifications): `notif = 1`
/// rows joined to `events` for `received_ts`, newest first, optional
/// `stream_ordering < before` cursor and highlight-only filter.
pub async fn get_push_actions_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    before: Option<i64>,
    limit: i64,
    only_highlight: bool,
) -> Result<Vec<UserPushAction>, DbErr> {
    let mut sql = String::from(
        "SELECT epa.event_id, epa.room_id, epa.stream_ordering, epa.actions,
                epa.highlight, e.received_ts, epa.profile_tag, epa.topological_ordering
         FROM event_push_actions epa, events e
         WHERE epa.event_id = e.event_id
           AND epa.user_id = ?
           AND epa.notif = 1",
    );
    let mut args = vec![v(user_id)];
    if let Some(before) = before {
        sql.push_str(" AND epa.stream_ordering < ?");
        args.push(v_i64(before));
    }
    if only_highlight {
        sql.push_str(" AND epa.highlight = 1");
    }
    sql.push_str(" ORDER BY epa.stream_ordering DESC LIMIT ?");
    args.push(v_i64(limit));
    let rows = db.query_all_raw(stmt(db, &sql, args)).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let highlight: Option<i16> = row.try_get_by_index(4)?;
        let is_highlight = highlight.unwrap_or(0) != 0;
        out.push(UserPushAction {
            event_id: row.try_get_by_index(0)?,
            room_id: row.try_get_by_index(1)?,
            stream_ordering: row.try_get_by_index(2)?,
            actions: deserialize_action(&row.try_get_by_index::<String>(3)?, is_highlight),
            highlight: is_highlight,
            received_ts: row.try_get_by_index(5)?,
            profile_tag: row.try_get_by_index(6)?,
            topological_ordering: row.try_get_by_index(7)?,
        });
    }
    Ok(out)
}

/// Same rows as [`get_push_actions_for_user`] with Synapse's full
/// `UserPushAction` fields (topological_ordering, profile_tag) preserved.
#[allow(clippy::type_complexity)]
pub async fn get_push_actions_for_user_full<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    before: Option<i64>,
    limit: i64,
    only_highlight: bool,
) -> Result<Vec<(UserPushAction, i64, Option<String>)>, DbErr> {
    let mut sql = String::from(
        "SELECT epa.event_id, epa.room_id, epa.stream_ordering, epa.actions,
                epa.highlight, e.received_ts, epa.topological_ordering, epa.profile_tag
         FROM event_push_actions epa, events e
         WHERE epa.event_id = e.event_id
           AND epa.user_id = ?
           AND epa.notif = 1",
    );
    let mut args = vec![v(user_id)];
    if let Some(before) = before {
        sql.push_str(" AND epa.stream_ordering < ?");
        args.push(v_i64(before));
    }
    if only_highlight {
        sql.push_str(" AND epa.highlight = 1");
    }
    sql.push_str(" ORDER BY epa.stream_ordering DESC LIMIT ?");
    args.push(v_i64(limit));
    let rows = db.query_all_raw(stmt(db, &sql, args)).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let highlight: Option<i16> = row.try_get_by_index(4)?;
        let is_highlight = highlight.unwrap_or(0) != 0;
        let action = UserPushAction {
            event_id: row.try_get_by_index(0)?,
            room_id: row.try_get_by_index(1)?,
            stream_ordering: row.try_get_by_index(2)?,
            actions: deserialize_action(&row.try_get_by_index::<String>(3)?, is_highlight),
            highlight: is_highlight,
            received_ts: row.try_get_by_index(5)?,
            profile_tag: row.try_get_by_index(7)?,
            topological_ordering: row.try_get_by_index(6)?,
        };
        out.push((action, row.try_get_by_index(6)?, row.try_get_by_index(7)?));
    }
    Ok(out)
}

/// Synapse `_get_notif_unread_count_for_user_room`: notify/unread counts from
/// `event_push_actions` in `(stream_ordering, max_stream_ordering]`, grouped
/// by thread. Does not consult `event_push_summary`.
pub async fn get_notif_unread_count_for_user_room<C: ConnectionTrait>(
    db: &C,
    room_id: &str,
    user_id: &str,
    stream_ordering: i64,
    max_stream_ordering: Option<i64>,
    thread_id: Option<&str>,
) -> Result<Vec<(i64, i64, String)>, DbErr> {
    if let Some(max) = max_stream_ordering
        && max <= stream_ordering
    {
        return Ok(Vec::new());
    }
    let mut sql = String::from(
        "SELECT COUNT(CASE WHEN notif = 1 THEN 1 END),
                COUNT(CASE WHEN unread = 1 THEN 1 END),
                thread_id
         FROM event_push_actions ea
         WHERE user_id = ?
           AND room_id = ?
           AND ea.stream_ordering > ?",
    );
    let mut args = vec![v(user_id), v(room_id), v_i64(stream_ordering)];
    if let Some(max) = max_stream_ordering {
        sql.push_str(" AND ea.stream_ordering <= ?");
        args.push(v_i64(max));
    }
    if let Some(thread_id) = thread_id {
        sql.push_str(" AND thread_id = ?");
        args.push(v(thread_id));
    }
    sql.push_str(" GROUP BY thread_id");
    let rows = db.query_all_raw(stmt(db, &sql, args)).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
        ));
    }
    Ok(out)
}

/// Last unthreaded read receipt for a user in a room
/// (Synapse `get_last_unthreaded_receipt_for_user_txn`): the receipted event's
/// stream ordering, if any.
async fn get_last_unthreaded_receipt_stream_ordering<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    room_id: &str,
) -> Result<Option<i64>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT thread_id, event_stream_ordering
             FROM receipts_linearized
             WHERE user_id = ? AND room_id = ?
               AND thread_id IS NULL
               AND receipt_type IN (?, ?)
             ORDER BY event_stream_ordering DESC
             LIMIT 1",
            vec![
                v(user_id),
                v(room_id),
                v(RECEIPT_TYPE_READ),
                v(RECEIPT_TYPE_READ_PRIVATE),
            ],
        ))
        .await?;
    match rows.first() {
        Some(row) => Ok(row.try_get_by_index::<Option<i64>>(1)?),
        None => Ok(None),
    }
}

/// Stream ordering of the user's latest membership event in the room (Synapse
/// falls back to `local_current_membership` + `get_stream_id_for_event` when
/// no receipt exists). `0` when neither is present — Synapse raises 404; we
/// treat the user as having no read position rather than failing `/sync`.
async fn get_membership_stream_ordering<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    room_id: &str,
) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT e.stream_ordering
             FROM local_current_membership lcm, events e
             WHERE lcm.event_id = e.event_id AND lcm.room_id = ? AND lcm.user_id = ?",
            vec![v(room_id), v(user_id)],
        ))
        .await?;
    match row {
        Some(row) => Ok(row.try_get_by_index::<Option<i64>>(0)?.unwrap_or(0)),
        None => Ok(0),
    }
}

/// Synapse `_get_unread_counts_by_pos_txn` — the full counts merge:
/// `event_push_summary` rows whose `last_receipt_stream_ordering` matches the
/// live receipt position, plus highlights (never summarised), plus
/// post-rotation `event_push_actions`, plus unsummarised actions for threads
/// without a valid summary.
pub async fn get_unread_notif_counts_by_room_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    room_id: &str,
) -> Result<RoomThreadNotifCounts, DbErr> {
    let unthreaded_receipt =
        match get_last_unthreaded_receipt_stream_ordering(db, user_id, room_id).await? {
            Some(ordering) => ordering,
            None => get_membership_stream_ordering(db, user_id, room_id).await?,
        };
    let mut counts = RoomThreadNotifCounts::default();
    let receipt_types = format!("'{}', '{}'", RECEIPT_TYPE_READ, RECEIPT_TYPE_READ_PRIVATE);

    // 1. Summary rows with an up-to-date receipt position.
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!(
                "SELECT notif_count, COALESCE(unread_count, 0), thread_id
                 FROM event_push_summary
                 LEFT JOIN (
                     SELECT thread_id, MAX(event_stream_ordering) AS threaded_receipt_stream_ordering
                     FROM receipts_linearized
                     WHERE user_id = ?
                       AND room_id = ?
                       AND event_stream_ordering > ?
                       AND receipt_type IN ({receipt_types})
                     GROUP BY thread_id
                 ) AS receipts USING (thread_id)
                 WHERE room_id = ? AND user_id = ?
                   AND (
                       (last_receipt_stream_ordering IS NULL
                        AND stream_ordering > COALESCE(threaded_receipt_stream_ordering, ?))
                       OR last_receipt_stream_ordering = COALESCE(threaded_receipt_stream_ordering, ?)
                   )
                   AND (notif_count != 0 OR COALESCE(unread_count, 0) != 0)"
            ),
            vec![
                v(user_id),
                v(room_id),
                v_i64(unthreaded_receipt),
                v(room_id),
                v(user_id),
                v_i64(unthreaded_receipt),
                v_i64(unthreaded_receipt),
            ],
        ))
        .await?;
    let mut summarised_threads: Vec<String> = Vec::new();
    for row in &rows {
        let notif_count: i64 = row.try_get_by_index(0)?;
        let unread_count: i64 = row.try_get_by_index(1)?;
        let thread_id: String = row.try_get_by_index(2)?;
        let target = thread_counts_mut(&mut counts, &thread_id);
        target.notify_count += notif_count;
        target.unread_count += unread_count;
        summarised_threads.push(thread_id);
    }

    // 2. Highlights are never summarised.
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!(
                "SELECT COUNT(*), thread_id FROM event_push_actions
                 LEFT JOIN (
                     SELECT thread_id, MAX(event_stream_ordering) AS threaded_receipt_stream_ordering
                     FROM receipts_linearized
                     WHERE user_id = ?
                       AND room_id = ?
                       AND event_stream_ordering > ?
                       AND receipt_type IN ({receipt_types})
                     GROUP BY thread_id
                 ) AS receipts USING (thread_id)
                 WHERE user_id = ?
                   AND room_id = ?
                   AND stream_ordering > COALESCE(threaded_receipt_stream_ordering, ?)
                   AND highlight = 1
                 GROUP BY thread_id"
            ),
            vec![
                v(user_id),
                v(room_id),
                v_i64(unthreaded_receipt),
                v(user_id),
                v(room_id),
                v_i64(unthreaded_receipt),
            ],
        ))
        .await?;
    for row in &rows {
        let highlight_count: i64 = row.try_get_by_index(0)?;
        let thread_id: String = row.try_get_by_index(1)?;
        thread_counts_mut(&mut counts, &thread_id).highlight_count += highlight_count;
    }

    // 3. Actions since the last rotation for summarised threads.
    let rotated_upto = get_summary_rotated_upto(db).await?;
    let post_rotation =
        get_notif_unread_count_for_user_room(db, room_id, user_id, rotated_upto, None, None)
            .await?;
    for (notif_count, unread_count, thread_id) in post_rotation {
        if !summarised_threads.contains(&thread_id) {
            continue;
        }
        let target = thread_counts_mut(&mut counts, &thread_id);
        target.notify_count += notif_count;
        target.unread_count += unread_count;
    }

    // 4. Actions for threads with no valid summary (fresh receipts etc.).
    let (clause, mut args) = match in_list("thread_id", &summarised_threads) {
        Some((clause, args)) => (format!("AND NOT {clause}"), args),
        None => ("AND 1 = 1".to_owned(), Vec::new()),
    };
    let mut all_args = vec![
        v(user_id),
        v(room_id),
        v_i64(unthreaded_receipt),
        v(user_id),
        v(room_id),
        v_i64(unthreaded_receipt),
    ];
    all_args.append(&mut args);
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!(
                "SELECT COUNT(CASE WHEN notif = 1 THEN 1 END),
                        COUNT(CASE WHEN unread = 1 THEN 1 END),
                        thread_id
                 FROM event_push_actions
                 LEFT JOIN (
                     SELECT thread_id, MAX(event_stream_ordering) AS threaded_receipt_stream_ordering
                     FROM receipts_linearized
                     WHERE user_id = ?
                       AND room_id = ?
                       AND event_stream_ordering > ?
                       AND receipt_type IN ({receipt_types})
                     GROUP BY thread_id
                 ) AS receipts USING (thread_id)
                 WHERE user_id = ?
                   AND room_id = ?
                   AND stream_ordering > COALESCE(threaded_receipt_stream_ordering, ?)
                   {clause}
                 GROUP BY thread_id"
            ),
            all_args,
        ))
        .await?;
    for row in &rows {
        let notif_count: i64 = row.try_get_by_index(0)?;
        let unread_count: i64 = row.try_get_by_index(1)?;
        let thread_id: String = row.try_get_by_index(2)?;
        let target = thread_counts_mut(&mut counts, &thread_id);
        target.notify_count += notif_count;
        target.unread_count += unread_count;
    }

    Ok(counts)
}

fn thread_counts_mut<'a>(
    counts: &'a mut RoomThreadNotifCounts,
    thread_id: &str,
) -> &'a mut NotifCounts {
    if thread_id == MAIN_TIMELINE {
        &mut counts.main_timeline
    } else {
        counts.threads.entry(thread_id.to_owned()).or_default()
    }
}

pub async fn get_summary_rotated_upto<C: ConnectionTrait>(db: &C) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT stream_ordering FROM event_push_summary_stream_ordering WHERE lock = 'X'",
            vec![],
        ))
        .await?
        .ok_or_else(|| {
            DbErr::RecordNotFound("event_push_summary_stream_ordering singleton row".to_owned())
        })?;
    row.try_get_by_index(0)
}

/// Synapse `get_unread_event_push_actions_by_room_for_user`
/// (`_get_unread_counts_by_receipt_txn`): counts after the user's latest read
/// receipt (or join) in the room. The cross-domain [`RoomNotifCounts`] type
/// carries the main-timeline `notify_count` / `unread_count`; use
/// [`get_unread_notif_counts_by_room_for_user`] for highlights and per-thread
/// counts (`unread_thread_notifications`).
pub async fn get_unread_event_push_actions_by_room_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    room_id: &str,
) -> Result<RoomNotifCounts, DbErr> {
    let counts = get_unread_notif_counts_by_room_for_user(db, user_id, room_id).await?;
    Ok(RoomNotifCounts {
        notify_count: counts.main_timeline.notify_count,
        unread_count: counts.main_timeline.unread_count,
    })
}

/// Synapse `get_unread_counts_by_room_for_user`: badge counts by room
/// (`notif_count` summed across threads). Callers filter out rooms the user
/// has left (summary rows outlive membership, Synapse parity).
pub async fn get_unread_counts_by_room_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
) -> Result<HashMap<String, i64>, DbErr> {
    let receipt_types = format!("'{}', '{}'", RECEIPT_TYPE_READ, RECEIPT_TYPE_READ_PRIVATE);
    let receipts_cte = format!(
        "WITH all_receipts AS (
             SELECT room_id, thread_id, MAX(event_stream_ordering) AS max_receipt_stream_ordering
             FROM receipts_linearized
             WHERE receipt_type IN ({receipt_types}) AND user_id = ?
             GROUP BY room_id, thread_id
         )"
    );
    let receipts_joins = "
         LEFT JOIN (
             SELECT room_id, thread_id, max_receipt_stream_ordering AS threaded_receipt_stream_ordering
             FROM all_receipts
             WHERE thread_id IS NOT NULL
         ) AS threaded_receipts USING (room_id, thread_id)
         LEFT JOIN (
             SELECT room_id, thread_id, max_receipt_stream_ordering AS unthreaded_receipt_stream_ordering
             FROM all_receipts
             WHERE thread_id IS NULL
         ) AS unthreaded_receipts USING (room_id)";
    let max_clause = match db.get_database_backend() {
        // GREATEST ignores NULLs on PostgreSQL; SQLite's MAX() is the scalar
        // two-argument form and returns NULL if any argument is NULL.
        DatabaseBackend::Postgres => {
            "GREATEST(threaded_receipt_stream_ordering, unthreaded_receipt_stream_ordering)".to_owned()
        }
        _ => "MAX(COALESCE(threaded_receipt_stream_ordering, 0), COALESCE(unthreaded_receipt_stream_ordering, 0))"
            .to_owned(),
    };

    let mut room_to_count: HashMap<String, i64> = HashMap::new();
    let mut seen_thread_ids: Vec<String> = Vec::new();

    // 1. Summary counts with an up-to-date receipt.
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!(
                "{receipts_cte}
                 SELECT eps.room_id, eps.thread_id, notif_count
                 FROM event_push_summary AS eps
                 {receipts_joins}
                 WHERE user_id = ?
                   AND notif_count != 0
                   AND (
                       (last_receipt_stream_ordering IS NULL AND stream_ordering > {max_clause})
                       OR last_receipt_stream_ordering = {max_clause}
                   )"
            ),
            vec![v(user_id), v(user_id)],
        ))
        .await?;
    for row in &rows {
        let room_id: String = row.try_get_by_index(0)?;
        let thread_id: String = row.try_get_by_index(1)?;
        let notif_count: i64 = row.try_get_by_index(2)?;
        *room_to_count.entry(room_id).or_default() += notif_count;
        if !seen_thread_ids.contains(&thread_id) {
            seen_thread_ids.push(thread_id);
        }
    }

    // 2. Post-rotation actions for threads we have summaries for.
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!(
                "{receipts_cte}
                 SELECT epa.room_id, epa.thread_id, COUNT(CASE WHEN epa.notif = 1 THEN 1 END) AS notif_count
                 FROM event_push_actions AS epa
                 {receipts_joins}
                 WHERE user_id = ?
                   AND epa.notif = 1
                   AND stream_ordering > (SELECT stream_ordering FROM event_push_summary_stream_ordering)
                   AND (threaded_receipt_stream_ordering IS NULL OR stream_ordering > threaded_receipt_stream_ordering)
                   AND (unthreaded_receipt_stream_ordering IS NULL OR stream_ordering > unthreaded_receipt_stream_ordering)
                 GROUP BY epa.room_id, epa.thread_id"
            ),
            vec![v(user_id), v(user_id)],
        ))
        .await?;
    for row in &rows {
        let room_id: String = row.try_get_by_index(0)?;
        let thread_id: String = row.try_get_by_index(1)?;
        let notif_count: i64 = row.try_get_by_index(2)?;
        if !seen_thread_ids.contains(&thread_id) {
            continue;
        }
        *room_to_count.entry(room_id).or_default() += notif_count;
    }

    // 3. Rooms not in the summary at all (receipt arrived, not yet rotated).
    let (thread_clause, mut thread_args) = match in_list("epa.thread_id", &seen_thread_ids) {
        Some((clause, args)) => (format!("NOT {clause}"), args),
        None => ("1 = 1".to_owned(), Vec::new()),
    };
    let mut args = vec![v(user_id), v(user_id)];
    args.append(&mut thread_args);
    let rows = db
        .query_all_raw(stmt(
            db,
            &format!(
                "{receipts_cte}
                 SELECT epa.room_id, COUNT(CASE WHEN epa.notif = 1 THEN 1 END) AS notif_count
                 FROM event_push_actions AS epa
                 {receipts_joins}
                 WHERE user_id = ?
                   AND {thread_clause}
                   AND epa.notif = 1
                   AND (threaded_receipt_stream_ordering IS NULL OR stream_ordering > threaded_receipt_stream_ordering)
                   AND (unthreaded_receipt_stream_ordering IS NULL OR stream_ordering > unthreaded_receipt_stream_ordering)
                 GROUP BY epa.room_id"
            ),
            args,
        ))
        .await?;
    for row in &rows {
        let room_id: String = row.try_get_by_index(0)?;
        let notif_count: i64 = row.try_get_by_index(1)?;
        *room_to_count.entry(room_id).or_default() += notif_count;
    }

    Ok(room_to_count)
}

/// Synapse `_get_receipts_for_room_and_threads_txn`: per-room receipt
/// positions used to filter unread push actions (`is_unread`).
async fn get_receipts_for_room_and_threads<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    room_ids: &[String],
    thread_ids: &[String],
) -> Result<HashMap<String, (i64, HashMap<String, i64>)>, DbErr> {
    let mut out: HashMap<String, (i64, HashMap<String, i64>)> = HashMap::new();
    if room_ids.is_empty() {
        return Ok(out);
    }
    let mut all_rows: Vec<(String, Option<String>, i64)> = Vec::new();

    if let Some((thread_clause, mut thread_args)) = in_list("thread_id", thread_ids) {
        let Some((room_clause, mut room_args)) = in_list("room_id", room_ids) else {
            return Ok(out);
        };
        // The IN lists are already parameterised inside the clauses; the
        // receipt types are literals (Synapse's `make_in_list_sql_clause`).
        let sql = format!(
            "SELECT room_id, thread_id, MAX(event_stream_ordering)
             FROM receipts_linearized
             WHERE receipt_type IN ('{RECEIPT_TYPE_READ}', '{RECEIPT_TYPE_READ_PRIVATE}')
               AND {thread_clause}
               AND {room_clause}
               AND user_id = ?
             GROUP BY room_id, thread_id"
        );
        let mut qargs: Vec<Value> = Vec::new();
        qargs.append(&mut thread_args);
        qargs.append(&mut room_args);
        qargs.push(v(user_id));
        for row in &db.query_all_raw(stmt(db, &sql, qargs)).await? {
            all_rows.push((
                row.try_get_by_index(0)?,
                row.try_get_by_index(1)?,
                row.try_get_by_index(2)?,
            ));
        }
    }

    if let Some((room_clause, mut room_args)) = in_list("r.room_id", room_ids) {
        let sql = format!(
            "SELECT r.room_id, r.thread_id, MAX(e.stream_ordering)
             FROM receipts_linearized r
             INNER JOIN events e ON r.room_id = e.room_id AND r.event_id = e.event_id
             WHERE r.receipt_type IN ('{RECEIPT_TYPE_READ}', '{RECEIPT_TYPE_READ_PRIVATE}')
               AND {room_clause}
               AND r.thread_id IS NULL
               AND r.user_id = ?
             GROUP BY r.room_id, r.thread_id"
        );
        let mut qargs: Vec<Value> = Vec::new();
        qargs.append(&mut room_args);
        qargs.push(v(user_id));
        for row in &db.query_all_raw(stmt(db, &sql, qargs)).await? {
            all_rows.push((
                row.try_get_by_index(0)?,
                row.try_get_by_index(1)?,
                row.try_get_by_index(2)?,
            ));
        }
    }

    for (room_id, thread_id, ordering) in all_rows {
        let entry = out.entry(room_id).or_default();
        match thread_id {
            None => entry.0 = ordering,
            Some(thread) => {
                entry.1.insert(thread, ordering);
            }
        }
    }
    Ok(out)
}

fn is_unread(
    receipt: Option<&(i64, HashMap<String, i64>)>,
    thread_id: &str,
    stream_ordering: i64,
) -> bool {
    let (unthreaded, threaded) = match receipt {
        Some(r) => r,
        None => return true,
    };
    *unthreaded < stream_ordering && threaded.get(thread_id).copied().unwrap_or(0) < stream_ordering
}

/// Synapse `get_unread_push_actions_for_user_in_range_for_http`:
/// `notif = 1` actions in `(last_stream_ordering, current_stream_ordering]`,
/// ascending by stream_ordering, filtered to still-unread against the user's
/// receipts and capped at `limit`.
pub async fn get_unread_push_actions_for_user_in_range_for_http<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    last_stream_ordering: i64,
    current_stream_ordering: i64,
    limit: i64,
) -> Result<Vec<HttpPushAction>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT ep.event_id, ep.room_id, ep.thread_id, ep.stream_ordering,
                    ep.actions, ep.highlight, ep.profile_tag
             FROM event_push_actions AS ep
             WHERE ep.user_id = ?
               AND ep.stream_ordering > ?
               AND ep.stream_ordering <= ?
               AND ep.notif = 1
             ORDER BY ep.stream_ordering ASC LIMIT ?",
            vec![
                v(user_id),
                v_i64(last_stream_ordering),
                v_i64(current_stream_ordering),
                v_i64(limit),
            ],
        ))
        .await?;
    let mut candidates: Vec<HttpCandidate> = Vec::with_capacity(rows.len());
    for row in &rows {
        let highlight: Option<i16> = row.try_get_by_index(5)?;
        candidates.push((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
            row.try_get_by_index(3)?,
            row.try_get_by_index(4)?,
            highlight.unwrap_or(0) != 0,
            row.try_get_by_index(6)?,
        ));
    }
    let room_ids: Vec<String> = candidates.iter().map(|c| c.1.clone()).collect();
    let thread_ids: Vec<String> = candidates.iter().map(|c| c.2.clone()).collect();
    let receipts = get_receipts_for_room_and_threads(db, user_id, &room_ids, &thread_ids).await?;
    let mut notifs: Vec<HttpPushAction> = candidates
        .into_iter()
        .filter(|(event_id, room_id, thread_id, ordering, ..)| {
            let _ = event_id;
            is_unread(receipts.get(room_id), thread_id, *ordering)
        })
        .map(
            |(event_id, room_id, _thread_id, stream_ordering, actions, highlight, profile_tag)| {
                HttpPushAction {
                    room_id,
                    event_id,
                    stream_ordering,
                    actions: deserialize_action(&actions, highlight),
                    user_id: user_id.to_owned(),
                    profile_tag,
                }
            },
        )
        .collect();
    notifs.sort_by_key(|a| a.stream_ordering);
    notifs.truncate(usize::try_from(limit.max(0)).unwrap_or(usize::MAX));
    Ok(notifs)
}

/// Synapse `get_unread_push_actions_for_user_in_range_for_email`: same range
/// and unread filter as the HTTP variant but joined to `events.received_ts`
/// and ordered most-recent-first.
pub async fn get_unread_push_actions_for_user_in_range_for_email<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    last_stream_ordering: i64,
    current_stream_ordering: i64,
    limit: i64,
) -> Result<Vec<EmailPushAction>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT ep.event_id, ep.room_id, ep.thread_id, ep.stream_ordering,
                    ep.actions, ep.highlight, e.received_ts, ep.profile_tag
             FROM event_push_actions AS ep
             INNER JOIN events AS e ON ep.room_id = e.room_id AND ep.event_id = e.event_id
             WHERE ep.user_id = ?
               AND ep.stream_ordering > ?
               AND ep.stream_ordering <= ?
               AND ep.notif = 1
             ORDER BY ep.stream_ordering DESC LIMIT ?",
            vec![
                v(user_id),
                v_i64(last_stream_ordering),
                v_i64(current_stream_ordering),
                v_i64(limit),
            ],
        ))
        .await?;
    let mut candidates: Vec<EmailCandidate> = Vec::with_capacity(rows.len());
    for row in &rows {
        let highlight: Option<i16> = row.try_get_by_index(5)?;
        candidates.push((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
            row.try_get_by_index(3)?,
            row.try_get_by_index(4)?,
            highlight.unwrap_or(0) != 0,
            row.try_get_by_index(6)?,
            row.try_get_by_index(7)?,
        ));
    }
    let room_ids: Vec<String> = candidates.iter().map(|c| c.1.clone()).collect();
    let thread_ids: Vec<String> = candidates.iter().map(|c| c.2.clone()).collect();
    let receipts = get_receipts_for_room_and_threads(db, user_id, &room_ids, &thread_ids).await?;
    let mut notifs: Vec<EmailPushAction> = candidates
        .into_iter()
        .filter(|(_, room_id, thread_id, ordering, ..)| {
            is_unread(receipts.get(room_id), thread_id, *ordering)
        })
        .map(
            |(
                event_id,
                room_id,
                _,
                stream_ordering,
                actions,
                highlight,
                received_ts,
                profile_tag,
            )| {
                EmailPushAction {
                    room_id,
                    event_id,
                    stream_ordering,
                    actions: deserialize_action(&actions, highlight),
                    received_ts,
                    user_id: user_id.to_owned(),
                    profile_tag,
                }
            },
        )
        .collect();
    notifs.sort_by_key(|a| -(a.received_ts.unwrap_or(0)));
    notifs.truncate(usize::try_from(limit.max(0)).unwrap_or(usize::MAX));
    Ok(notifs)
}

/// Synapse `get_if_maybe_push_in_range_for_user`: cheap prefilter, may return
/// false positives. Synapse only takes a lower bound; the design adds the
/// inclusive upper bound used by the pusher worker's window.
pub async fn get_if_maybe_push_in_range_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    last_stream_ordering: i64,
    current_stream_ordering: i64,
) -> Result<bool, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT 1 FROM event_push_actions
             WHERE user_id = ?
               AND stream_ordering > ?
               AND stream_ordering <= ?
               AND notif = 1
             LIMIT 1",
            vec![
                v(user_id),
                v_i64(last_stream_ordering),
                v_i64(current_stream_ordering),
            ],
        ))
        .await?;
    Ok(row.is_some())
}

/// Synapse `get_push_action_users_in_range`: distinct users with a
/// `notif = 1` action in the **inclusive** range `[last, current]`.
pub async fn get_push_action_users_in_range<C: ConnectionTrait>(
    db: &C,
    last_stream_ordering: i64,
    current_stream_ordering: i64,
) -> Result<Vec<String>, DbErr> {
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT DISTINCT(user_id) FROM event_push_actions
             WHERE stream_ordering >= ? AND stream_ordering <= ? AND notif = 1",
            vec![v_i64(last_stream_ordering), v_i64(current_stream_ordering)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Rotation and receipt folding (the 30s background loop in Synapse)
// ---------------------------------------------------------------------------

/// Synapse `_rotate_notifs_before_txn`: fold `event_push_actions` in
/// `(old_rotate_stream_ordering, rotate_to_stream_ordering]` into
/// `event_push_summary` (notif and unread passes merged per (user, room,
/// thread)), skipping rows already covered by a newer
/// `last_receipt_stream_ordering`, then move the singleton's watermark to
/// `rotate_to_stream_ordering`.
///
/// The caller opens the transaction and has taken the
/// `event_push_summary_stream_ordering` singleton row lock (see
/// [`rotate_notifs`]); the upserts double-count if two rotators interleave.
pub async fn rotate_notifs_before_txn<C: ConnectionTrait>(
    db: &C,
    old_rotate_stream_ordering: i64,
    rotate_to_stream_ordering: i64,
) -> Result<(), DbErr> {
    // Synapse: `coalesce(old.%s, 0) + upd.cnt` uses the *summary* column
    // (unread_count / notif_count) while the inner `AND %s = 1` filters the
    // action column (unread / notif).
    let summary_sql = |count_column: &str, summary_column: &str| {
        format!(
            "SELECT user_id, room_id, thread_id,
                    COALESCE(old.{summary_column}, 0) + upd.cnt,
                    upd.stream_ordering
             FROM (
                 SELECT user_id, room_id, thread_id, count(*) as cnt,
                     max(ea.stream_ordering) as stream_ordering
                 FROM event_push_actions AS ea
                 LEFT JOIN event_push_summary AS old USING (user_id, room_id, thread_id)
                 WHERE ? < ea.stream_ordering AND ea.stream_ordering <= ?
                   AND (
                       old.last_receipt_stream_ordering IS NULL
                       OR old.last_receipt_stream_ordering < ea.stream_ordering
                   )
                   AND ea.{count_column} = 1
                 GROUP BY user_id, room_id, thread_id
             ) AS upd
             LEFT JOIN event_push_summary AS old USING (user_id, room_id, thread_id)"
        )
    };
    // Unread pass.
    let rows = db
        .query_all_raw(stmt(
            db,
            &summary_sql("unread", "unread_count"),
            vec![
                v_i64(old_rotate_stream_ordering),
                v_i64(rotate_to_stream_ordering),
            ],
        ))
        .await?;
    let mut summaries: HashMap<(String, String, String), (i64, i64, i64)> = HashMap::new();
    for row in &rows {
        let key: (String, String, String) = (
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
        );
        let value: (i64, i64, i64) = (0, row.try_get_by_index(3)?, row.try_get_by_index(4)?);
        summaries.insert(key, value);
    }
    // Notif pass (different rules for notify vs unread, so the sets differ).
    let rows = db
        .query_all_raw(stmt(
            db,
            &summary_sql("notif", "notif_count"),
            vec![
                v_i64(old_rotate_stream_ordering),
                v_i64(rotate_to_stream_ordering),
            ],
        ))
        .await?;
    for row in &rows {
        let key: (String, String, String) = (
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
        );
        let notif_count: i64 = row.try_get_by_index(3)?;
        let stream_ordering: i64 = row.try_get_by_index(4)?;
        summaries
            .entry(key)
            .and_modify(|entry| entry.0 = notif_count)
            .or_insert((notif_count, 0, stream_ordering));
    }
    for ((user_id, room_id, thread_id), (notif_count, unread_count, stream_ordering)) in &summaries
    {
        upsert_summary_row(
            db,
            user_id,
            room_id,
            thread_id,
            *notif_count,
            *unread_count,
            *stream_ordering,
            None,
        )
        .await?;
    }
    db.execute_raw(stmt(
        db,
        "UPDATE event_push_summary_stream_ordering SET stream_ordering = ? WHERE lock = 'X'",
        vec![v_i64(rotate_to_stream_ordering)],
    ))
    .await?;
    Ok(())
}

/// Portable upsert of one `event_push_summary` row.
/// `last_receipt_stream_ordering: None` leaves the existing value alone
/// (rotation must not clobber receipt bookkeeping).
async fn upsert_summary_row<C: ConnectionTrait>(
    db: &C,
    user_id: &str,
    room_id: &str,
    thread_id: &str,
    notif_count: i64,
    unread_count: i64,
    stream_ordering: i64,
    last_receipt_stream_ordering: Option<i64>,
) -> Result<(), DbErr> {
    let receipt_keep = last_receipt_stream_ordering.is_none();
    let values = vec![
        v(user_id),
        v(room_id),
        v(thread_id),
        v_i64(notif_count),
        v_i64(unread_count),
        v_i64(stream_ordering),
        v_opt_i64(last_receipt_stream_ordering),
    ];
    match db.get_database_backend() {
        DatabaseBackend::MySql => {
            let receipt_set = if receipt_keep {
                String::new()
            } else {
                ", last_receipt_stream_ordering = VALUES(last_receipt_stream_ordering)".to_owned()
            };
            db.execute_raw(stmt(
                db,
                &format!(
                    "INSERT INTO event_push_summary (user_id, room_id, thread_id, notif_count,
                         unread_count, stream_ordering, last_receipt_stream_ordering)
                     VALUES (?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE
                         notif_count = VALUES(notif_count),
                         unread_count = VALUES(unread_count),
                         stream_ordering = VALUES(stream_ordering){receipt_set}"
                ),
                values,
            ))
            .await?;
        }
        _ => {
            let receipt_set = if receipt_keep {
                String::new()
            } else {
                ", last_receipt_stream_ordering = excluded.last_receipt_stream_ordering".to_owned()
            };
            db.execute_raw(stmt(
                db,
                &format!(
                    "INSERT INTO event_push_summary (user_id, room_id, thread_id, notif_count,
                         unread_count, stream_ordering, last_receipt_stream_ordering)
                     VALUES (?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT (user_id, room_id, thread_id) DO UPDATE SET
                         notif_count = excluded.notif_count,
                         unread_count = excluded.unread_count,
                         stream_ordering = excluded.stream_ordering{receipt_set}"
                ),
                values,
            ))
            .await?;
        }
    }
    Ok(())
}

/// Synapse `_rotate_notifs_txn` + `_rotate_notifs_before_txn`, one call.
/// Folds up to `ROTATE_BATCH` actions into `event_push_summary` and advances
/// the `event_push_summary_stream_ordering` singleton.
///
/// **The caller opens the transaction** and this function takes the singleton
/// row lock first (a no-op `UPDATE` pins the row for the transaction on
/// PostgreSQL; SQLite serialises write transactions), so two processes cannot
/// fold the same actions twice. Returns `true` when fully caught up (Synapse's
/// loop condition).
pub async fn rotate_notifs<C: ConnectionTrait>(db: &C) -> Result<(), DbErr> {
    let _ = rotate_notifs_txn(db).await?;
    Ok(())
}

/// [`rotate_notifs`] with Synapse's caught-up flag (the background loop keeps
/// calling until `true`).
pub async fn rotate_notifs_txn<C: ConnectionTrait>(db: &C) -> Result<bool, DbErr> {
    take_summary_lock(db).await?;
    let old_rotate_stream_ordering = get_summary_rotated_upto(db).await?;
    // Cap how much is folded per transaction so a long backlog cannot hold
    // the singleton lock forever (Synapse `_rotate_count = 10000`).
    let rotate_count = 10_000i64;
    let offset_row = db
        .query_one_raw(stmt(
            db,
            "SELECT stream_ordering FROM event_push_actions
             WHERE stream_ordering > ?
             ORDER BY stream_ordering ASC LIMIT 1 OFFSET ?",
            vec![v_i64(old_rotate_stream_ordering), v_i64(rotate_count)],
        ))
        .await?;
    let current = current_event_stream_ordering(db).await?;
    let (rotate_to_stream_ordering, caught_up) = match offset_row {
        Some(row) => {
            let offset_stream_ordering: i64 = row.try_get_by_index(0)?;
            (offset_stream_ordering.min(current), false)
        }
        None => (current, true),
    };
    rotate_notifs_before_txn(db, old_rotate_stream_ordering, rotate_to_stream_ordering).await?;
    Ok(caught_up)
}

/// Pin the `event_push_summary_stream_ordering` singleton row for the
/// duration of the caller's transaction (the rotation mutex).
async fn take_summary_lock<C: ConnectionTrait>(db: &C) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "UPDATE event_push_summary_stream_ordering SET stream_ordering = stream_ordering
         WHERE lock = 'X'",
        vec![],
    ))
    .await?;
    Ok(())
}

/// Pin the `event_push_summary_last_receipt_stream_id` singleton row for the
/// duration of the caller's transaction (the receipt-folding mutex).
async fn take_receipt_lock<C: ConnectionTrait>(db: &C) -> Result<(), DbErr> {
    db.execute_raw(stmt(
        db,
        "UPDATE event_push_summary_last_receipt_stream_id SET stream_id = stream_id
         WHERE lock = 'X'",
        vec![],
    ))
    .await?;
    Ok(())
}

/// Synapse `_handle_new_receipts_for_notifs_txn`, batched form: process the
/// given local read receipts (each is `(room_id, user_id, event_stream_ordering)`
/// and is treated as an **unthreaded** receipt — the design's 3-tuple carries
/// no thread id), then bump the `event_push_summary_last_receipt_stream_id`
/// singleton to `receipt_stream_ordering`.
///
/// Per receipt: delete non-highlight `event_push_actions` at or before the
/// receipt, recompute the summary counts between the receipt and the previous
/// rotation watermark, and stamp `last_receipt_stream_ordering` (pre-populating
/// rows for threads with pending actions so rotation cannot resurrect a NULL
/// receipt position — the race Synapse's own store documents).
///
/// The caller opens the transaction; the receipt singleton row lock is taken
/// first. Use [`handle_new_receipt_rows_for_notifs`] for threaded receipts.
pub async fn handle_new_receipts_for_notifs<C: ConnectionTrait>(
    db: &C,
    receipt_stream_ordering: i64,
    room_receipts: &[(String, String, i64)],
) -> Result<(), DbErr> {
    let rows: Vec<ReceiptForNotifs> = room_receipts
        .iter()
        .map(
            |(room_id, user_id, event_stream_ordering)| ReceiptForNotifs {
                room_id: room_id.clone(),
                user_id: user_id.clone(),
                thread_id: None,
                event_stream_ordering: *event_stream_ordering,
                stream_id: receipt_stream_ordering,
            },
        )
        .collect();
    handle_new_receipt_rows_for_notifs(db, receipt_stream_ordering, &rows).await?;
    Ok(())
}

/// Synapse `_handle_new_receipts_for_notifs_txn`'s receipt scan: the local
/// read receipts newer than the summary cursor, oldest first, at most `limit`
/// of them. `local_server` is the `user_id LIKE '%:server'` filter Synapse
/// applies (with a re-check at the call site).
pub async fn get_new_receipt_rows_for_notifs<C: ConnectionTrait>(
    db: &C,
    local_server: &str,
    after_stream_id: i64,
    max_stream_id: i64,
    limit: i64,
) -> Result<Vec<ReceiptForNotifs>, DbErr> {
    let like = format!("%:{local_server}");
    let rows = db
        .query_all_raw(stmt(
            db,
            "SELECT stream_id, room_id, user_id, thread_id, event_stream_ordering
             FROM receipts_linearized
             WHERE ? < stream_id AND stream_id <= ? AND user_id LIKE ?
             ORDER BY stream_id ASC
             LIMIT ?",
            vec![
                v_i64(after_stream_id),
                v_i64(max_stream_id),
                v(&like),
                v_i64(limit),
            ],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let stream_id: i64 = row.try_get_by_index(0)?;
        let room_id: String = row.try_get_by_index(1)?;
        let user_id: String = row.try_get_by_index(2)?;
        // `''` is the unthreaded sentinel (Synapse: NULL).
        let thread_id: String = row.try_get_by_index(3)?;
        let event_stream_ordering: Option<i64> = row.try_get_by_index(4)?;
        // Synapse re-checks `is_mine_id` below the LIKE filter.
        if !user_id.ends_with(&format!(":{local_server}")) {
            continue;
        }
        // A receipt with no event ordering folds nothing.
        let Some(event_stream_ordering) = event_stream_ordering else {
            continue;
        };
        out.push(ReceiptForNotifs {
            room_id,
            user_id,
            thread_id: if thread_id.is_empty() {
                None
            } else {
                Some(thread_id)
            },
            event_stream_ordering,
            stream_id,
        });
    }
    Ok(out)
}

/// Thread-aware form of [`handle_new_receipts_for_notifs`]: each row may
/// carry a `thread_id` (`None` = unthreaded, which clears every thread in the
/// room). Returns `true` when the batch was small enough to have caught up
/// (Synapse's `len(rows) < limit`).
pub async fn handle_new_receipt_rows_for_notifs<C: ConnectionTrait>(
    db: &C,
    receipt_stream_ordering: i64,
    room_receipts: &[ReceiptForNotifs],
) -> Result<bool, DbErr> {
    take_receipt_lock(db).await?;
    let old_rotate_stream_ordering = get_summary_rotated_upto(db).await?;
    for receipt in room_receipts {
        let (thread_clause, thread_args) = match &receipt.thread_id {
            Some(thread_id) => (" AND thread_id = ?".to_owned(), vec![v(thread_id)]),
            None => (String::new(), Vec::new()),
        };
        // Non-highlight actions at or before the receipt are redundant.
        let mut args = vec![
            v(&receipt.room_id),
            v(&receipt.user_id),
            v_i64(receipt.event_stream_ordering),
        ];
        args.extend(thread_args);
        db.execute_raw(stmt(
            db,
            &format!(
                "DELETE FROM event_push_actions
                 WHERE room_id = ?
                   AND user_id = ?
                   AND stream_ordering <= ?
                   AND highlight = 0{thread_clause}"
            ),
            args,
        ))
        .await?;

        // Counts between the receipt and what was previously summarised.
        let mut unread_counts = get_notif_unread_count_for_user_room(
            db,
            &receipt.room_id,
            &receipt.user_id,
            receipt.event_stream_ordering,
            Some(old_rotate_stream_ordering),
            receipt.thread_id.as_deref(),
        )
        .await?;

        if receipt.thread_id.is_none() {
            // Unthreaded receipt clears every thread's summary in the room.
            db.execute_raw(stmt(
                db,
                "UPDATE event_push_summary
                 SET notif_count = 0, unread_count = 0, stream_ordering = ?,
                     last_receipt_stream_ordering = ?
                 WHERE user_id = ? AND room_id = ?",
                vec![
                    v_i64(old_rotate_stream_ordering),
                    v_i64(receipt.event_stream_ordering),
                    v(&receipt.user_id),
                    v(&receipt.room_id),
                ],
            ))
            .await?;
            // Pre-populate rows for threads with pending push actions so
            // rotation cannot INSERT them with a NULL receipt position.
            let rows = db
                .query_all_raw(stmt(
                    db,
                    "SELECT DISTINCT thread_id
                     FROM event_push_actions
                     WHERE user_id = ? AND room_id = ?",
                    vec![v(&receipt.user_id), v(&receipt.room_id)],
                ))
                .await?;
            let mut pending: Vec<String> = Vec::with_capacity(rows.len());
            for row in &rows {
                pending.push(row.try_get_by_index(0)?);
            }
            for thread_id in pending {
                upsert_summary_row(
                    db,
                    &receipt.user_id,
                    &receipt.room_id,
                    &thread_id,
                    0,
                    0,
                    old_rotate_stream_ordering,
                    Some(receipt.event_stream_ordering),
                )
                .await?;
            }
        } else if unread_counts.is_empty() {
            // A threaded receipt always updates its own thread, even when
            // there is nothing to count.
            unread_counts.push((0, 0, receipt.thread_id.clone().unwrap_or_default()));
        }

        for (notif_count, unread_count, thread_id) in unread_counts {
            upsert_summary_row(
                db,
                &receipt.user_id,
                &receipt.room_id,
                &thread_id,
                notif_count,
                unread_count,
                old_rotate_stream_ordering,
                Some(receipt.event_stream_ordering),
            )
            .await?;
        }
    }
    db.execute_raw(stmt(
        db,
        "UPDATE event_push_summary_last_receipt_stream_id SET stream_id = ?
         WHERE lock = 'X' AND stream_id < ?",
        vec![
            v_i64(receipt_stream_ordering),
            v_i64(receipt_stream_ordering),
        ],
    ))
    .await?;
    Ok((room_receipts.len() as i64) < 100)
}

/// Current watermark of the receipt singleton row.
pub async fn get_last_receipt_stream_id<C: ConnectionTrait>(db: &C) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT stream_id FROM event_push_summary_last_receipt_stream_id WHERE lock = 'X'",
            vec![],
        ))
        .await?
        .ok_or_else(|| {
            DbErr::RecordNotFound(
                "event_push_summary_last_receipt_stream_id singleton row".to_owned(),
            )
        })?;
    row.try_get_by_index(0)
}

/// Synapse `_remove_old_push_actions_that_have_rotated`: delete non-highlight
/// `event_push_actions` that have already been rotated and are older than
/// `max_stream_ordering_to_delete` (Synapse: `min(rotated_upto,
/// stream_ordering_day_ago)` — pass the bound; callers recompute the day-ago
/// point with [`find_first_stream_ordering_after_ts`]). Batches internally
/// (`ROTATE_BATCH`) and returns the number of rows deleted.
pub async fn remove_old_push_actions_that_have_rotated<C: ConnectionTrait>(
    db: &C,
    max_stream_ordering_to_delete: i64,
) -> Result<u64, DbErr> {
    let rotate_batch = 10_000i64;
    let mut deleted_total = 0u64;
    loop {
        let bound_row = db
            .query_one_raw(stmt(
                db,
                "SELECT stream_ordering FROM event_push_actions
                 WHERE stream_ordering <= ? AND highlight = 0
                 ORDER BY stream_ordering ASC LIMIT 1 OFFSET ?",
                vec![v_i64(max_stream_ordering_to_delete), v_i64(rotate_batch)],
            ))
            .await?;
        let stream_ordering: i64 = match bound_row {
            Some(row) => row.try_get_by_index(0)?,
            None => max_stream_ordering_to_delete,
        };
        let res = db
            .execute_raw(stmt(
                db,
                "DELETE FROM event_push_actions
                 WHERE stream_ordering <= ? AND highlight = 0",
                vec![v_i64(stream_ordering)],
            ))
            .await?;
        deleted_total += res.rows_affected();
        if res.rows_affected() < rotate_batch as u64 {
            return Ok(deleted_total);
        }
    }
}

/// Synapse `_clear_old_push_actions_staging`: drop staging rows for events
/// that never persisted (`inserted_ts < delete_before_ts`, or NULL after the
/// grace window). Batches of 1000; returns rows deleted.
pub async fn clear_old_push_actions_staging<C: ConnectionTrait>(
    db: &C,
    delete_before_ts: i64,
) -> Result<u64, DbErr> {
    let mut deleted_total = 0u64;
    loop {
        let res = db
            .execute_raw(stmt(
                db,
                "DELETE FROM event_push_actions_staging WHERE event_id IN (
                     SELECT event_id FROM event_push_actions_staging
                     WHERE inserted_ts < ? OR inserted_ts IS NULL
                     LIMIT 1000
                 )",
                vec![v_i64(delete_before_ts)],
            ))
            .await?;
        deleted_total += res.rows_affected();
        if res.rows_affected() < 1000 {
            return Ok(deleted_total);
        }
    }
}

/// Synapse `find_first_stream_ordering_after_ts`: binary search `events` for
/// the first `stream_ordering` whose `received_ts` is on or after `ts`
/// (rotation's "a day ago" bound). Slow but index-free in Synapse too; the
/// result is used as a deletion cutoff, never CS-visible.
pub async fn find_first_stream_ordering_after_ts<C: ConnectionTrait>(
    db: &C,
    ts: i64,
) -> Result<i64, DbErr> {
    let row = db
        .query_one_raw(stmt(db, "SELECT MAX(stream_ordering) FROM events", vec![]))
        .await?;
    let max_stream_ordering: Option<i64> = match row {
        Some(row) => row.try_get_by_index(0)?,
        None => None,
    };
    let Some(max_stream_ordering) = max_stream_ordering else {
        return Ok(0);
    };
    let mut range_start = 0i64;
    let mut range_end = max_stream_ordering + 1;
    while range_end - range_start > 0 {
        let middle = (range_end + range_start) / 2;
        let row = db
            .query_one_raw(stmt(
                db,
                "SELECT received_ts FROM events
                 WHERE stream_ordering <= ?
                 ORDER BY stream_ordering DESC
                 LIMIT 1",
                vec![v_i64(middle)],
            ))
            .await?;
        let Some(row) = row else {
            range_start = middle + 1;
            continue;
        };
        let middle_ts: Option<i64> = row.try_get_by_index(0)?;
        if ts > middle_ts.unwrap_or(0) {
            range_start = middle + 1;
        } else {
            range_end = middle;
        }
    }
    Ok(range_end)
}

/// Synapse `get_time_of_last_push_action_before`: `received_ts` of the first
/// notif action after `stream_ordering` (email pusher's staleness check).
pub async fn get_time_of_last_push_action_before<C: ConnectionTrait>(
    db: &C,
    stream_ordering: i64,
) -> Result<Option<i64>, DbErr> {
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT e.received_ts
             FROM event_push_actions AS ep
             JOIN events e ON ep.room_id = e.room_id AND ep.event_id = e.event_id
             WHERE ep.stream_ordering > ? AND notif = 1
             ORDER BY ep.stream_ordering ASC
             LIMIT 1",
            vec![v_i64(stream_ordering)],
        ))
        .await?;
    match row {
        Some(row) => row.try_get_by_index::<Option<i64>>(0),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    //! Round-trip coverage for every write/read pair against SQLite
    //! in-memory, running the real `1300_push.sql` DDL plus minimal stubs for
    //! the cross-domain tables the Synapse joins read (`events`,
    //! `receipts_linearized`, `local_current_membership`) and for the shared
    //! `stream_sequences` allocator (created by `0700_streams.sql`).

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        apply_sql(&db, include_str!("../migrations/1300_push.sql")).await;
        // Cross-domain stubs (owned by other domains' migrations; only the
        // columns these queries touch).
        apply_sql(
            &db,
            "CREATE TABLE stream_sequences (stream_name TEXT PRIMARY KEY, last_id BIGINT NOT NULL);
             CREATE TABLE events (
                 stream_ordering BIGINT NOT NULL,
                 event_id TEXT NOT NULL,
                 room_id TEXT NOT NULL,
                 received_ts BIGINT
             );
             CREATE TABLE receipts_linearized (
                 stream_id BIGINT NOT NULL,
                 room_id TEXT NOT NULL,
                 receipt_type TEXT NOT NULL,
                 user_id TEXT NOT NULL,
                 event_id TEXT NOT NULL,
                 event_stream_ordering BIGINT,
                 thread_id TEXT
             );
             CREATE TABLE local_current_membership (
                 room_id TEXT NOT NULL,
                 user_id TEXT NOT NULL,
                 event_id TEXT NOT NULL,
                 membership TEXT NOT NULL
             );",
        )
        .await;
        db
    }

    async fn apply_sql(db: &DatabaseConnection, sql: &str) {
        let body: String = sql
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        for chunk in body.split(';') {
            let chunk = chunk.trim();
            if chunk.is_empty() {
                continue;
            }
            db.execute_unprepared(chunk).await.expect("sql statement");
        }
    }

    async fn insert_event(
        db: &DatabaseConnection,
        stream_ordering: i64,
        event_id: &str,
        room_id: &str,
        received_ts: i64,
    ) {
        db.execute_unprepared(&format!(
            "INSERT INTO events (stream_ordering, event_id, room_id, received_ts)
             VALUES ({stream_ordering}, '{event_id}', '{room_id}', {received_ts})"
        ))
        .await
        .expect("insert event");
    }

    #[test]
    fn action_serialization_matches_synapse_compression() {
        let notif = default_notif_action();
        let highlight = default_highlight_action();
        assert_eq!(serialize_action(&notif, false), "");
        assert_eq!(serialize_action(&highlight, true), "");
        assert_eq!(deserialize_action("", false), notif);
        assert_eq!(deserialize_action("", true), highlight);
        let custom = vec![
            serde_json::json!("notify"),
            serde_json::json!({"set_tweak": "sound"}),
        ];
        let encoded = serialize_action(&custom, false);
        assert_eq!(deserialize_action(&encoded, false), custom);
        assert!(action_has_highlight(&highlight));
        assert!(!action_has_highlight(&notif));
        assert!(!action_has_highlight(&[
            serde_json::json!({"set_tweak": "highlight", "value": false})
        ]));
        assert!(action_has_notify(&notif));
        assert!(!action_has_notify(&[serde_json::json!("dont_notify")]));
    }

    #[test]
    fn priority_class_map_is_synapses() {
        assert_eq!(priority_class_for_kind("override"), Some(5));
        assert_eq!(priority_class_for_kind("content"), Some(4));
        assert_eq!(priority_class_for_kind("room"), Some(3));
        assert_eq!(priority_class_for_kind("sender"), Some(2));
        assert_eq!(priority_class_for_kind("underride"), Some(1));
        assert_eq!(priority_class_for_kind("postcontent"), Some(6));
        assert_eq!(kind_for_priority_class(6), Some("postcontent"));
        assert_eq!(kind_for_priority_class(5), Some("override"));
        assert_eq!(kind_for_priority_class(-1), None);
    }

    #[tokio::test]
    async fn pusher_round_trip() {
        let db = test_db().await;
        let data = serde_json::json!({"url": "https://push.example/_matrix/push/v1/notify"});
        // The multi-statement write runs inside the caller's transaction
        // (allocation + upsert commit together).
        let txn = db.begin().await.unwrap();
        add_pusher(
            &txn,
            "@alice:hs",
            "http",
            "app",
            "App",
            "Phone",
            "pushkey-1",
            1000,
            Some("en"),
            Some(&data),
            42,
            "tag",
            true,
            Some("DEVICE"),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let pushers = get_pushers_by_user_id(&db, "@alice:hs").await.unwrap();
        assert_eq!(pushers.len(), 1);
        assert_eq!(pushers[0].pushkey, "pushkey-1");
        assert_eq!(pushers[0].data.as_ref().unwrap()["url"], data["url"]);
        assert_eq!(pushers[0].last_stream_ordering, Some(42));
        assert!(pushers[0].enabled);
        assert_eq!(pushers[0].device_id.as_deref(), Some("DEVICE"));

        let same = get_pushers_by_app_id_and_pushkey(&db, "app", "pushkey-1")
            .await
            .unwrap();
        assert_eq!(same.len(), 1);
        assert!(
            get_pusher_by_app_id_pushkey_user_id(&db, "app", "pushkey-1", "@alice:hs")
                .await
                .unwrap()
                .is_some()
        );
        assert!(get_if_user_has_pusher(&db, "@alice:hs").await.unwrap());
        assert!(!get_if_user_has_pusher(&db, "@bob:hs").await.unwrap());
        assert_eq!(get_enabled_pushers(&db).await.unwrap().len(), 1);

        // Upsert the same natural key: the row is replaced and the pushers
        // stream advances (a fresh id).
        add_pusher(
            &db,
            "@alice:hs",
            "http",
            "app",
            "App2",
            "Phone2",
            "pushkey-1",
            2000,
            None,
            None,
            43,
            "",
            false,
            None,
        )
        .await
        .unwrap();
        let pushers = get_pushers_by_user_id(&db, "@alice:hs").await.unwrap();
        assert_eq!(pushers.len(), 1);
        assert_eq!(pushers[0].app_display_name, "App2");
        assert!(!pushers[0].enabled);
        assert!(get_enabled_pushers(&db).await.unwrap().is_empty());

        // Watermarks.
        update_pusher_last_stream_ordering(&db, "app", "pushkey-1", "@alice:hs", 77)
            .await
            .unwrap();
        assert!(
            update_pusher_last_stream_ordering_and_success(
                &db,
                "app",
                "pushkey-1",
                "@alice:hs",
                78,
                999
            )
            .await
            .unwrap()
        );
        update_pusher_failing_since(&db, "app", "pushkey-1", "@alice:hs", Some(123))
            .await
            .unwrap();
        let p = get_pusher_by_app_id_pushkey_user_id(&db, "app", "pushkey-1", "@alice:hs")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.last_stream_ordering, Some(78));
        assert!(
            !update_pusher_last_stream_ordering_and_success(
                &db,
                "app",
                "missing",
                "@alice:hs",
                1,
                2
            )
            .await
            .unwrap()
        );

        // Stream: the upsert moved the row to its new id, so only the latest
        // position (id 2) is on the stream — matching Synapse, whose
        // `get_all_updated_pushers_rows` reads current rows by id range.
        let (updates, upper, limited) =
            get_all_updated_pushers_rows(&db, 0, 100, 10).await.unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].0, 2);
        assert!(!limited);
        assert_eq!(upper, 100);
        assert_eq!(updates[0].1.pushkey, "pushkey-1");
        assert!(!updates[0].1.deleted);

        // Delete: tombstone lands on the same stream.
        let ids = allocate_pushers_stream_ids(&db, 1).await.unwrap();
        delete_pusher_by_app_id_pushkey_user_id(&db, "app", "pushkey-1", "@alice:hs", ids[0])
            .await
            .unwrap();
        assert!(!get_if_user_has_pusher(&db, "@alice:hs").await.unwrap());
        // The add row is gone from `pushers`; only the tombstone is on the
        // stream (Synapse reads current rows by id range).
        let (updates, ..) = get_all_updated_pushers_rows(&db, 0, 100, 10).await.unwrap();
        assert_eq!(updates.len(), 1);
        let deleted = updates.last().unwrap();
        assert!(deleted.1.deleted);
        assert_eq!(deleted.0, ids[0]);

        // delete_all: one tombstone per remaining pusher, ids from the allocator.
        add_pusher(
            &db, "@bob:hs", "email", "a", "A", "D", "k1", 1, None, None, 0, "", true, None,
        )
        .await
        .unwrap();
        add_pusher(
            &db, "@bob:hs", "email", "a", "A", "D", "k2", 1, None, None, 0, "", true, None,
        )
        .await
        .unwrap();
        delete_all_pushers_for_user(&db, "@bob:hs").await.unwrap();
        assert!(
            get_pushers_by_user_id(&db, "@bob:hs")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            get_pushers_by_app_id_and_pushkey(&db, "a", "k1")
                .await
                .unwrap()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn push_rules_round_trip() {
        let db = test_db().await;
        insert_event(&db, 5, "$e1", "!r:hs", 10).await;
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();

        add_push_rule(
            &db,
            "@alice:hs",
            "global/override/.my.rule",
            5,
            &[serde_json::json!({"kind": "event_match", "key": "content.body", "pattern": "hi"})],
            &[serde_json::json!("notify")],
            None,
            None,
            ids[0],
        )
        .await
        .unwrap();

        let rows = get_push_rules_rows_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].rule_id, "global/override/.my.rule");
        assert_eq!(rows[0].priority, 0);
        assert_eq!(rows[0].priority_class, 5);

        let rules = get_push_rules_for_user(&db, "@alice:hs").await.unwrap();
        assert_eq!(
            rules.rules["user_rules"][0]["rule_id"],
            serde_json::json!("global/override/.my.rule")
        );
        // add_push_rule also ensures a push_rules_enable row (enabled = 1).
        assert_eq!(rules.enabled.get("global/override/.my.rule"), Some(&true));

        assert!(
            have_push_rules_changed_for_user(&db, "@alice:hs", 0)
                .await
                .unwrap()
        );
        assert!(
            !have_push_rules_changed_for_user(&db, "@alice:hs", ids[0])
                .await
                .unwrap()
        );

        // Relative insert `before`: the new rule takes priority one above the
        // anchor (runs first); rules at or above the insert point shift up.
        // The anchor keeps its priority.
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        add_push_rule(
            &db,
            "@alice:hs",
            "global/override/.my.first",
            5,
            &[],
            &[serde_json::json!("notify")],
            Some("global/override/.my.rule"),
            None,
            ids[0],
        )
        .await
        .unwrap();
        let rows = get_push_rules_rows_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        assert_eq!(rows[0].rule_id, "global/override/.my.first");
        assert_eq!(rows[0].priority, 1);
        assert_eq!(rows[1].rule_id, "global/override/.my.rule");
        assert_eq!(rows[1].priority, 0);

        // Relative insert `after` a different class must be rejected.
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        let err = add_push_rule(
            &db,
            "@alice:hs",
            "content/.x",
            4,
            &[],
            &[serde_json::json!("notify")],
            Some("global/override/.my.rule"),
            None,
            ids[0],
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DbErr::Custom(_)));

        // Unknown anchor -> RecordNotFound.
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        let err = add_push_rule(
            &db,
            "@alice:hs",
            "content/.y",
            4,
            &[],
            &[],
            Some("nope"),
            None,
            ids[0],
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DbErr::RecordNotFound(_)));

        // set_push_rule_enabled / set_push_rule_actions.
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        set_push_rule_enabled(
            &db,
            "@alice:hs",
            "global/override/.my.rule",
            false,
            ids[0],
            false,
        )
        .await
        .unwrap();
        let enabled_map = get_push_rules_enabled_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        assert_eq!(enabled_map.get("global/override/.my.rule"), Some(&false));

        // A user rule that was never created is a 404 — and must not create
        // anything (the old unconditional dummy-row insert left a ghost rule
        // invisible to the ruleset but counted against `rule_count`).
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        let err = set_push_rule_actions(
            &db,
            "@alice:hs",
            "global/override/ghost",
            &[serde_json::json!("notify")],
            ids[0],
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DbErr::RecordNotFound(_)));
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        let err = set_push_rule_enabled(
            &db,
            "@alice:hs",
            "global/override/ghost",
            true,
            ids[0],
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DbErr::RecordNotFound(_)));
        let rows = get_push_rules_rows_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        assert!(rows.iter().all(|r| r.rule_id != "global/override/ghost"));

        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        set_push_rule_actions(
            &db,
            "@alice:hs",
            "global/override/.my.rule",
            &[serde_json::json!("dont_notify")],
            ids[0],
            false,
        )
        .await
        .unwrap();
        let rows = get_push_rules_rows_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        let rule = rows
            .iter()
            .find(|r| r.rule_id == "global/override/.my.rule")
            .unwrap();
        assert_eq!(rule.actions, serde_json::json!(["dont_notify"]));

        // Default-rule actions: no push_rules row, so a priority_class=-1
        // override row is created (Synapse `_upsert_push_rule_txn`).
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        set_push_rule_actions(
            &db,
            "@alice:hs",
            "global/underride/.m.rule.message",
            &[serde_json::json!("notify")],
            ids[0],
            true,
        )
        .await
        .unwrap();
        let rows = get_push_rules_rows_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        let default_row = rows
            .iter()
            .find(|r| r.rule_id == "global/underride/.m.rule.message")
            .unwrap();
        assert_eq!(default_row.priority_class, -1);
        assert_eq!(default_row.conditions, serde_json::json!([]));

        // Stream ops.
        let (updates, upper, limited) = get_all_push_rule_updates(&db, 0, 100, 10).await.unwrap();
        assert!(updates.len() >= 5);
        assert!(!limited);
        assert_eq!(upper, 100);
        assert_eq!(updates[0].1.op, OP_ADD);
        assert!(updates.iter().any(|(_, r)| r.op == OP_DISABLE));
        assert!(updates.iter().any(|(_, r)| r.op == OP_ACTIONS));
        assert_eq!(updates[0].1.event_stream_ordering, 5);

        // Bulk reads agree with the single-user ones.
        let single = get_push_rules_for_user(&db, "@alice:hs").await.unwrap();
        let bulk = bulk_get_push_rules(&db, &["@alice:hs".to_owned()])
            .await
            .unwrap();
        assert_eq!(bulk["@alice:hs"].rules, single.rules);
        let bulk_enabled = bulk_get_push_rules_enabled(&db, &["@alice:hs".to_owned()])
            .await
            .unwrap();
        assert_eq!(
            bulk_enabled["@alice:hs"].get("global/override/.my.rule"),
            Some(&false)
        );
        assert!(bulk_get_push_rules(&db, &[]).await.unwrap().is_empty());

        // count helper.
        assert_eq!(
            count_push_rules_for_user(&db, "@alice:hs").await.unwrap(),
            3
        );
    }

    #[tokio::test]
    async fn push_rule_delete_and_copy() {
        let db = test_db().await;
        insert_event(&db, 1, "$e1", "!old:hs", 10).await;
        // A room-kind rule whose room_id condition points at the old room.
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        add_push_rule(
            &db,
            "@alice:hs",
            "!old:hs",
            3,
            &[serde_json::json!({"key": "room_id", "kind": "event_match", "pattern": "!old:hs"})],
            &[serde_json::json!("notify")],
            None,
            None,
            ids[0],
        )
        .await
        .unwrap();
        let ids = allocate_push_rules_stream_ids(&db, 8).await.unwrap();
        copy_push_rule_from_room_to_room(&db, "@alice:hs", "!old:hs", "!new:hs", ids[0])
            .await
            .unwrap();
        let rows = get_push_rules_rows_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        let copied = rows.iter().find(|r| r.rule_id == "!new:hs").unwrap();
        assert_eq!(
            copied.conditions[0]["pattern"],
            serde_json::json!("!new:hs")
        );

        // Delete errors on a missing rule, succeeds on a real one and writes
        // op=DELETE, dropping the enable row too.
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        let err = delete_push_rule(&db, "@alice:hs", "missing", ids[0])
            .await
            .unwrap_err();
        assert!(matches!(err, DbErr::RecordNotFound(_)));
        let ids = allocate_push_rules_stream_ids(&db, 1).await.unwrap();
        delete_push_rule(&db, "@alice:hs", "!new:hs", ids[0])
            .await
            .unwrap();
        let rows = get_push_rules_rows_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let enabled_map = get_push_rules_enabled_for_user(&db, "@alice:hs")
            .await
            .unwrap();
        assert!(!enabled_map.contains_key("!new:hs"));
    }

    #[tokio::test]
    async fn staging_flush_and_push_actions() {
        let db = test_db().await;
        insert_event(&db, 10, "$ev", "!r:hs", 500).await;
        add_push_actions_to_staging(
            &db,
            "$ev",
            &[
                ("@a:hs".to_owned(), default_notif_action(), true),
                ("@b:hs".to_owned(), default_highlight_action(), true),
            ],
            true,
            MAIN_TIMELINE,
            123,
        )
        .await
        .unwrap();
        flush_staging_txn(&db, "!r:hs", "$ev", 10, 7).await.unwrap();
        assert!(
            get_push_actions_for_user(&db, "@a:hs", None, 10, false)
                .await
                .unwrap()
                .len()
                == 1
        );

        let actions = get_push_actions_for_user(&db, "@b:hs", None, 10, true)
            .await
            .unwrap();
        assert_eq!(actions.len(), 1);
        assert!(actions[0].highlight);
        assert_eq!(actions[0].received_ts, Some(500));
        assert_eq!(actions[0].actions, default_highlight_action());

        // Cursor + limit.
        assert!(
            get_push_actions_for_user(&db, "@a:hs", Some(10), 10, false)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            get_push_actions_for_user(&db, "@a:hs", Some(11), 10, false)
                .await
                .unwrap()
                .len()
                == 1
        );

        // Full shape carries topological_ordering / profile_tag (NULL from staging).
        let full = get_push_actions_for_user_full(&db, "@a:hs", None, 10, false)
            .await
            .unwrap();
        assert_eq!(full[0].1, 7);
        assert_eq!(full[0].2, None);

        // Range queries.
        assert!(
            get_if_maybe_push_in_range_for_user(&db, "@a:hs", 9, 10)
                .await
                .unwrap()
        );
        assert!(
            !get_if_maybe_push_in_range_for_user(&db, "@a:hs", 10, 11)
                .await
                .unwrap()
        );
        let users = get_push_action_users_in_range(&db, 10, 10).await.unwrap();
        assert_eq!(users.len(), 2);
        let users = get_push_action_users_in_range(&db, 11, 20).await.unwrap();
        assert!(users.is_empty());

        // HTTP: no receipts recorded -> every action is unread.
        let http = get_unread_push_actions_for_user_in_range_for_http(&db, "@a:hs", 9, 10, 20)
            .await
            .unwrap();
        assert_eq!(http.len(), 1);
        assert_eq!(http[0].actions, default_notif_action());
        let email = get_unread_push_actions_for_user_in_range_for_email(&db, "@b:hs", 9, 10, 20)
            .await
            .unwrap();
        assert_eq!(email.len(), 1);
        assert_eq!(email[0].received_ts, Some(500));

        // Staging removal is a plain delete.
        add_push_actions_to_staging(
            &db,
            "$gone",
            &[("@a:hs".to_owned(), default_notif_action(), true)],
            false,
            MAIN_TIMELINE,
            1,
        )
        .await
        .unwrap();
        remove_push_actions_from_staging(&db, "$gone")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn unread_counts_and_receipts() {
        let db = test_db().await;
        // Two events; @a has one notif action on each.
        insert_event(&db, 1, "$e1", "!r:hs", 100).await;
        insert_event(&db, 2, "$e2", "!r:hs", 200).await;
        add_push_actions_to_staging(
            &db,
            "$e1",
            &[("@a:hs".to_owned(), default_notif_action(), true)],
            true,
            MAIN_TIMELINE,
            1,
        )
        .await
        .unwrap();
        flush_staging_txn(&db, "!r:hs", "$e1", 1, 1).await.unwrap();
        add_push_actions_to_staging(
            &db,
            "$e2",
            &[("@a:hs".to_owned(), default_notif_action(), true)],
            true,
            MAIN_TIMELINE,
            1,
        )
        .await
        .unwrap();
        flush_staging_txn(&db, "!r:hs", "$e2", 2, 2).await.unwrap();
        // And one threaded action.
        add_push_actions_to_staging(
            &db,
            "$e2",
            &[("@a:hs".to_owned(), default_notif_action(), true)],
            true,
            "$thread",
            1,
        )
        .await
        .unwrap();
        // staging rows for $e2 accumulate; flush again copies both.
        flush_staging_txn(&db, "!r:hs", "$e2", 2, 2).await.unwrap();

        let counts = get_unread_notif_counts_by_room_for_user(&db, "@a:hs", "!r:hs")
            .await
            .unwrap();
        assert_eq!(counts.main_timeline.notify_count, 2);
        assert_eq!(counts.main_timeline.unread_count, 2);
        assert_eq!(counts.threads.get("$thread").unwrap().notify_count, 1);

        let flat = get_unread_event_push_actions_by_room_for_user(&db, "@a:hs", "!r:hs")
            .await
            .unwrap();
        assert_eq!(flat.notify_count, 2);
        assert_eq!(flat.unread_count, 2);

        let by_room = get_unread_counts_by_room_for_user(&db, "@a:hs")
            .await
            .unwrap();
        // Synapse's badge count aggregates threads under their room: both
        // main-timeline actions plus the threaded one.
        assert_eq!(by_room.get("!r:hs"), Some(&3));

        // Receipt at event 1: the $e1 action is no longer unread and is
        // deleted from event_push_actions (non-highlight).
        apply_sql(
            &db,
            "INSERT INTO receipts_linearized (stream_id, room_id, receipt_type, user_id, event_id, event_stream_ordering, thread_id)
             VALUES (1, '!r:hs', 'm.read', '@a:hs', '$e1', 1, NULL)",
        )
        .await;
        handle_new_receipts_for_notifs(&db, 1, &[("!r:hs".to_owned(), "@a:hs".to_owned(), 1)])
            .await
            .unwrap();
        let counts = get_unread_notif_counts_by_room_for_user(&db, "@a:hs", "!r:hs")
            .await
            .unwrap();
        // Summary rows were stamped with the receipt; only the thread row
        // keeps its post-receipt count.
        assert!(counts.main_timeline.notify_count <= 1);
        assert_eq!(get_last_receipt_stream_id(&db).await.unwrap(), 1);

        // Unread HTTP actions respect the receipt.
        let http = get_unread_push_actions_for_user_in_range_for_http(&db, "@a:hs", 0, 100, 20)
            .await
            .unwrap();
        assert!(http.iter().all(|a| a.stream_ordering > 1));
    }

    #[tokio::test]
    async fn rotation_round_trip() {
        let db = test_db().await;
        insert_event(&db, 5, "$e", "!r:hs", 50).await;
        add_push_actions_to_staging(
            &db,
            "$e",
            &[("@a:hs".to_owned(), default_notif_action(), true)],
            true,
            MAIN_TIMELINE,
            1,
        )
        .await
        .unwrap();
        flush_staging_txn(&db, "!r:hs", "$e", 5, 5).await.unwrap();

        // Fold everything up to the current events token.
        let caught_up = rotate_notifs_txn(&db).await.unwrap();
        assert!(caught_up);
        let counts = get_unread_notif_counts_by_room_for_user(&db, "@a:hs", "!r:hs")
            .await
            .unwrap();
        assert_eq!(counts.main_timeline.notify_count, 1);
        let row = sea_orm::Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            "SELECT stream_ordering FROM event_push_summary_stream_ordering".to_owned(),
        );
        let rows = db.query_all_raw(row).await.unwrap();
        assert_eq!(rows[0].try_get_by_index::<i64>(0).unwrap(), 5);

        // Rotation is idempotent: a second pass folds nothing new.
        let caught_up = rotate_notifs_txn(&db).await.unwrap();
        assert!(caught_up);
        let counts = get_unread_notif_counts_by_room_for_user(&db, "@a:hs", "!r:hs")
            .await
            .unwrap();
        assert_eq!(counts.main_timeline.notify_count, 1);

        // remove_old_push_actions_that_have_rotated deletes non-highlight rows
        // up to the bound and leaves highlight rows alone.
        add_push_actions_to_staging(
            &db,
            "$e",
            &[("@b:hs".to_owned(), default_highlight_action(), true)],
            false,
            MAIN_TIMELINE,
            2,
        )
        .await
        .unwrap();
        flush_staging_txn(&db, "!r:hs", "$e", 5, 5).await.unwrap();
        let deleted = remove_old_push_actions_that_have_rotated(&db, 5)
            .await
            .unwrap();
        assert!(deleted >= 1);
        let remaining = get_push_actions_for_user(&db, "@b:hs", None, 10, false)
            .await
            .unwrap();
        assert_eq!(
            remaining.len(),
            1,
            "highlight rows survive rotation cleanup"
        );

        // find_first_stream_ordering_after_ts binary-searches events.
        assert_eq!(
            find_first_stream_ordering_after_ts(&db, 50).await.unwrap(),
            5
        );
        assert_eq!(
            find_first_stream_ordering_after_ts(&db, 51).await.unwrap(),
            6
        );
        assert_eq!(
            find_first_stream_ordering_after_ts(&db, 0).await.unwrap(),
            5
        );

        // clear_old_push_actions_staging drops stale staging rows only.
        add_push_actions_to_staging(
            &db,
            "$old",
            &[("@a:hs".to_owned(), default_notif_action(), true)],
            false,
            MAIN_TIMELINE,
            1,
        )
        .await
        .unwrap();
        add_push_actions_to_staging(
            &db,
            "$new",
            &[("@a:hs".to_owned(), default_notif_action(), true)],
            false,
            MAIN_TIMELINE,
            10_000,
        )
        .await
        .unwrap();
        let deleted = clear_old_push_actions_staging(&db, 5_000).await.unwrap();
        assert_eq!(deleted, 1);

        // get_time_of_last_push_action_before reads events.received_ts.
        let ts = get_time_of_last_push_action_before(&db, 0).await.unwrap();
        assert_eq!(ts, Some(50));
    }
}
