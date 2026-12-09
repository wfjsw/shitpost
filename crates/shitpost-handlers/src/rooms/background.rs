//! The rooms binary's long-lived loops: the room-stats write-through consumer
//! and the MSC1763 retention purge.
//!
//! Synapse `handlers/stats.py:StatsHandler._unsafe_process` (+ `_handle_deltas`,
//! derived from `UserDirectoryHandler`): a background consumer over
//! `current_state_delta_stream` that folds each state delta into
//! `room_stats_current` (member / state counters) and `room_stats_state`
//! (name, topic, join rules, …). Room summaries and public-room listings join
//! those tables; without this consumer they are empty forever.
//!
//! The retention loop reads the live `room_retention` policy and physically
//! deletes expired non-state events and their event-scoped rows. Its daily
//! `worker_locks` pass complements (rather than replaces) the immediate
//! max-lifetime filtering in `visibility.rs`; `min_lifetime` remains a lower
//! bound on purge age and forward extremities survive to keep the DAG usable.
//!
//! The stateless contract applies to loops as well as handlers. The cursor is
//! durable: `room_stats_earliest_token` under [`rooms::STATS_CURSOR_KEY`]
//! (Synapse's `stats_incremental_position` singleton), advanced only in the
//! same transaction as the stats rows of the window it covers. Each window's
//! fold is one critical section serialised by that cursor row's lock
//! ([`rooms::lock_stats_cursor_for_update`], RESOLVED.md `linearizer-and-locks`)
//! around compute+apply, with the per-room `completed_delta_stream_id` skip
//! guard Synapse's `_handle_deltas` uses re-checked inside it and a CAS on the
//! additive upsert as backstop — so several rooms processes may run it without
//! duplicating folds, and losing the lease is a scheduling hiccup, never a
//! correctness failure. The `worker_locks` advisory lease
//! (`repo::streams::worker_locks`, Synapse's two-minute `ReplicationLocks`
//! semantics) is that scheduler: taken for the whole pass, re-checked and
//! renewed between windows so a catch-up longer than the timeout is not
//! stolen mid-fold. There is no in-process map, no correctness-bearing timer,
//! and no stream id allocated from process memory. The design's Redis pub/sub
//! wake is a latency optimisation on top of the poll; the SQL cursor is what
//! is correct.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{Value, json};
use shitpost_core::types::StatsDelta;
use shitpost_core::{ApiError, Result};
use shitpost_data::DatabaseConnection;
use shitpost_data::repo::{events, rooms, state, streams};
use shitpost_data::sea_orm::{ConnectionTrait, TransactionTrait};

/// How often a caught-up loop checks for new deltas. Latency, not correctness:
/// the cursor is durable and a missed interval just delays the stats.
const POLL_INTERVAL: Duration = Duration::from_secs(15);

/// The `worker_locks` advisory lease this loop holds while folding.
const LOCK_NAME: &str = "room_stats";
const LOCK_KEY: &str = "";

/// Retention uses its own lease so a long purge does not block the stats fold.
const RETENTION_LOCK_NAME: &str = "room_retention";
const RETENTION_LOCK_KEY: &str = "";
/// Synapse `StorageControllers.get_current_state_deltas` clips each window at
/// 100 rows (`storage/controllers/state.py:664`).
const BATCH_LIMIT: usize = 100;

/// Run the room-stats consumer and retention purge until the process is killed.
///
/// Never returns except on a programming fault; per-pass failures are logged
/// and retried after each loop's poll interval.
pub async fn run(
    database: DatabaseConnection,
    server_name: String,
    retention_purge_enabled: bool,
    retention_purge_interval_secs: u64,
) {
    let instance_name = instance_name();
    let retention_database = database.clone();
    let retention_instance = instance_name.clone();
    if retention_purge_enabled {
        let interval = Duration::from_secs(retention_purge_interval_secs.max(1));
        tokio::spawn(async move {
            loop {
                match process_retention_pass(&retention_database, &retention_instance).await {
                    Ok(0) => {}
                    Ok(purged) => tracing::info!(purged, "room retention purge finished a pass"),
                    Err(error) => {
                        tracing::warn!(%error, "room retention purge pass failed; will retry");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        });
    }

    tracing::info!(instance = %instance_name, "room stats consumer starting");
    loop {
        match process_pass(&database, &instance_name, &server_name).await {
            Ok(0) => {}
            Ok(folded) => tracing::info!(folded, "room stats consumer finished a pass"),
            Err(error) => {
                tracing::warn!(%error, "room stats consumer pass failed; will retry");
            }
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// One fold pass: hold the advisory lease, fold `current_state_delta_stream`
/// into `room_stats_*` up to the events stream frontier, release. Returns how
/// many deltas were folded (0 when the lease is someone else's or the stream
/// has been fully consumed).
///
/// Exposed for tests: everything it does is durable SQL, so a call against a
/// seeded database is the whole behaviour.
pub async fn process_pass(
    database: &DatabaseConnection,
    instance_name: &str,
    server_name: &str,
) -> Result<usize> {
    let token = lock_token();
    let now = now_ms();
    let txn = database.begin().await.map_err(db_err)?;
    let acquired = streams::worker_locks::try_acquire_lock(
        &txn,
        LOCK_NAME,
        LOCK_KEY,
        instance_name,
        &token,
        now,
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    if !acquired {
        return Ok(0);
    }

    let result = fold_until_caught_up(database, instance_name, server_name, &token).await;

    let txn = database.begin().await.map_err(db_err)?;
    let _ = streams::worker_locks::release_lock(&txn, LOCK_NAME, LOCK_KEY, &token)
        .await
        .map_err(db_err);
    txn.commit().await.map_err(db_err)?;
    result
}

/// Run one MSC1763 purge pass over every room with a live `max_lifetime`.
/// `min_lifetime` is also applied to the candidate cutoff: normally
/// `max_lifetime >= min_lifetime`, but taking the greater of the two preserves
/// the minimum guarantee for a malformed or server-capped policy too.
///
/// The advisory lease is only a scheduler. Each room is purged in its own
/// transaction, so a crash leaves completed rooms purged and the remaining
/// rooms for the next pass.
/// Apply the configuration gate without changing the worker's lease or SQL.
/// The test covers disabled no-op behavior explicitly.
pub async fn process_retention_pass_if_enabled(
    database: &DatabaseConnection,
    instance_name: &str,
    enabled: bool,
) -> Result<usize> {
    if !enabled {
        return Ok(0);
    }
    process_retention_pass(database, instance_name).await
}

pub async fn process_retention_pass(
    database: &DatabaseConnection,
    instance_name: &str,
) -> Result<usize> {
    process_retention_pass_at(database, instance_name, now_ms()).await
}

/// Deterministic clock seam for the retention worker's targeted tests.
async fn process_retention_pass_at(
    database: &DatabaseConnection,
    instance_name: &str,
    now: i64,
) -> Result<usize> {
    let token = lock_token();
    let txn = database.begin().await.map_err(db_err)?;
    let acquired = streams::worker_locks::try_acquire_lock(
        &txn,
        RETENTION_LOCK_NAME,
        RETENTION_LOCK_KEY,
        instance_name,
        &token,
        now_ms(),
    )
    .await
    .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    if !acquired {
        return Ok(0);
    }

    let result = async {
        let policies = rooms::get_rooms_for_retention_period_in_range(database, None, None, false)
            .await
            .map_err(db_err)?;
        let mut purged = 0usize;
        for (room_id, policy) in policies {
            let Some(max_lifetime) = policy.max_lifetime else {
                continue;
            };
            let min_lifetime = policy.min_lifetime.unwrap_or(max_lifetime);
            let cutoff_ts = now.saturating_sub(max_lifetime.max(min_lifetime));
            let txn = database.begin().await.map_err(db_err)?;
            let count = rooms::purge_expired_events_for_room(&txn, &room_id, cutoff_ts)
                .await
                .map_err(db_err)?;
            txn.commit().await.map_err(db_err)?;
            purged += count as usize;
            if count > 0 {
                tracing::info!(%room_id, count, "purged expired room events");
            }
        }
        Ok(purged)
    }
    .await;

    let txn = database.begin().await.map_err(db_err)?;
    let _ =
        streams::worker_locks::release_lock(&txn, RETENTION_LOCK_NAME, RETENTION_LOCK_KEY, &token)
            .await
            .map_err(db_err);
    txn.commit().await.map_err(db_err)?;
    result
}

/// Synapse `StatsHandler._unsafe_process`: loop window-by-window until the
/// cursor reaches the events stream frontier read *before* the delta check
/// (so deltas arriving mid-loop are seen next round rather than missed).
///
/// The `worker_locks` lease is held for the whole catch-up, not just the
/// first window: each window re-checks it (Synapse `Lock.is_still_valid`,
/// the account parter's per-user check) and renews it afterwards (the
/// appservice sender's per-item `renew_lock`), so a pass longer than
/// `LOCK_TIMEOUT_MS` is not silently stolen mid-fold. Losing the lease stops
/// the pass; what already committed stands and the holder finishes the rest.
async fn fold_until_caught_up(
    database: &DatabaseConnection,
    instance_name: &str,
    server_name: &str,
    token: &str,
) -> Result<usize> {
    let mut pos = rooms::get_earliest_token_for_stats(database, rooms::STATS_CURSOR_KEY)
        .await
        .map_err(db_err)?
        .unwrap_or(0);
    let mut folded_total = 0;
    loop {
        // Re-check the lease between windows (account/background.rs:109).
        if !streams::worker_locks::is_lock_still_valid(database, LOCK_NAME, LOCK_KEY, token)
            .await
            .map_err(db_err)?
        {
            tracing::info!(%instance_name, "room stats consumer lost its lease mid-pass");
            break;
        }
        // Synapse `get_room_max_stream_ordering`, read before checking deltas.
        let room_max_stream = events::get_current_room_stream_token(database)
            .await
            .map_err(db_err)?
            .stream;
        if pos > room_max_stream {
            // Events were purged from under us (Synapse's "stream ordering
            // appears to have gone backwards" rewind): re-fold from the
            // frontier rather than stall forever.
            tracing::warn!(
                %instance_name,
                from = pos,
                to = room_max_stream,
                "room stats cursor past the events stream; rewinding"
            );
            pos = room_max_stream;
        }
        if pos == room_max_stream {
            break;
        }

        let (max_pos, deltas) =
            state::get_all_current_state_deltas(database, pos, room_max_stream, BATCH_LIMIT)
                .await
                .map_err(db_err)?;
        let folded = fold_deltas(database, server_name, max_pos, &deltas).await?;
        folded_total += folded;
        pos = max_pos;

        // Keep the lease alive across a long catch-up
        // (appservice/background.rs:422-437).
        let txn = database.begin().await.map_err(db_err)?;
        let renewed = streams::worker_locks::renew_lock(&txn, LOCK_NAME, LOCK_KEY, token, now_ms())
            .await
            .map_err(db_err)?;
        txn.commit().await.map_err(db_err)?;
        if !renewed {
            tracing::info!(%instance_name, "room stats consumer lost its lease mid-pass");
            break;
        }
    }
    Ok(folded_total)
}

/// Synapse `StatsHandler._handle_deltas` + `StatsStore.bulk_update_stats_delta`:
/// compute per-room counter deltas and state-field updates, then write them
/// and the window's cursor position in one transaction so a crash can only
/// ever re-deliver a window, never lose one.
///
/// The whole compute+apply is one critical section: the transaction opens
/// first and takes [`rooms::lock_stats_cursor_for_update`] (RESOLVED.md
/// `linearizer-and-locks` — "a stolen lease can never commit a second critical
/// section because the section's own row lock / unique constraint / CAS still
/// holds"), and the per-room `completed_delta_stream_id` skip guard is
/// re-checked *inside* that locked transaction. Two processes folding the same
/// window therefore cannot both apply it: the loser sees the winner's
/// `completed_delta_stream_id` and skips every delta it covers. The additive
/// upsert's CAS is a second line of defence.
async fn fold_deltas(
    database: &DatabaseConnection,
    server_name: &str,
    max_pos: i64,
    deltas: &[state::StreamStateDelta],
) -> Result<usize> {
    let txn = database.begin().await.map_err(db_err)?;
    rooms::lock_stats_cursor_for_update(&txn)
        .await
        .map_err(db_err)?;
    let mut folds: HashMap<String, RoomFold> = HashMap::new();
    let mut folded = 0;
    for delta in deltas {
        // Synapse `_handle_deltas`'s `get_earliest_token_for_stats` skip: a
        // delta at or below the room's `completed_delta_stream_id` is already
        // folded in (that column is what Synapse's same-named accessor reads;
        // our `room_stats_earliest_token` row of the same name is the global
        // cursor, see [`rooms::STATS_CURSOR_KEY`]). Read here, inside the
        // locked transaction, so a concurrent folder's commit is visible.
        if let Some((_, _, _, _, _, _, _, completed)) =
            rooms::get_room_stats_current(&txn, &delta.room_id)
                .await
                .map_err(db_err)?
            && completed >= delta.stream_id
        {
            continue;
        }
        if delta.event_id.is_none() && delta.prev_event_id.is_none() {
            tracing::warn!(
                stream_id = delta.stream_id,
                room = %delta.room_id,
                "room stats delta has neither event nor prev_event; skipping"
            );
            continue;
        }

        let content = match &delta.event_id {
            // A missing current event folds as empty content (Synapse
            // `event.content or {}`), so `membership_of` defaults to leave.
            Some(event_id) => event_content(&txn, event_id).await?.unwrap_or(json!({})),
            None => json!({}),
        };
        let fold = folds.entry(delta.room_id.clone()).or_default();
        folded += 1;

        if delta.prev_event_id.is_none() {
            // New effective state at this key — Synapse counts it.
            fold.counters.current_state_events += 1;
        }

        if delta.event_type == "m.room.member" {
            let prev_membership = match &delta.prev_event_id {
                // No previous membership counts as nothing to decrement
                // (Synapse: "we do not want to reduce the leave count when a
                // new-to-the-room user joins"). Synapse `_handle_deltas`
                // (`handlers/stats.py:224-232`) also leaves it `None` when the
                // prev event row is gone: `get_event(..., allow_none=True)`
                // returning nothing must not be read as a leave.
                None => None,
                Some(prev_event_id) => event_content(&txn, prev_event_id)
                    .await?
                    .map(|prev_content| membership_of(&prev_content)),
            };
            let membership = membership_of(&content);
            if let Some(prev) = prev_membership
                && prev != membership
            {
                decrement_member_counter(&mut fold.counters, prev);
            }
            if prev_membership != Some(membership) {
                increment_member_counter(&mut fold.counters, membership);
            }

            // Synapse `is_mine_id(state_key)`: local users count towards
            // `local_users_in_room` on joinedness transitions only.
            if is_mine_id(&delta.state_key, server_name) {
                let was_joined = prev_membership == Some("join");
                let is_joined = membership == "join";
                if was_joined != is_joined {
                    fold.counters.local_users_in_room += if is_joined { 1 } else { -1 };
                }
            }
        } else {
            state_field_update(&delta.event_type, &content, &mut fold.fields);
        }
    }

    // Synapse `bulk_update_stats_delta`: every room seen gets its counters and
    // `completed_delta_stream_id` written; the incremental position moves in
    // the same transaction.
    let mut entries = Vec::with_capacity(folds.len());
    for (room_id, fold) in &folds {
        if !fold.fields.is_empty() {
            rooms::update_room_state(&txn, room_id, &fold.fields)
                .await
                .map_err(db_err)?;
        }
        entries.push(rooms::StatsDeltaEntry {
            room_id: room_id.clone(),
            delta: fold.counters,
            completed_delta_stream_id: max_pos,
        });
    }
    if !entries.is_empty() {
        rooms::bulk_update_stats_delta(&txn, &entries)
            .await
            .map_err(db_err)?;
    }
    rooms::set_earliest_token_for_stats(&txn, rooms::STATS_CURSOR_KEY, max_pos)
        .await
        .map_err(db_err)?;
    txn.commit().await.map_err(db_err)?;
    Ok(folded)
}

/// One room's fold: relative counter changes plus the `room_stats_state`
/// columns this window overwrites (Synapse's `room_to_stats_deltas` Counter +
/// `room_to_state_updates` dict).
struct RoomFold {
    counters: StatsDelta,
    fields: HashMap<String, Value>,
}

impl Default for RoomFold {
    fn default() -> Self {
        Self {
            counters: StatsDelta {
                current_state_events: 0,
                joined_members: 0,
                invited_members: 0,
                left_members: 0,
                banned_members: 0,
                knocked_members: 0,
                local_users_in_room: 0,
            },
            fields: HashMap::new(),
        }
    }
}

/// Synapse `_handle_deltas`'s state-field branch: the named column is set on
/// every matching event, and a missing content key overwrites with NULL
/// through [`rooms::update_room_state`] (Synapse `update_room_state` nulls
/// invalid values; a key this function does not touch keeps its previous
/// value).
fn state_field_update(
    event_type: &str,
    event_content: &Value,
    fields: &mut HashMap<String, Value>,
) {
    // Synapse reads the content key verbatim: `content.get(name)`, so a
    // missing key is JSON null and lands as NULL in the column.
    let field = |name: &str| event_content.get(name).cloned().unwrap_or(Value::Null);
    match event_type {
        "m.room.create" => {
            // `EventContentFields.FEDERATE` defaults to true and must be the
            // literal `true` to be federatable (Synapse `is True`).
            let federatable = event_content
                .get("m.federate")
                .cloned()
                .unwrap_or(Value::Bool(true))
                == Value::Bool(true);
            fields.insert("is_federatable".to_owned(), Value::Bool(federatable));
            // `room_type` is written only when it is a string (Synapse
            // `isinstance(room_type, str)`), so a malformed value keeps the
            // previous one rather than nulling it.
            if let Some(room_type) = event_content.get("room_type").and_then(Value::as_str) {
                fields.insert("room_type".to_owned(), json!(room_type));
            }
        }
        "m.room.join_rules" => {
            fields.insert("join_rules".to_owned(), field("join_rule"));
        }
        "m.room.history_visibility" => {
            fields.insert("history_visibility".to_owned(), field("history_visibility"));
        }
        "m.room.encryption" => {
            fields.insert("encryption".to_owned(), field("algorithm"));
        }
        "m.room.name" => {
            fields.insert("name".to_owned(), field("name"));
        }
        "m.room.topic" => {
            // Synapse `handlers/stats.py:306` stores the plain-text extraction
            // (`str | None`) in `room_stats_state.topic`; a `None` is a NULL
            // column through [`rooms::update_room_state`].
            fields.insert(
                "topic".to_owned(),
                events::plain_text_topic(event_content)
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
        }
        "m.room.avatar" => {
            fields.insert("avatar".to_owned(), field("url"));
        }
        "m.room.canonical_alias" => {
            fields.insert("canonical_alias".to_owned(), field("alias"));
        }
        "m.room.guest_access" => {
            fields.insert("guest_access".to_owned(), field("guest_access"));
        }
        _ => {}
    }
}

/// Synapse `_handle_deltas`'s membership lookup: `content.membership`,
/// defaulting to `leave` (so a member event without the key counts as leave).
fn membership_of(event_content: &Value) -> &'static str {
    match event_content.get("membership").and_then(Value::as_str) {
        Some("join") => "join",
        Some("invite") => "invite",
        Some("ban") => "ban",
        Some("knock") => "knock",
        _ => "leave",
    }
}

fn decrement_member_counter(counters: &mut StatsDelta, prev: &str) {
    match prev {
        "join" => counters.joined_members -= 1,
        "invite" => counters.invited_members -= 1,
        "leave" => counters.left_members -= 1,
        "ban" => counters.banned_members -= 1,
        "knock" => counters.knocked_members -= 1,
        other => {
            tracing::warn!(prev = other, "unknown prev_membership in stats delta");
        }
    }
}

fn increment_member_counter(counters: &mut StatsDelta, membership: &str) {
    match membership {
        "join" => counters.joined_members += 1,
        "invite" => counters.invited_members += 1,
        "leave" => counters.left_members += 1,
        "ban" => counters.banned_members += 1,
        "knock" => counters.knocked_members += 1,
        other => {
            tracing::warn!(membership = other, "unknown membership in stats delta");
        }
    }
}

/// The stored event's `content` object (Synapse `get_event(..., allow_none=True)`).
/// `None` when the event row is gone — Synapse's `_handle_deltas` distinguishes
/// a missing event from one whose content lacks `membership`.
async fn event_content(db: &impl ConnectionTrait, event_id: &str) -> Result<Option<Value>> {
    let Some(body) = events::get_event_json(db, event_id).await.map_err(db_err)? else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("event_json {event_id}: {error}")))?;
    Ok(Some(value.get("content").cloned().unwrap_or(Value::Null)))
}

/// Synapse `is_mine_id`: does this user id belong to this homeserver?
fn is_mine_id(user_id: &str, server_name: &str) -> bool {
    match ruma::UserId::parse(user_id) {
        Ok(parsed) => parsed.server_name().as_str() == server_name,
        Err(_) => false,
    }
}

/// The instance name the advisory lease is taken under. Stable across
/// restarts of one process so a restarted consumer can reclaim its own lease
/// immediately (Synapse's worker name); overridable per deployment.
fn instance_name() -> String {
    std::env::var("SHITPOST_INSTANCE_NAME").unwrap_or_else(|_| "rooms".to_owned())
}

/// A fresh lease token: 8 random bytes as hex (`getrandom`, same as the
/// account parter).
fn lock_token() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return format!("t{}", now_ms());
    }
    let mut token = String::with_capacity(16);
    for byte in bytes {
        token.push_str(&format!("{byte:02x}"));
    }
    token
}

fn db_err(error: impl std::fmt::Display) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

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

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for statement in split_sql(include_str!(
            "../../../shitpost-data/src/migrations/0400_rooms.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        for statement in split_sql(include_str!(
            "../../../shitpost-data/src/migrations/0500_events.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        for statement in split_sql(include_str!(
            "../../../shitpost-data/src/migrations/0600_state.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        for file in [
            include_str!("../../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../../shitpost-data/src/migrations/1900_membership_projection.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    /// One persisted event the consumer will read: `events` + `event_json`.
    async fn seed_event(
        db: &DatabaseConnection,
        event_id: &str,
        room_id: &str,
        event_type: &str,
        state_key: &str,
        content: Value,
        stream: i64,
    ) {
        seed_event_at(
            db,
            event_id,
            room_id,
            event_type,
            Some(state_key),
            content,
            0,
            stream,
        )
        .await;
    }

    /// Event fixture with the nullable state key and wall-clock timestamp that
    /// retention uses. Non-state events omit `state_key` in both stored forms.
    #[allow(clippy::too_many_arguments)]
    async fn seed_event_at(
        db: &DatabaseConnection,
        event_id: &str,
        room_id: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        origin_server_ts: i64,
        stream: i64,
    ) {
        let state_key_sql = state_key
            .map(|key| format!("'{key}'"))
            .unwrap_or_else(|| "NULL".to_owned());
        db.execute_unprepared(&format!(
            "INSERT INTO events (event_id, type, state_key, room_id, topological_ordering, \
             stream_ordering, origin_server_ts, sender, depth) \
             VALUES ('{event_id}', '{event_type}', {state_key_sql}, '{room_id}', {stream}, \
             {stream}, {origin_server_ts}, '@alice:example.org', {stream})"
        ))
        .await
        .expect("events row");
        let mut json = serde_json::Map::new();
        json.insert("event_id".to_owned(), json!(event_id));
        json.insert("room_id".to_owned(), json!(room_id));
        json.insert("sender".to_owned(), json!("@alice:example.org"));
        json.insert("type".to_owned(), json!(event_type));
        if let Some(state_key) = state_key {
            json.insert("state_key".to_owned(), json!(state_key));
        }
        json.insert("origin_server_ts".to_owned(), json!(origin_server_ts));
        json.insert("content".to_owned(), content);
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('{event_id}', '{room_id}', '{{}}', '{}')",
            Value::Object(json).to_string().replace('\'', "''")
        ))
        .await
        .expect("event_json row");
    }

    async fn seed_delta(
        db: &DatabaseConnection,
        stream: i64,
        room_id: &str,
        event_type: &str,
        state_key: &str,
        event_id: Option<&str>,
        prev_event_id: Option<&str>,
    ) {
        let quoted = |value: Option<&str>| match value {
            Some(id) => format!("'{id}'"),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO current_state_delta_stream (stream_id, room_id, type, state_key, \
             event_id, prev_event_id) VALUES ({stream}, '{room_id}', '{event_type}', \
             '{state_key}', {}, {})",
            quoted(event_id),
            quoted(prev_event_id)
        ))
        .await
        .expect("delta row");
    }

    async fn row_exists(db: &DatabaseConnection, table: &str, event_id: &str) -> bool {
        db.query_one_raw(shitpost_data::repo::sql_stmt(
            db.get_database_backend(),
            format!("SELECT event_id FROM {table} WHERE event_id = ?"),
            [shitpost_data::sea_orm::Value::from(event_id)],
        ))
        .await
        .expect("event row lookup")
        .is_some()
    }

    async fn set_live_retention(
        db: &DatabaseConnection,
        room_id: &str,
        event_id: &str,
        min_lifetime: Option<i64>,
        max_lifetime: Option<i64>,
    ) {
        rooms::upsert_room_retention(db, room_id, event_id, min_lifetime, max_lifetime)
            .await
            .expect("retention row");
        db.execute_unprepared(&format!(
            "INSERT INTO current_state_events (event_id, room_id, type, state_key) \
             VALUES ('{event_id}', '{room_id}', 'm.room.retention', '')"
        ))
        .await
        .expect("live retention state");
    }

    async fn stats_current(
        db: &DatabaseConnection,
        room_id: &str,
    ) -> Option<(i32, i32, i32, i32, i32, Option<i32>, i32, i64)> {
        rooms::get_room_stats_current(db, room_id).await.unwrap()
    }

    async fn stats_state_name(db: &DatabaseConnection, room_id: &str) -> Option<String> {
        let row = db
            .query_one_raw(
                shitpost_data::sea_orm::Statement::from_string(
                    db.get_database_backend(),
                    format!("SELECT name, topic, join_rules FROM room_stats_state WHERE room_id = '{room_id}'"),
                ),
            )
            .await
            .unwrap();
        row.map(|row| {
            let name: Option<String> = row.try_get("", "name").unwrap();
            name.unwrap_or_default()
        })
    }

    async fn stats_state_topic(db: &DatabaseConnection, room_id: &str) -> Option<String> {
        let row = db
            .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                format!("SELECT topic FROM room_stats_state WHERE room_id = '{room_id}'"),
            ))
            .await
            .unwrap();
        row.and_then(|row| row.try_get::<Option<String>>("", "topic").unwrap())
    }

    async fn stats_state_join_rules(db: &DatabaseConnection, room_id: &str) -> Option<String> {
        let row = db
            .query_one_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                format!("SELECT join_rules FROM room_stats_state WHERE room_id = '{room_id}'"),
            ))
            .await
            .unwrap();
        row.map(|row| row.try_get("", "join_rules").unwrap())
    }

    /// MSC1763 purge is physical deletion, not just client visibility: an
    /// expired non-state event and its JSON disappear, while unexpired events,
    /// state events and the DAG's forward tip survive. A second pass is a
    /// no-op, so the worker can safely retry after a crash.
    #[tokio::test]
    async fn retention_disabled_is_a_noop() {
        let db = test_db().await;
        let room_id = "!retention-off:example.org";
        let now = 1_000_000_000i64;
        set_live_retention(&db, room_id, "$ret", Some(1_000), Some(5_000)).await;
        seed_event_at(
            &db,
            "$expired",
            room_id,
            "m.room.message",
            None,
            json!({"body": "x"}),
            now - 6_000,
            1,
        )
        .await;
        let purged = process_retention_pass_if_enabled(&db, "test-retention", false)
            .await
            .expect("disabled retention pass");
        assert_eq!(purged, 0);
        assert!(row_exists(&db, "events", "$expired").await);
    }

    #[tokio::test]
    async fn retention_purges_expired_events_and_preserves_live_dag_rows() {
        let db = test_db().await;
        let room_id = "!retention:example.org";
        let now = 1_000_000_000i64;
        set_live_retention(&db, room_id, "$ret", Some(1_000), Some(5_000)).await;

        for (event_id, state_key, timestamp, stream) in [
            ("$expired", None, now - 6_000, 1),
            ("$unexpired", None, now - 1_000, 2),
            ("$old-state", Some(""), now - 20_000, 3),
            ("$expired-tip", None, now - 20_000, 4),
        ] {
            seed_event_at(
                &db,
                event_id,
                room_id,
                if state_key.is_some() {
                    "m.room.topic"
                } else {
                    "m.room.message"
                },
                state_key,
                json!({"body": "x"}),
                timestamp,
                stream,
            )
            .await;
        }
        db.execute_unprepared(&format!(
            "INSERT INTO event_forward_extremities (event_id, room_id) \
             VALUES ('$expired-tip', '{room_id}')"
        ))
        .await
        .expect("forward tip");
        db.execute_unprepared(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
             VALUES ('$expired', '$unexpired', 'm.thread')",
        )
        .await
        .expect("relation to purge");

        let purged = process_retention_pass_at(&db, "test-retention", now)
            .await
            .expect("retention pass");
        assert_eq!(purged, 1);
        assert!(!row_exists(&db, "events", "$expired").await);
        assert!(!row_exists(&db, "event_json", "$expired").await);
        assert!(!row_exists(&db, "event_relations", "$expired").await);
        for event_id in ["$unexpired", "$old-state", "$expired-tip"] {
            assert!(row_exists(&db, "events", event_id).await, "{event_id}");
            assert!(row_exists(&db, "event_json", event_id).await, "{event_id}");
        }
        assert_eq!(
            process_retention_pass_at(&db, "test-retention", now)
                .await
                .expect("idempotent retry"),
            0
        );
    }

    /// The minimum lifetime is a lower bound on purge age even if a stored or
    /// capped policy has `max_lifetime < min_lifetime`. A min-only policy does
    /// not by itself require any event to be deleted.
    #[tokio::test]
    async fn retention_respects_min_lifetime_when_choosing_candidates() {
        let db = test_db().await;
        let room_id = "!minimum:example.org";
        let now = 1_000_000_000i64;
        set_live_retention(&db, room_id, "$ret-min", Some(10_000), Some(5_000)).await;
        for (event_id, timestamp, stream) in [
            ("$protected", now - 7_000, 1),
            ("$past-minimum", now - 11_000, 2),
            ("$latest", now, 3),
        ] {
            seed_event_at(
                &db,
                event_id,
                room_id,
                "m.room.message",
                None,
                json!({"body": "x"}),
                timestamp,
                stream,
            )
            .await;
        }

        let min_only_room = "!min-only:example.org";
        set_live_retention(&db, min_only_room, "$ret-only", Some(1_000), None).await;
        for (event_id, stream) in [("$ancient", 4), ("$min-only-latest", 5)] {
            seed_event_at(
                &db,
                event_id,
                min_only_room,
                "m.room.message",
                None,
                json!({"body": "x"}),
                0,
                stream,
            )
            .await;
        }

        let purged = process_retention_pass_at(&db, "test-retention", now)
            .await
            .expect("retention pass");
        assert_eq!(purged, 1);
        assert!(row_exists(&db, "events", "$protected").await);
        assert!(!row_exists(&db, "events", "$past-minimum").await);
        assert!(row_exists(&db, "events", "$latest").await);
        assert!(row_exists(&db, "events", "$ancient").await);
    }

    /// The consumer folds `current_state_delta_stream` into `room_stats_*`
    /// and advances the durable cursor; a second pass is a no-op.
    #[tokio::test]
    async fn stats_consumer_folds_deltas_and_advances_cursor() {
        let db = test_db().await;

        seed_event(
            &db,
            "$create",
            "!room:example.org",
            "m.room.create",
            "",
            json!({"creator": "@alice:example.org", "room_version": "11"}),
            1,
        )
        .await;
        seed_event(
            &db,
            "$join",
            "!room:example.org",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
            2,
        )
        .await;
        seed_event(
            &db,
            "$name",
            "!room:example.org",
            "m.room.name",
            "",
            json!({"name": "Banana"}),
            3,
        )
        .await;
        seed_event(
            &db,
            "$invite",
            "!room:example.org",
            "m.room.member",
            "@bob:example.org",
            json!({"membership": "invite"}),
            4,
        )
        .await;
        seed_event(
            &db,
            "$joinrules",
            "!room:example.org",
            "m.room.join_rules",
            "",
            json!({"join_rule": "public"}),
            5,
        )
        .await;

        seed_delta(
            &db,
            1,
            "!room:example.org",
            "m.room.create",
            "",
            Some("$create"),
            None,
        )
        .await;
        seed_delta(
            &db,
            2,
            "!room:example.org",
            "m.room.member",
            "@alice:example.org",
            Some("$join"),
            None,
        )
        .await;
        seed_delta(
            &db,
            3,
            "!room:example.org",
            "m.room.name",
            "",
            Some("$name"),
            None,
        )
        .await;
        seed_delta(
            &db,
            4,
            "!room:example.org",
            "m.room.member",
            "@bob:example.org",
            Some("$invite"),
            None,
        )
        .await;
        seed_delta(
            &db,
            5,
            "!room:example.org",
            "m.room.join_rules",
            "",
            Some("$joinrules"),
            None,
        )
        .await;

        let folded = process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("pass");
        assert_eq!(folded, 5);

        let stats = stats_current(&db, "!room:example.org")
            .await
            .expect("stats row");
        assert_eq!(stats.0, 5); // current_state_events
        assert_eq!(stats.1, 1); // joined_members
        assert_eq!(stats.2, 1); // invited_members
        assert_eq!(stats.6, 1); // local_users_in_room
        assert_eq!(stats.7, 5); // completed_delta_stream_id

        assert_eq!(
            stats_state_name(&db, "!room:example.org").await.as_deref(),
            Some("Banana")
        );
        assert_eq!(
            stats_state_join_rules(&db, "!room:example.org")
                .await
                .as_deref(),
            Some("public")
        );
        assert_eq!(
            rooms::get_earliest_token_for_stats(&db, rooms::STATS_CURSOR_KEY)
                .await
                .unwrap(),
            Some(5)
        );

        // A second pass sees the same deltas (the events frontier is 5) but
        // the per-room `completed_delta_stream_id` guard drops them: no
        // double-counting.
        let folded = process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("second pass");
        assert_eq!(folded, 0);
        let stats = stats_current(&db, "!room:example.org")
            .await
            .expect("stats row");
        assert_eq!(stats.1, 1);
        assert_eq!(stats.0, 5);
    }

    /// Membership transitions move exactly one counter each way (Synapse
    /// `_handle_deltas`'s prev/new membership pairs).
    #[tokio::test]
    async fn membership_transitions_move_counters() {
        let db = test_db().await;

        seed_event(
            &db,
            "$join",
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
            1,
        )
        .await;
        seed_event(
            &db,
            "$leave",
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "leave"}),
            2,
        )
        .await;

        seed_delta(
            &db,
            1,
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            Some("$join"),
            None,
        )
        .await;
        seed_delta(
            &db,
            2,
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            Some("$leave"),
            Some("$join"),
        )
        .await;

        process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("pass");

        let stats = stats_current(&db, "!r:example.org")
            .await
            .expect("stats row");
        assert_eq!(stats.0, 1); // one effective state key: the leave replaced the join
        assert_eq!(stats.1, 0); // joined up then down
        assert_eq!(stats.3, 1); // left
        assert_eq!(stats.6, 0); // local joinedness cancelled out
    }

    /// `m.room.topic`'s plain-text form: `m.topic.m.text` wins over `topic`.
    #[tokio::test]
    async fn topic_prefers_plain_text_m_topic() {
        let db = test_db().await;
        seed_event(
            &db,
            "$topic",
            "!r:example.org",
            "m.room.topic",
            "",
            json!({
                "topic": "fallback",
                "m.topic": { "m.text": [
                    { "body": "html-ish", "mimetype": "text/html" },
                    { "body": "plain body", "mimetype": "text/plain" }
                ] }
            }),
            1,
        )
        .await;
        seed_delta(
            &db,
            1,
            "!r:example.org",
            "m.room.topic",
            "",
            Some("$topic"),
            None,
        )
        .await;

        process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("pass");
        assert_eq!(
            stats_state_topic(&db, "!r:example.org").await.as_deref(),
            Some("plain body")
        );
    }

    /// Regression: the wire key is `m.text` (dot) — `ruma-events`
    /// `room/topic.rs` `#[serde(rename = "m.text")]` and Synapse
    /// `util/events.py:56` `Field(None, alias="m.text")`. Seeding the real
    /// key must beat the plain `topic` fallback
    /// (`util/events.py:128-130,134`).
    #[tokio::test]
    async fn topic_m_dot_text_beats_topic_fallback() {
        let db = test_db().await;
        seed_event(
            &db,
            "$topic",
            "!r:example.org",
            "m.room.topic",
            "",
            json!({
                "topic": "The fallback",
                "m.topic": { "m.text": [ { "body": "The real topic" } ] }
            }),
            1,
        )
        .await;
        seed_delta(
            &db,
            1,
            "!r:example.org",
            "m.room.topic",
            "",
            Some("$topic"),
            None,
        )
        .await;

        process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("pass");
        assert_eq!(
            stats_state_topic(&db, "!r:example.org").await.as_deref(),
            Some("The real topic")
        );
    }

    /// Synapse's `TopicContent.topic` is a required `StrictStr`
    /// (`util/events.py:85`): no string `topic` key means the whole model
    /// fails validation and the stored topic is NULL, `m.topic` notwithstanding.
    #[tokio::test]
    async fn topic_without_a_topic_key_is_null() {
        let db = test_db().await;
        seed_event(
            &db,
            "$topic",
            "!r:example.org",
            "m.room.topic",
            "",
            json!({
                "m.topic": { "m.text": [
                    { "body": "plain body", "mimetype": "text/plain" }
                ] }
            }),
            1,
        )
        .await;
        seed_delta(
            &db,
            1,
            "!r:example.org",
            "m.room.topic",
            "",
            Some("$topic"),
            None,
        )
        .await;

        process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("pass");
        assert_eq!(stats_state_topic(&db, "!r:example.org").await, None);
    }

    /// A representation whose `mimetype` is not a string is dropped whole
    /// (`ignore_invalid_representations`), so the fold falls back to `topic`
    /// instead of reading the body as mimetype-less.
    #[tokio::test]
    async fn topic_drops_representation_with_non_string_mimetype() {
        let db = test_db().await;
        seed_event(
            &db,
            "$topic",
            "!r:example.org",
            "m.room.topic",
            "",
            json!({
                "topic": "t",
                "m.topic": { "m.text": [ { "body": "x", "mimetype": 5 } ] }
            }),
            1,
        )
        .await;
        seed_delta(
            &db,
            1,
            "!r:example.org",
            "m.room.topic",
            "",
            Some("$topic"),
            None,
        )
        .await;

        process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("pass");
        assert_eq!(
            stats_state_topic(&db, "!r:example.org").await.as_deref(),
            Some("t")
        );
    }

    /// The fold is additive and non-idempotent, so a duplicate or stale
    /// window must not apply twice: `completed_delta_stream_id` is the CAS
    /// guard on the upsert (RESOLVED.md `linearizer-and-locks` — "a stolen
    /// lease can never commit a second critical section because the section's
    /// own row lock / unique constraint / CAS still holds").
    #[tokio::test]
    async fn duplicate_window_upsert_does_not_double_count() {
        let db = test_db().await;
        let once = rooms::StatsDeltaEntry {
            room_id: "!r:example.org".to_owned(),
            delta: StatsDelta {
                current_state_events: 1,
                joined_members: 1,
                invited_members: 0,
                left_members: 0,
                banned_members: 0,
                knocked_members: 0,
                local_users_in_room: 1,
            },
            completed_delta_stream_id: 10,
        };
        rooms::bulk_update_stats_delta(&db, std::slice::from_ref(&once))
            .await
            .expect("first window");
        // The same window re-delivered — a second folder that raced past the
        // lease and computed the same +N before either wrote.
        rooms::bulk_update_stats_delta(&db, &[once])
            .await
            .expect("duplicate window");

        let stats = stats_current(&db, "!r:example.org")
            .await
            .expect("stats row");
        assert_eq!(stats.0, 1, "current_state_events double-counted");
        assert_eq!(stats.1, 1, "joined_members double-counted");
        assert_eq!(stats.6, 1, "local_users_in_room double-counted");
        assert_eq!(stats.7, 10);
    }

    /// A membership delta whose `prev_event_id` points at a purged/never
    /// persisted event must not treat the missing event as a leave
    /// (Synapse `handlers/stats.py:224-232`: `get_event(allow_none=True)`
    /// leaving `prev_membership` None decrements nothing).
    #[tokio::test]
    async fn missing_prev_event_decrements_nothing() {
        let db = test_db().await;
        seed_event(
            &db,
            "$join",
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
            1,
        )
        .await;
        seed_delta(
            &db,
            1,
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            Some("$join"),
            Some("$purged"),
        )
        .await;

        process_pass(&db, "test-rooms", "example.org")
            .await
            .expect("pass");

        let stats = stats_current(&db, "!r:example.org")
            .await
            .expect("stats row");
        assert_eq!(stats.1, 1, "joined_members");
        assert_eq!(
            stats.3, 0,
            "left_members decremented for a missing prev event"
        );
    }

    /// A window that does not advance `completed_delta_stream_id` contributes
    /// nothing, even with different counters: the second folder's stale
    /// window is strictly behind the first's and must not touch the row.
    #[tokio::test]
    async fn stale_window_upsert_is_refused() {
        let db = test_db().await;
        rooms::bulk_update_stats_delta(
            &db,
            &[rooms::StatsDeltaEntry {
                room_id: "!r:example.org".to_owned(),
                delta: StatsDelta {
                    current_state_events: 1,
                    joined_members: 1,
                    invited_members: 0,
                    left_members: 0,
                    banned_members: 0,
                    knocked_members: 0,
                    local_users_in_room: 1,
                },
                completed_delta_stream_id: 20,
            }],
        )
        .await
        .expect("fresh window");
        // Stale window (101-150) after the room already folded through 200:
        // its deltas are counted already, so the whole entry is refused.
        rooms::bulk_update_stats_delta(
            &db,
            &[rooms::StatsDeltaEntry {
                room_id: "!r:example.org".to_owned(),
                delta: StatsDelta {
                    current_state_events: 1,
                    joined_members: 1,
                    invited_members: 0,
                    left_members: 0,
                    banned_members: 0,
                    knocked_members: 0,
                    local_users_in_room: 1,
                },
                completed_delta_stream_id: 15,
            }],
        )
        .await
        .expect("stale window");

        let stats = stats_current(&db, "!r:example.org")
            .await
            .expect("stats row");
        assert_eq!(stats.1, 1, "stale window double-counted joined_members");
        assert_eq!(
            stats.7, 20,
            "stale window rewound completed_delta_stream_id"
        );
    }

    /// Losing the lease stops the pass mid-way (the account parter's per-user
    /// `is_lock_still_valid`, appservice's per-item renew): a stolen token
    /// must not keep folding. This is the failure mode of two same-named
    /// `rooms` processes — `try_acquire_lock` lets the second steal
    /// (Synapse `lock.py` steals when `instance_name` matches), so the first
    /// must notice and stand down.
    #[tokio::test]
    async fn stolen_lease_stops_the_fold() {
        let db = test_db().await;
        seed_event(
            &db,
            "$join",
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
            1,
        )
        .await;
        seed_delta(
            &db,
            1,
            "!r:example.org",
            "m.room.member",
            "@alice:example.org",
            Some("$join"),
            None,
        )
        .await;

        // Process A takes the lease.
        let txn = db.begin().await.expect("txn");
        assert!(
            streams::worker_locks::try_acquire_lock(
                &txn,
                LOCK_NAME,
                LOCK_KEY,
                "test-rooms",
                "token-a",
                now_ms(),
            )
            .await
            .expect("acquire a")
        );
        txn.commit().await.expect("commit a");

        // Process B (same default instance name) steals it.
        let txn = db.begin().await.expect("txn");
        assert!(
            streams::worker_locks::try_acquire_lock(
                &txn,
                LOCK_NAME,
                LOCK_KEY,
                "test-rooms",
                "token-b",
                now_ms(),
            )
            .await
            .expect("acquire b")
        );
        txn.commit().await.expect("commit b");

        // A's fold must notice the stolen lease before folding anything.
        let folded = fold_until_caught_up(&db, "test-rooms", "example.org", "token-a")
            .await
            .expect("pass");
        assert_eq!(folded, 0, "folded a window without holding the lease");
        assert!(
            stats_current(&db, "!r:example.org").await.is_none(),
            "stats rows written without holding the lease"
        );
    }
}
