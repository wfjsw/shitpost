//! Visibility and filter gate.
//!
//! Synapse: `visibility.py` + `handlers/filtering.py`, the
//! `filter_events_for_client` / `filter_and_transform_events_for_client` cut.
//! Used by sync, room-events (context/messages/threads/initialSync), search,
//! and the push bulk evaluator. Outliers, rejected events and soft-failed
//! events are stored in `events`; callers select them out with the `outlier`,
//! `rejection_reason IS NULL` and `soft_failed` predicates, and this gate
//! only sees the rows they pass in.
//!
//! The gate is per-event and pure over the events handed in: it reads the
//! state *at each event* (history visibility and the requester's membership)
//! from SQL, never the room's current state. Synapse
//! `_check_client_allowed_to_see_event` + `_check_membership` +
//! `_check_history_visibility` (visibility.py:371-666) are ported verbatim,
//! including the boundary rule that keeps a history-visibility change event
//! itself visible under the least restrictive of the old and new values.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use shitpost_core::Result;
use shitpost_core::types::{StateFilter, StoredEvent};

use crate::Ctx;
/// Synapse `MEMBERSHIP_PRIORITY` (visibility.py:60-72): most-joined first.
const MEMBERSHIP_PRIORITY: [&str; 5] = ["join", "invite", "knock", "leave", "ban"];

/// Synapse `VISIBILITY_PRIORITY` (visibility.py): least restrictive first.
const VISIBILITY_PRIORITY: [&str; 4] = ["world_readable", "shared", "invited", "joined"];

/// Alias of [`filter_and_transform_events_for_client`] under the shorter
/// name the room-events cut uses.
pub async fn filter_events_for_client(
    ctx: &Ctx,
    user_id: &str,
    events: Vec<StoredEvent>,
    is_peeking: bool,
    always_include_ids: &HashSet<String>,
) -> Result<Vec<StoredEvent>> {
    filter_and_transform_events_for_client(ctx, user_id, events, is_peeking, always_include_ids)
        .await
}

/// Drop the events `user_id` may not see, and apply the client-visible
/// "don't send to this client" filter (ignored senders, dummy, aliases).
///
/// Synapse `filter_and_transform_events_for_client` (visibility.py:77-242).
/// `is_peeking` is true when the requester is not currently a member of the
/// room and has not been a member since these events. `always_include_ids`
/// forces an event through the membership gate (Synapse uses it for the
/// requested event of /context).
pub async fn filter_and_transform_events_for_client(
    ctx: &Ctx,
    user_id: &str,
    events: Vec<StoredEvent>,
    is_peeking: bool,
    always_include_ids: &HashSet<String>,
) -> Result<Vec<StoredEvent>> {
    if events.is_empty() {
        return Ok(events);
    }

    // Ignored users (Synapse `storage.main.ignored_users`).
    let ignored: HashSet<String> =
        shitpost_data::repo::relations::get_ignored_users(&ctx.database, user_id)
            .await
            .map_err(db)?
            .into_iter()
            .collect();

    // Synapse reads the live room policy once per room in the batch
    // (`retention_policies` in `filter_events_for_client`).
    let mut retention: HashMap<String, Option<i64>> = HashMap::new();
    let now = now_ms();
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        let json = match crate::message::wire_stored(&event, &Default::default()) {
            Ok(json) => json,
            // A malformed stored event cannot be shown to a client.
            Err(_) => continue,
        };
        let event_type = json.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let sender = json.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        let is_state = json.get("state_key").is_some();

        // Synapse `_check_filter_send_to_client` (visibility.py:577-614).
        if event_type == "m.dummy" {
            continue;
        }
        if !is_state && ignored.contains(sender) {
            continue;
        }
        if event_type == "m.room.aliases" {
            continue;
        }
        // Synapse `_check_filter_send_to_client` (visibility.py:631-641):
        // retention applies only to non-state events, compares the wall clock
        // against the live max_lifetime, and runs before always_include.
        if !is_state {
            let room_id = event.event.room_id();
            let max_lifetime = match retention.get(room_id.as_str()) {
                Some(max) => *max,
                None => {
                    let max = shitpost_data::repo::rooms::get_retention_policy_for_room(
                        &ctx.database,
                        room_id.as_str(),
                    )
                    .await
                    .map_err(db)?
                    .max_lifetime;
                    retention.insert(room_id.as_str().to_owned(), max);
                    max
                }
            };
            if let Some(max_lifetime) = max_lifetime
                && crate::event_auth::millis_as_i64(event.event.origin_server_ts())
                    < now.saturating_sub(max_lifetime)
            {
                continue;
            }
        }

        if always_include_ids.contains(event.event.event_id().as_str()) {
            out.push(event);
            continue;
        }
        if allowed_to_see_event(ctx, user_id, &event, &json, is_peeking, &ignored).await? {
            out.push(event);
        }
    }
    Ok(out)
}

/// Synapse `_check_client_allowed_to_see_event` (visibility.py:371-481).
async fn allowed_to_see_event(
    ctx: &Ctx,
    user_id: &str,
    event: &StoredEvent,
    json: &serde_json::Value,
    is_peeking: bool,
    _ignored: &HashSet<String>,
) -> Result<bool> {
    let state = state_at_event(ctx, event).await?;
    let visibility = effective_visibility(json, &state);
    let event_type = json.get("type").and_then(|v| v.as_str()).unwrap_or("");

    // Lax history visibility short-circuits the membership check (Synapse
    // `_check_history_visibility`), with the boundary rule for the
    // history-visibility event itself.
    if check_history_visibility(ctx, event, event_type, &visibility, is_peeking).await? {
        return Ok(true);
    }
    check_membership(ctx, user_id, event, json, event_type, &visibility, &state).await
}

/// Synapse `get_effective_room_visibility_from_state` (visibility.py:653-666):
/// the history visibility in force *at* the event, defaulting to `shared`.
fn effective_visibility(
    event_json: &serde_json::Value,
    state: &[(String, String, serde_json::Value)],
) -> String {
    for (event_type, state_key, content) in state {
        if event_type == "m.room.history_visibility" && state_key.is_empty() {
            let visibility = content
                .get("history_visibility")
                .and_then(|v| v.as_str())
                .unwrap_or("shared");
            return if VISIBILITY_PRIORITY.contains(&visibility) {
                visibility.to_owned()
            } else {
                "shared".to_owned()
            };
        }
    }
    // A history-visibility event with no state yet (or the hv event's own
    // state map) falls back to the event's own content when it is one.
    if event_json.get("type").and_then(|v| v.as_str()) == Some("m.room.history_visibility") {
        let visibility = event_json
            .get("content")
            .and_then(|c| c.get("history_visibility"))
            .and_then(|v| v.as_str())
            .unwrap_or("shared");
        return if VISIBILITY_PRIORITY.contains(&visibility) {
            visibility.to_owned()
        } else {
            "shared".to_owned()
        };
    }
    "shared".to_owned()
}

/// Synapse `_check_history_visibility` (visibility.py:622-650).
async fn check_history_visibility(
    ctx: &Ctx,
    event: &StoredEvent,
    event_type: &str,
    visibility: &str,
    is_peeking: bool,
) -> Result<bool> {
    let mut visibility = visibility.to_owned();
    if event_type == "m.room.history_visibility" {
        // Boundary rule: the change event itself is visible under the least
        // restrictive of the old and new values.
        let prev_visibility = prev_content_field(ctx, event, "history_visibility")
            .await?
            .unwrap_or_else(|| "shared".to_owned());
        let new_priority = VISIBILITY_PRIORITY
            .iter()
            .position(|v| *v == visibility)
            .unwrap_or(1);
        let old_priority = VISIBILITY_PRIORITY
            .iter()
            .position(|v| *v == prev_visibility)
            .unwrap_or(1);
        if old_priority < new_priority {
            visibility = prev_visibility;
        }
    }
    Ok((visibility == "shared" && !is_peeking) || visibility == "world_readable")
}

/// Synapse `_check_membership` (visibility.py:497-569).
async fn check_membership(
    ctx: &Ctx,
    user_id: &str,
    event: &StoredEvent,
    json: &serde_json::Value,
    event_type: &str,
    visibility: &str,
    state: &[(String, String, serde_json::Value)],
) -> Result<bool> {
    let state_key = json.get("state_key").and_then(|v| v.as_str()).unwrap_or("");
    let mut membership: Option<String> = None;

    if event_type == "m.room.member" && state_key == user_id {
        // The user's own membership event: the 'most joined' of the new and
        // previous memberships, with a special case that always keeps their
        // own leave visible.
        let new = json
            .get("content")
            .and_then(|c| c.get("membership"))
            .and_then(|v| v.as_str())
            .unwrap_or("leave");
        let new = if MEMBERSHIP_PRIORITY.contains(&new) {
            new.to_owned()
        } else {
            "leave".to_owned()
        };
        let prev = prev_content_field(ctx, event, "membership")
            .await?
            .unwrap_or_else(|| "leave".to_owned());
        let prev = if MEMBERSHIP_PRIORITY.contains(&prev.as_str()) {
            prev
        } else {
            "leave".to_owned()
        };

        if new == "leave" && (prev == "join" || prev == "invite") {
            return Ok(true);
        }
        let new_priority = MEMBERSHIP_PRIORITY
            .iter()
            .position(|m| *m == new)
            .unwrap_or(3);
        let old_priority = MEMBERSHIP_PRIORITY
            .iter()
            .position(|m| *m == prev)
            .unwrap_or(3);
        membership = Some(if old_priority < new_priority {
            prev
        } else {
            new
        });
    }

    if membership.is_none() {
        for (event_type, state_key, content) in state {
            if event_type == "m.room.member" && state_key == user_id {
                membership = Some(
                    content
                        .get("membership")
                        .and_then(|v| v.as_str())
                        .unwrap_or("leave")
                        .to_owned(),
                );
                break;
            }
        }
    }
    let membership = membership.unwrap_or_else(|| "leave".to_owned());

    if membership == "join" {
        return Ok(true);
    }
    match visibility {
        // `joined`: nothing from before the join.
        "joined" => Ok(false),
        // `invited`: also visible while invited at the time of the event.
        "invited" => Ok(membership == "invite"),
        // `shared` while peeking: only members at the time (or later joiners,
        // which Synapse cannot cheaply distinguish — see its XXX comment).
        "shared" => Ok(false),
        // `world_readable` already returned true above; anything left is
        // allowed.
        _ => Ok(true),
    }
}

/// The state at one event, as `(type, state_key, content)` triples. Events
/// without a state group (seeds, outliers) see the empty state, which the
/// visibility defaults (`shared`) then interpret.
async fn state_at_event(
    ctx: &Ctx,
    event: &StoredEvent,
) -> Result<Vec<(String, String, serde_json::Value)>> {
    let filter = StateFilter {
        types: vec![
            (
                Some("m.room.history_visibility".to_owned()),
                Some(String::new()),
            ),
            (Some("m.room.member".to_owned()), None),
        ],
    };
    let ids = match shitpost_data::repo::state::get_state_ids_for_event(
        &ctx.database,
        event.event.event_id().as_str(),
        filter,
    )
    .await
    {
        Ok(ids) => ids,
        Err(shitpost_data::sea_orm::DbErr::RecordNotFound(_)) => Default::default(),
        Err(error) => return Err(db(error)),
    };
    let mut out = Vec::with_capacity(ids.len());
    let mut event_ids: Vec<String> = ids.values().map(|id| id.to_string()).collect();
    event_ids.sort();
    for stored in shitpost_data::repo::events::get_events_as_list(&ctx.database, &event_ids)
        .await
        .map_err(db)?
        .into_iter()
        .flatten()
    {
        let json = crate::message::wire_stored(&stored, &Default::default())?;
        let event_type = json
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let state_key = json
            .get("state_key")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let content = json
            .get("content")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        out.push((event_type, state_key, content));
    }
    Ok(out)
}

/// One field of the *previous* content of a state event — Synapse keeps this
/// in `unsigned.prev_content` at persist time; the local-only cut recomputes
/// it from the timeline (equivalent without federation backfill).
async fn prev_content_field(ctx: &Ctx, event: &StoredEvent, field: &str) -> Result<Option<String>> {
    let json = crate::message::wire_stored(event, &Default::default())?;
    let Some(state_key) = json.get("state_key").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let event_type = json.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let prev_id = shitpost_data::repo::relations::get_prev_state_event_id(
        &ctx.database,
        event.event.room_id().as_str(),
        event_type,
        state_key,
        event.stream_ordering,
    )
    .await
    .map_err(db)?;
    let Some(prev_id) = prev_id else {
        return Ok(None);
    };
    let Some(prev) = shitpost_data::repo::events::get_event(&ctx.database, &prev_id)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let prev_json = crate::message::wire_stored(&prev, &Default::default())?;
    Ok(prev_json
        .get("content")
        .and_then(|c| c.get(field))
        .and_then(|v| v.as_str())
        .map(str::to_owned))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn db(error: shitpost_data::sea_orm::DbErr) -> shitpost_core::ApiError {
    shitpost_core::ApiError::internal_error(format!("database error: {error}"))
}

/// The requester's membership gate is already applied by
/// [`crate::event_auth::check_user_in_room_or_world_readable`]; this helper
/// keeps the peeking flag next to its derivation so callers don't re-derive
/// it from `member_event_id` inconsistently.
pub fn is_peeking(member_event_id: Option<&str>) -> bool {
    member_event_id.is_none()
}
