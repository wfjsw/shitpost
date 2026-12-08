//! The shared room-summary builder (RESOLVED.md `space-hierarchy`).
//!
//! Synapse: `handlers/room_summary.py:_build_room_entry` +
//! `_is_local_room_accessible`. One builder serves `rooms::get_room_summary`
//! (MSC3266) and `directory::get_space_hierarchy`'s per-room entries; the
//! hierarchy BFS lives with the directory group and calls [`build_room_entry`]
//! per child.
//!
//! Nothing here holds state: every field is read from `rooms` +
//! `room_stats_*` + current state through the repository free functions.

use serde_json::{Value, json};
use shitpost_core::ApiError;
use shitpost_core::Result;

use crate::Ctx;
use crate::event_auth;

/// The tombstone predecessor of an upgraded room, or `None` when the create
/// event has no usable `predecessor`. v12 omits `predecessor.event_id`
/// (MSC4291), so only `room_id` is required and `event_id` is carried when
/// present.
fn previous_room(create: Option<&Value>) -> Option<Value> {
    let predecessor = create?.get("predecessor")?;
    let mut previous = serde_json::Map::new();
    previous.insert("room_id".to_owned(), predecessor.get("room_id")?.clone());
    if let Some(event_id) = predecessor.get("event_id") {
        previous.insert("event_id".to_owned(), event_id.clone());
    }
    Some(Value::Object(previous))
}

/// Synapse `_build_room_entry`: the MSC3266 / hierarchy summary dict for one
/// room, with `None`-valued fields omitted.
///
/// `previous_room` (the tombstone predecessor of an upgraded room) is filled
/// from the room's `m.room.create` `predecessor` field.
pub async fn build_room_entry(ctx: &Ctx, room_id: &str) -> Result<Value> {
    let stats = shitpost_data::repo::rooms::get_room_with_stats(&ctx.database, room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::not_found("Room not found or is not accessible".to_string()))?;

    let state = current_state_json(ctx, room_id).await?;

    let join_rule = state_content(&state, "m.room.join_rules", "")
        .and_then(|c| c.get("join_rule"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let history_visibility = state_content(&state, "m.room.history_visibility", "")
        .and_then(|c| c.get("history_visibility"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let guest_access = state_content(&state, "m.room.guest_access", "")
        .and_then(|c| c.get("guest_access"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let avatar_url = state_content(&state, "m.room.avatar", "")
        .and_then(|c| c.get("url"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let encryption = state_content(&state, "m.room.encryption", "")
        .and_then(|c| c.get("algorithm"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let create = state_content(&state, "m.room.create", "").cloned();
    let room_type = create
        .as_ref()
        .and_then(|c| c.get("type"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let previous_room = previous_room(create.as_ref());

    // Synapse keeps the restricted-join `allowed_room_ids` on the entry.
    let allowed_room_ids = allowed_rooms_for_restricted(ctx, room_id, &state).await?;

    let mut entry = serde_json::Map::new();
    entry.insert("room_id".to_owned(), json!(room_id));
    entry.insert("room_version".to_owned(), json!(stats.room_version));
    entry.insert("name".to_owned(), json!(stats.name));
    entry.insert("topic".to_owned(), json!(stats.topic));
    entry.insert("canonical_alias".to_owned(), json!(stats.canonical_alias));
    entry.insert("num_joined_members".to_owned(), json!(stats.joined_members));
    entry.insert("avatar_url".to_owned(), json!(avatar_url));
    if let Some(join_rule) = &join_rule {
        entry.insert("join_rule".to_owned(), json!(join_rule));
    }
    entry.insert(
        "world_readable".to_owned(),
        json!(history_visibility.as_deref() == Some("world_readable")),
    );
    entry.insert(
        "guest_can_join".to_owned(),
        json!(guest_access.as_deref() == Some("can_join")),
    );
    entry.insert("room_type".to_owned(), json!(room_type));
    entry.insert("encryption".to_owned(), json!(encryption));
    if let Some(previous_room) = previous_room {
        entry.insert("previous_room".to_owned(), previous_room);
    }
    if let Some(allowed) = allowed_room_ids {
        entry.insert("allowed_room_ids".to_owned(), json!(allowed));
    }

    // Filter out Nones – rather omit the field altogether.
    let entry: serde_json::Map<String, Value> =
        entry.into_iter().filter(|(_, v)| !v.is_null()).collect();
    Ok(Value::Object(entry))
}

/// Synapse `_is_local_room_accessible` (room_summary.py:595-660): the room is
/// shown when the requester is joined/invited (MSC3173: can join), or the join
/// rule is public/knock, or history is world-readable. A pending invite also
/// counts. Unknown rooms are not shown.
pub async fn is_local_room_accessible(
    ctx: &Ctx,
    room_id: &str,
    requester: Option<&str>,
) -> Result<bool> {
    let state_ids = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;

    if state_ids.is_empty() {
        // The user might have a pending invite for the room.
        if let Some(requester) = requester {
            let invite = shitpost_data::repo::rooms::get_invite_for_local_user_in_room(
                &ctx.database,
                requester,
                room_id,
            )
            .await
            .map_err(db)?;
            return Ok(invite.is_some());
        }
        return Ok(false);
    }

    let room_version = match shitpost_data::repo::rooms::get_room_version(&ctx.database, room_id)
        .await
        .map_err(db)?
    {
        Some(version) => version,
        // An unsupported room version is skipped rather than breaking the
        // whole response (Synapse's UnsupportedRoomVersionError swallow).
        None => return Ok(false),
    };

    let join_rule = state_json(ctx, &state_ids, "m.room.join_rules", "")
        .await?
        .and_then(|json| {
            json.get("content")
                .and_then(|content| content.get("join_rule"))
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        });
    if let Some(join_rule) = join_rule.as_deref() {
        if join_rule == "public" {
            return Ok(true);
        }
        let rules = event_auth::room_version_rules(&room_version)?;
        if join_rule == "knock" && rules.authorization.knocking {
            return Ok(true);
        }
        if join_rule == "knock_restricted" && rules.authorization.knock_restricted_join_rule {
            return Ok(true);
        }
    }

    // Membership: joined, invited, or knocked is "can join" (MSC3173).
    if let Some(requester) = requester
        && let Some((_, membership)) =
            shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                &ctx.database,
                requester,
                room_id,
            )
            .await
            .map_err(db)?
        && matches!(membership.as_str(), "join" | "invite" | "knock")
    {
        return Ok(true);
    }

    if let Some(requester) = requester
        && let Ok(room_id) = ruma::RoomId::parse(room_id)
        && crate::directory::local_room_accessible(ctx, &room_id, requester).await?
    {
        return Ok(true);
    }

    let visibility = state_json(ctx, &state_ids, "m.room.history_visibility", "")
        .await?
        .and_then(|json| {
            json.get("content")
                .and_then(|content| content.get("history_visibility"))
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        });
    Ok(visibility.as_deref() == Some("world_readable"))
}

// ---------------------------------------------------------------------------
// remote summaries
// ---------------------------------------------------------------------------

/// The summary fields a remote hierarchy `room` object contributes to an
/// MSC3266 entry (its `children_state` is hierarchy-only).
const REMOTE_SUMMARY_FIELDS: &[&str] = &[
    "room_id",
    "room_version",
    "name",
    "topic",
    "canonical_alias",
    "num_joined_members",
    "avatar_url",
    "join_rule",
    "world_readable",
    "guest_can_join",
    "room_type",
    "encryption",
    "previous_room",
    "allowed_room_ids",
];

/// Percent-encode one path segment.
fn encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Whether a remote summary is publicly reachable without a membership:
/// world-readable or publicly joinable (public/knock/knock_restricted, or a
/// restricted room whose authorising rooms are advertised).
pub fn summary_is_public(entry: &Value) -> bool {
    if entry.get("world_readable") == Some(&Value::Bool(true)) {
        return true;
    }
    match entry.get("join_rule").and_then(Value::as_str) {
        Some("public" | "knock" | "knock_restricted") => true,
        Some("restricted") => entry
            .get("allowed_room_ids")
            .and_then(Value::as_array)
            .is_some_and(|rooms| !rooms.is_empty()),
        _ => false,
    }
}

/// Synapse `_is_remote_room_accessible`'s summary half over federation: ask
/// the room's own server (then the `via` servers) for its hierarchy summary
/// and keep the first accessible answer.
pub async fn fetch_remote_room_entry(
    ctx: &Ctx,
    room_id: &str,
    via: &[ruma::OwnedServerName],
) -> Result<Option<Value>> {
    let Some(room) = ruma::RoomId::parse(room_id).ok() else {
        return Ok(None);
    };
    let Some(room_server) = room.server_name() else {
        return Ok(None);
    };
    let mut candidates: Vec<&str> = via.iter().map(|server| server.as_str()).collect();
    if !candidates
        .iter()
        .any(|server| *server == room_server.as_str())
    {
        candidates.push(room_server.as_str());
    }
    let uri = format!(
        "/_matrix/federation/v1/hierarchy/{}",
        encode_component(room_id)
    );
    for destination in candidates {
        let Ok((200, bytes)) = crate::directory::federation_get(ctx, destination, &uri).await
        else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(room) = value.get("room") else {
            continue;
        };
        if !summary_is_public(room) {
            continue;
        }
        let mut entry = serde_json::Map::new();
        for field in REMOTE_SUMMARY_FIELDS {
            if let Some(value) = room.get(*field) {
                entry.insert((*field).to_owned(), value.clone());
            }
        }
        entry.insert("room_id".to_owned(), json!(room_id));
        if entry.get("join_rule").and_then(Value::as_str).is_none() {
            entry.insert("join_rule".to_owned(), json!("invite"));
        }
        return Ok(Some(Value::Object(entry)));
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// internals
// ---------------------------------------------------------------------------

/// `(type, state_key) -> content` for the state the summary builder needs.
async fn current_state_json(ctx: &Ctx, room_id: &str) -> Result<serde_json::Map<String, Value>> {
    let wanted = [
        ("m.room.join_rules", ""),
        ("m.room.history_visibility", ""),
        ("m.room.guest_access", ""),
        ("m.room.avatar", ""),
        ("m.room.encryption", ""),
        ("m.room.create", ""),
        ("m.room.name", ""),
        ("m.room.topic", ""),
        ("m.room.canonical_alias", ""),
    ];
    let mut out = serde_json::Map::new();
    for (event_type, state_key) in wanted {
        let ids = shitpost_data::repo::state::get_current_state_ids(
            &ctx.database,
            room_id,
            shitpost_core::types::StateFilter {
                types: vec![(Some(event_type.to_owned()), Some(state_key.to_owned()))],
            },
        )
        .await
        .map_err(db)?;
        for ((ty, key), event_id) in ids {
            if let Some(json) = event_json(ctx, event_id.as_str()).await? {
                out.insert(format!("{ty}\u{0}{key}"), json);
            }
        }
    }
    Ok(out)
}

fn state_content<'a>(
    state: &'a serde_json::Map<String, Value>,
    event_type: &str,
    state_key: &str,
) -> Option<&'a Value> {
    state
        .get(&format!("{event_type}\u{0}{state_key}"))
        .and_then(|json| json.get("content"))
}

async fn state_json(
    ctx: &Ctx,
    state_ids: &shitpost_core::types::StateMap<ruma::OwnedEventId>,
    event_type: &str,
    state_key: &str,
) -> Result<Option<Value>> {
    let Some(event_id) = state_ids.get(&(event_type.to_owned(), state_key.to_owned())) else {
        return Ok(None);
    };
    event_json(ctx, event_id.as_str()).await
}

/// The full stored PDU JSON for one event (raw `event_json.json`).
async fn event_json(ctx: &Ctx, event_id: &str) -> Result<Option<Value>> {
    let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("event_json {event_id}: {error}")))?;
    Ok(Some(value))
}

/// The `allowed_room_ids` of a restricted (or knock_restricted) join rule.
async fn allowed_rooms_for_restricted(
    _ctx: &Ctx,
    room_id: &str,
    state: &serde_json::Map<String, Value>,
) -> Result<Option<Vec<String>>> {
    let Some(join_rule) = state_content(state, "m.room.join_rules", "") else {
        return Ok(None);
    };
    let rule = join_rule
        .get("join_rule")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if rule != "restricted" && rule != "knock_restricted" {
        return Ok(None);
    }
    let Some(allow) = join_rule.get("allow").and_then(|v| v.as_array()) else {
        return Ok(None);
    };
    let mut allowed = Vec::new();
    for condition in allow {
        if condition.get("type").and_then(|v| v.as_str()) == Some("m.room_membership")
            && let Some(room_id) = condition.get("room_id").and_then(|v| v.as_str())
        {
            allowed.push(room_id.to_owned());
        }
    }
    let _ = room_id;
    Ok((!allowed.is_empty()).then_some(allowed))
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predecessor_keeps_event_id_when_present() {
        let create = json!({
            "predecessor": {"room_id": "!old:example.org", "event_id": "$tomb"}
        });
        assert_eq!(
            previous_room(Some(&create)),
            Some(json!({"room_id": "!old:example.org", "event_id": "$tomb"}))
        );
    }

    #[test]
    fn predecessor_without_event_id_is_v12_shape() {
        let create = json!({"predecessor": {"room_id": "!old:example.org"}});
        assert_eq!(
            previous_room(Some(&create)),
            Some(json!({"room_id": "!old:example.org"}))
        );
    }

    #[test]
    fn predecessor_needs_a_room_id() {
        assert_eq!(previous_room(None), None);
        assert_eq!(previous_room(Some(&json!({}))), None);
        assert_eq!(previous_room(Some(&json!({"predecessor": {}}))), None);
        assert_eq!(
            previous_room(Some(&json!({"predecessor": {"event_id": "$t"}}))),
            None
        );
    }
}
