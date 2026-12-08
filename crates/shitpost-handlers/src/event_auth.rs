//! Local PDU auth rules and restricted-room joins.
//!
//! Synapse: `event_auth.py` plus the restricted-join checks in
//! `handlers/room_member.py`. The heavy state-res predicates
//! (`check_state_*`, `check_pdu_format`, `auth_types_for_event`,
//! `reverse_topological_power_sort`) come from `ruma::state_res` and are not
//! re-ported here; this module is the local glue: which auth events to fetch,
//! how to interpret `join_rules`/`allow` conditions, and the 403 vocabulary.
//!
//! Nothing here holds state. The auth events are fetched through
//! `shitpost_data::repo::events` on the caller's [`Ctx`] connection, and the
//! membership gate reads `local_current_membership` — never a process-local
//! "current user".

use std::collections::HashMap;

use base64::Engine as _;
use ruma::events::TimelineEventType;
use ruma::room_version_rules::RoomVersionRules;
use ruma::state_res::{
    Event as PduView, auth_types_for_event, check_state_dependent_auth_rules,
    check_state_independent_auth_rules,
};
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId,
};
use serde_json::value::RawValue as RawJsonValue;
use shitpost_core::types::{EventBase, StateMap};
use shitpost_core::{ApiError, Result};

use crate::Ctx;

/// The room version's full rule set (event id format, auth tweaks, redaction).
///
/// Synapse `RoomVersions` / `KNOWN_ROOM_VERSIONS`; an unrecognised version is
/// a client-visible 400 rather than a silent default, because silently
/// applying the wrong auth rules is worse than refusing.
pub fn room_version_rules(room_version: &str) -> Result<RoomVersionRules> {
    shitpost_core::room_version::rules(room_version)
}

/// Synapse `EventAuthHandler.compute_auth_events` (event_auth.py): the subset
/// of the room state that authenticates this event, as event ids taken from
/// `current_state_ids`.
///
/// The `m.room.create` event has no auth events. Everything else pulls (at
/// most) the create, the sender's membership, the power levels, and — for a
/// membership event — the target's membership plus the relevant invite rules.
pub fn compute_auth_events(
    rules: &RoomVersionRules,
    event_type: &TimelineEventType,
    sender: &UserId,
    state_key: Option<&str>,
    content: &RawJsonValue,
    current_state_ids: &StateMap<String>,
) -> Result<Vec<String>> {
    let wanted = auth_types_for_event(event_type, sender, state_key, content, &rules.authorization)
        .map_err(|error| ApiError::internal_error(format!("auth_types_for_event: {error}")))?;
    let mut out = Vec::with_capacity(wanted.len());
    for (event_type, state_key) in wanted {
        let key = (event_type.to_string(), state_key);
        if let Some(event_id) = current_state_ids.get(&key) {
            out.push(event_id.clone());
        }
    }
    Ok(out)
}

/// Slice a state map down to the entries that authenticate `event`
/// ([`compute_auth_events`] expressed against a map instead of an id list).
///
/// ruma's `check_state_*` predicates want exactly the auth set on the event —
/// passing the whole room state in would fail the "unexpected auth event"
/// branch of the state-independent rules.
pub fn filter_auth_state(
    rules: &RoomVersionRules,
    event: &EventBase,
    state_before: &StateMap<String>,
) -> Result<StateMap<String>> {
    let content = raw_content(&event.content)?;
    let wanted = auth_types_for_event(
        &TimelineEventType::from(event.event_type.clone()),
        &event
            .sender
            .parse::<ruma::OwnedUserId>()
            .map_err(|error| ApiError::internal_error(format!("sender: {error}")))?,
        event.state_key.as_deref(),
        &content,
        &rules.authorization,
    )
    .map_err(|error| ApiError::internal_error(format!("auth_types_for_event: {error}")))?;
    let mut out = StateMap::new();
    for key in wanted {
        let key = (key.0.to_string(), key.1);
        if let Some(event_id) = state_before.get(&key) {
            out.insert(key, event_id.clone());
        }
    }
    Ok(out)
}

/// Check one event against its auth events under the room's auth rules.
///
/// Returns `Ok(())` when the event is allowed; `ApiError::forbidden` when it
/// is not. Outliers, soft-fail, and partial-state concepts do not exist here
/// (see `docs/design/placement.json` placement_notes).
///
/// `auth_events` is the auth state map Synapse hands around:
/// `(type, state_key) -> event_id` (the output of [`compute_auth_events`]).
/// The referenced events are fetched here — this is the "which auth events to
/// fetch" glue — and ruma runs the two predicate stages over them.
///
/// `prev_events` and `redacts` are the PDU fields [`EventBase`] cannot carry;
/// they are read by the state-independent rules (a create event with
/// `prev_events` is a duplicate create, and must fail).
pub async fn check_auth_rules_for_event(
    ctx: &Ctx,
    event: &EventBase,
    auth_events: &StateMap<String>,
    prev_events: &[String],
    redacts: Option<&str>,
) -> Result<()> {
    let rules = room_version_rules(&room_version_for_event(ctx, event).await?)?;
    let mut store = AuthEventStore::load(ctx, auth_events).await?;
    // v12 drops the create event from `auth_events`; ruma resolves it from the
    // room ID instead, so make that fetch available to its synchronous lookup.
    if rules.authorization.room_create_event_id_as_room_id && !event.event_type.eq("m.room.create")
    {
        let room_id: OwnedRoomId = event
            .room_id
            .parse()
            .map_err(|error| ApiError::internal_error(format!("room_id: {error}")))?;
        let create_id = format!("${}", room_id.strip_sigil());
        if !store.by_id.contains_key(&create_id)
            && let Some(stored) = shitpost_data::repo::events::get_event(&ctx.database, &create_id)
                .await
                .map_err(db)?
        {
            let pdu = AuthPdu::from_stored(&stored)?;
            store
                .by_state_key
                .insert(("m.room.create".to_owned(), String::new()), pdu.clone());
            store.by_id.insert(create_id, pdu);
        }
    }
    let incoming = AuthPdu::from_base(&rules, event, auth_events, prev_events, redacts)?;

    // Stage 1: the event shape and its auth_events list (Synapse
    // `check_state_independent_auth_rules`, handlers/event_auth.py:60-87).
    check_state_independent_auth_rules(&rules.authorization, &incoming, |event_id: &EventId| {
        store.by_id.get(event_id.as_str()).cloned()
    })
    .map_err(forbidden)?;

    // Stage 2: the room-state-dependent half (m.federate, power levels,
    // membership transitions, join rules).
    let by_state_key = store.by_state_key.clone();
    check_state_dependent_auth_rules(
        &rules.authorization,
        &incoming,
        move |event_type: &ruma::events::StateEventType, state_key: &str| {
            by_state_key
                .get(&(event_type.to_string(), state_key.to_owned()))
                .cloned()
        },
    )
    .map_err(forbidden)?;

    // MSC2716: insertion, batch, and marker events additionally need the
    // named `historical` power level. Every direct `/send` or `/state` of
    // those types lands here; the AS batch writer calls the same helper with
    // its batch state (which the floating chain auths against).
    if is_historical_event_type(&event.event_type) {
        check_historical_power_level(ctx, event, auth_events, &rules).await?;
    }

    Ok(())
}

/// The usable-membership half of the gate: `(membership, member_event_id)`
/// when `check_user_in_room` would succeed, `None` when it would raise.
///
/// "Usable" is Synapse's exact rule (`api/auth/base.py:88-112`): a `join`
/// always; a `leave` only with `allow_departed_users` and only when the room
/// has not been forgotten. Bans, knocks, forgotten departures, and a missing
/// membership row all return `None`.
async fn usable_membership(
    ctx: &Ctx,
    room_id: &str,
    user_id: &str,
    allow_departed_users: bool,
) -> Result<Option<(String, String)>> {
    let Some((event_id, membership)) =
        shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
            &ctx.database,
            user_id,
            room_id,
        )
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    if membership == "join" {
        return Ok(Some((membership, event_id)));
    }
    // Synapse's "bogus" extra condition (api/auth/base.py:95): only a
    // non-forgotten `leave` counts as departed.
    if allow_departed_users && membership == "leave" {
        let forgot = shitpost_data::repo::rooms::did_forget(&ctx.database, user_id, room_id)
            .await
            .map_err(db)?;
        if !forgot {
            return Ok(Some((membership, event_id)));
        }
    }
    Ok(None)
}

/// Synapse `Auth.check_user_in_room` (`api/auth/base.py:80-112`): the
/// membership gate with no peeking fallthrough. Raises
/// `UnstableSpecAuthError` on failure — see [`not_joined`].
///
/// `allow_departed_users` accepts a user whose current membership is `leave`
/// and who has not forgotten the room (Synapse's `/messages`, `/relations`,
/// `/threads`, `/context` all pass `True`).
pub async fn check_user_in_room(
    ctx: &Ctx,
    room_id: &str,
    user_id: &str,
    allow_departed_users: bool,
) -> Result<(String, Option<String>)> {
    match usable_membership(ctx, room_id, user_id, allow_departed_users).await? {
        Some((membership, event_id)) => Ok((membership, Some(event_id))),
        None => Err(not_joined(ctx, user_id, room_id).await),
    }
}

/// The membership gate every room-scoped read runs first (Synapse
/// `api/auth/base.py:check_user_in_room_or_world_readable`).
///
/// Returns `(membership, member_event_id)`. A user whose `check_user_in_room`
/// fails — never joined, banned, knocked, or a forgotten departure — is still
/// allowed through with `("join", None)` exactly when the room's
/// `history_visibility` is `world_readable`. Synapse gets this by wrapping
/// `check_user_in_room` in `try/except AuthError` and *then* consulting
/// history visibility, so the peeking path runs for every failure, not only
/// for a missing membership row. The caller marks `is_peeking` from the `None`.
///
/// When history visibility refuses the peek, the error is Synapse's
/// `AuthError(403, "…room previews are disabled")` — plain `M_FORBIDDEN`, not
/// the not-in-room code, so a client that branches on the not-in-room spelling
/// to offer a join is not sent down that path by a disabled preview.
pub async fn check_user_in_room_or_world_readable(
    ctx: &Ctx,
    room_id: &str,
    user_id: &str,
    allow_departed_users: bool,
) -> Result<(String, Option<String>)> {
    // The `try/except AuthError` around `check_user_in_room`, written as an
    // Option so a database error is not swallowed by the peek fallthrough.
    if let Some((membership, event_id)) =
        usable_membership(ctx, room_id, user_id, allow_departed_users).await?
    {
        return Ok((membership, Some(event_id)));
    }

    if world_readable(ctx, room_id).await? {
        // Peeking: membership looks like join but there is no member event.
        return Ok(("join".to_owned(), None));
    }
    Err(previews_disabled(user_id, room_id))
}

/// Synapse `check_for_any_membership_in_room` (handlers/room_member.py:1237):
/// the user must have *some* membership row, however stale. Used by the tag
/// endpoints, which write user-scoped data about a room the user may have left.
pub async fn check_for_any_membership_in_room(
    ctx: &Ctx,
    room_id: &str,
    user_id: &str,
) -> Result<()> {
    let membership = shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
        &ctx.database,
        user_id,
        room_id,
    )
    .await
    .map_err(db)?;
    match membership {
        Some(_) => Ok(()),
        None => Err(ApiError::forbidden(format!(
            "User {user_id} has no membership in room {room_id}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// glue internals
// ---------------------------------------------------------------------------

fn forbidden(error: String) -> ApiError {
    ApiError::forbidden(error)
}

/// Synapse `UnstableSpecAuthError(403, "User %s not in room %s",
/// errcode=Codes.NOT_JOINED)` — `api/auth/base.py:108-111`.
///
/// The wire body is what `UnstableSpecAuthError.error_dict`
/// (`api/errors.py:442-451`) builds: the *previous* code
/// (`Codes.FORBIDDEN` = `M_FORBIDDEN`) stays in `errcode` so existing clients
/// keep seeing the code they know, and the MSC3848 spelling
/// (`Codes.NOT_JOINED` = `ORG.MATRIX.MSC3848.NOT_JOINED`, `api/errors.py:98`)
/// rides in `org.matrix.msc3848.unstable.errcode` only while the feature is
/// on for the user (Synapse gates it on `experimental.msc3848_enabled`).
///
/// ruma's `ErrorKind` has no variant for the MSC3848 spelling and
/// `CustomErrorKind` is not constructible, so the body is assembled directly;
/// there is still only one error type.
async fn not_joined(ctx: &Ctx, user_id: &str, room_id: &str) -> ApiError {
    let mut body = serde_json::Map::new();
    body.insert("errcode".to_owned(), serde_json::json!("M_FORBIDDEN"));
    body.insert(
        "error".to_owned(),
        serde_json::json!(format!("User {user_id} not in room {room_id}")),
    );
    if crate::experimental_features::enabled(
        &ctx.database,
        user_id,
        "org.matrix.msc3848",
        ctx.config.msc3848_enabled,
    )
    .await
    .unwrap_or(ctx.config.msc3848_enabled)
    {
        body.insert(
            "org.matrix.msc3848.unstable.errcode".to_owned(),
            serde_json::json!("ORG.MATRIX.MSC3848.NOT_JOINED"),
        );
    }
    ApiError(ruma::api::error::Error::new(
        http::StatusCode::FORBIDDEN,
        ruma::api::error::ErrorBody::Json(serde_json::Value::Object(body)),
    ))
}

/// Synapse `AuthError(403, "User %r not in room %s, and room previews are
/// disabled")` — the `except AuthError` fallthrough in
/// `api/auth/base.py:152-156`. `AuthError` defaults to `Codes.FORBIDDEN`
/// (`api/errors.py:403`), so this is a plain `M_FORBIDDEN` and deliberately
/// does *not* carry the not-in-room spelling: a room whose previews are off is
/// not a "you left, rejoin" situation.
///
/// Synapse formats the user with `%r`; `DomainSpecificString.__repr__` is
/// `to_string` (`types/__init__.py:236`), so the rendered message is the bare
/// MXID with no quotes.
fn previews_disabled(user_id: &str, room_id: &str) -> ApiError {
    ApiError::forbidden(format!(
        "User {user_id} not in room {room_id}, and room previews are disabled"
    ))
}

/// 403 (or other) with a `errcode` ruma has no `ErrorKind` variant for.
pub(crate) fn custom_code_error(
    status: http::StatusCode,
    errcode: &str,
    message: impl Into<String>,
) -> ApiError {
    let mut body = serde_json::Map::new();
    body.insert("errcode".to_owned(), serde_json::json!(errcode));
    body.insert("error".to_owned(), serde_json::json!(message.into()));
    ApiError(ruma::api::error::Error::new(
        status,
        ruma::api::error::ErrorBody::Json(serde_json::Value::Object(body)),
    ))
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

/// `m.room.history_visibility == "world_readable"` from current state.
async fn world_readable(ctx: &Ctx, room_id: &str) -> Result<bool> {
    let event_id = shitpost_data::repo::state::get_current_state_event_id(
        &ctx.database,
        room_id,
        "m.room.history_visibility",
        "",
    )
    .await
    .map_err(db)?;
    let Some(event_id) = event_id else {
        return Ok(false);
    };
    let Some(event) = shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
    else {
        return Ok(false);
    };
    let json = crate::message::wire_stored(&event, &Default::default())?;
    Ok(json
        .get("content")
        .and_then(|content| content.get("history_visibility"))
        .and_then(|value| value.as_str())
        == Some("world_readable"))
}

/// The room version of the event's room. A missing room row cannot happen on
/// the local send path (the caller has already gated on membership), so this
/// surfaces it as a 404 rather than guessing rules.
async fn room_version_for_event(ctx: &Ctx, event: &EventBase) -> Result<String> {
    let version = shitpost_data::repo::rooms::get_room_version(&ctx.database, &event.room_id)
        .await
        .map_err(db)?;
    version.ok_or_else(|| ApiError::not_found(format!("Unknown room {}", event.room_id)))
}

/// The auth events' bodies, fetched once so ruma's synchronous `fetch_*`
/// closures can resolve them.
struct AuthEventStore {
    by_id: HashMap<String, AuthPdu>,
    by_state_key: HashMap<(String, String), AuthPdu>,
}

impl AuthEventStore {
    async fn load(ctx: &Ctx, auth_events: &StateMap<String>) -> Result<Self> {
        let ids: Vec<String> = auth_events.values().cloned().collect();
        let fetched = shitpost_data::repo::events::get_events(&ctx.database, &ids)
            .await
            .map_err(db)?;
        let mut by_id = HashMap::new();
        let mut by_state_key = HashMap::new();
        for (key, event_id) in auth_events {
            let Some(stored) = fetched.get(event_id) else {
                // An auth event the persist path cannot find is a corrupt
                // state map, not a client error.
                return Err(ApiError::internal_error(format!(
                    "auth event {event_id} is missing from the database"
                )));
            };
            let pdu = AuthPdu::from_stored(stored)?;
            by_state_key.insert(key.clone(), pdu.clone());
            by_id.insert(event_id.clone(), pdu);
        }
        Ok(Self {
            by_id,
            by_state_key,
        })
    }
}

/// A PDU view in the shape `ruma::state_res::Event` wants.
///
/// [`EventBase`] is deliberately smaller than a PDU (it carries no
/// `prev_events` / `auth_events` / `redacts` fields). The view adds what the
/// auth rules read: the auth ids come from the caller's state map, and the
/// redaction target from the caller's `redacts` argument — which is the
/// top-level `redacts` for rooms before v11 and `content.redacts` for v11+
/// (MSC4169). Both locations are honoured so the v1/v2 same-domain redaction
/// rule in `ruma::state_res` sees the target wherever the room version
/// defines it.
#[derive(Clone)]
struct AuthPdu {
    event_id: OwnedEventId,
    room_id: Option<OwnedRoomId>,
    sender: OwnedUserId,
    event_type: TimelineEventType,
    state_key: Option<String>,
    content: Box<RawJsonValue>,
    origin_server_ts: MilliSecondsSinceUnixEpoch,
    prev_events: Vec<OwnedEventId>,
    auth_events: Vec<OwnedEventId>,
    redacts: Option<OwnedEventId>,
}

impl AuthPdu {
    fn from_base(
        rules: &RoomVersionRules,
        event: &EventBase,
        auth_events: &StateMap<String>,
        prev_events: &[String],
        redacts: Option<&str>,
    ) -> Result<Self> {
        let event_id: OwnedEventId = event
            .event_id
            .parse()
            .map_err(|error| ApiError::internal_error(format!("event_id: {error}")))?;
        let is_v12_create = event.event_type == "m.room.create"
            && event.state_key.as_deref() == Some("")
            && !rules.event_format.require_room_create_room_id;
        let room_id = if is_v12_create {
            None
        } else {
            Some(
                event
                    .room_id
                    .parse::<OwnedRoomId>()
                    .map_err(|error| ApiError::internal_error(format!("room_id: {error}")))?,
            )
        };
        let sender: OwnedUserId = event
            .sender
            .parse()
            .map_err(|error| ApiError::internal_error(format!("sender: {error}")))?;
        let content = raw_content(&event.content)?;
        // The caller carries the target from the room-version rule (top-level
        // for v1-v10, content for v11+); `content.redacts` is the fallback
        // for callers that only know the v11+ shape.
        let redacts = redacts
            .map(str::to_owned)
            .or_else(|| {
                event
                    .content
                    .get("redacts")
                    .and_then(|value| value.as_str())
                    .map(str::to_owned)
            })
            .map(|value| {
                value
                    .parse()
                    .map_err(|error| ApiError::internal_error(format!("redacts: {error}")))
            })
            .transpose()?;
        let auth_ids = auth_events
            .values()
            .map(|id| {
                id.parse()
                    .map_err(|error| ApiError::internal_error(format!("auth event id: {error}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let prev_ids = prev_events
            .iter()
            .map(|id| {
                id.parse()
                    .map_err(|error| ApiError::internal_error(format!("prev event id: {error}")))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            event_id,
            room_id,
            sender,
            event_type: TimelineEventType::from(event.event_type.clone()),
            state_key: event.state_key.clone(),
            content,
            origin_server_ts: millis(event.origin_server_ts),
            prev_events: prev_ids,
            auth_events: auth_ids,
            redacts,
        })
    }

    /// Rebuild from a persisted timeline event.
    ///
    /// `AnyTimelineEvent` exposes no `content` / `prev_events` / `auth_events`
    /// accessors at the enum level (those live on the PDU-format types, which
    /// the CS read path does not use), so the view is folded out of the event's
    /// own JSON — the same JSON `event_json.json` stores.
    fn from_stored(stored: &shitpost_core::types::StoredEvent) -> Result<Self> {
        let json = crate::message::wire_stored(stored, &Default::default())?;
        let get = |field: &str| json.get(field);
        let id_list = |field: &str| -> Result<Vec<OwnedEventId>> {
            let Some(list) = get(field).and_then(|value| value.as_array()) else {
                return Ok(Vec::new());
            };
            list.iter()
                .filter_map(|value| value.as_str())
                .map(|value| {
                    value.parse().map_err(|error| {
                        ApiError::internal_error(format!("{field} entry {value}: {error}"))
                    })
                })
                .collect()
        };
        let content = raw_content(get("content").unwrap_or(&serde_json::Value::Null))?;
        Ok(Self {
            event_id: stored.event.event_id().to_owned(),
            room_id: Some(stored.event.room_id().to_owned()),
            sender: stored.event.sender().to_owned(),
            event_type: stored.event.event_type(),
            state_key: get("state_key").and_then(|v| v.as_str()).map(str::to_owned),
            content,
            origin_server_ts: stored.event.origin_server_ts(),
            prev_events: id_list("prev_events")?,
            auth_events: id_list("auth_events")?,
            redacts: get("redacts")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .or_else(|| {
                    get("content")
                        .and_then(|c| c.get("redacts"))
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
                .map(|value| {
                    value
                        .parse()
                        .map_err(|error| ApiError::internal_error(format!("redacts: {error}")))
                })
                .transpose()?,
        })
    }
}

impl PduView for AuthPdu {
    type Id = OwnedEventId;

    fn event_id(&self) -> &Self::Id {
        &self.event_id
    }

    fn room_id(&self) -> Option<&RoomId> {
        self.room_id.as_deref()
    }

    fn sender(&self) -> &UserId {
        &self.sender
    }

    fn origin_server_ts(&self) -> MilliSecondsSinceUnixEpoch {
        self.origin_server_ts
    }

    fn event_type(&self) -> &TimelineEventType {
        &self.event_type
    }

    fn content(&self) -> &RawJsonValue {
        &self.content
    }

    fn state_key(&self) -> Option<&str> {
        self.state_key.as_deref()
    }

    fn prev_events(&self) -> Box<dyn DoubleEndedIterator<Item = &Self::Id> + '_> {
        Box::new(self.prev_events.iter())
    }

    fn auth_events(&self) -> Box<dyn DoubleEndedIterator<Item = &Self::Id> + '_> {
        Box::new(self.auth_events.iter())
    }

    fn redacts(&self) -> Option<&Self::Id> {
        self.redacts.as_ref()
    }

    fn rejected(&self) -> bool {
        // Rejected events are never persisted here (accepted-only persist).
        false
    }
}

fn raw_content(content: &serde_json::Value) -> Result<Box<RawJsonValue>> {
    serde_json::value::to_raw_value(content)
        .map_err(|error| ApiError::internal_error(format!("event content: {error}")))
}

fn millis(ts: i64) -> MilliSecondsSinceUnixEpoch {
    MilliSecondsSinceUnixEpoch::from_system_time(
        std::time::UNIX_EPOCH + std::time::Duration::from_millis(ts.max(0) as u64),
    )
    .unwrap_or_else(MilliSecondsSinceUnixEpoch::now)
}

pub(crate) fn millis_as_i64(ts: MilliSecondsSinceUnixEpoch) -> i64 {
    i64::try_from(u64::from(ts.get())).unwrap_or(i64::MAX)
}

// ---------------------------------------------------------------------------
// power levels (Synapse event_auth.py:get_user_power_level / get_named_level)
// ---------------------------------------------------------------------------

/// The user's power level in the room whose state is `state`
/// (Synapse `get_user_power_level`, event_auth.py:1116-1155).
///
/// Reads the `m.room.power_levels` / `m.room.create` contents out of the
/// durable store — no process-local cache. Creators are privileged when the
/// room version says so (v10+: `explicitly_privilege_room_creators`), and the
/// creator is the create event's sender in v11+
/// (`implicit_room_creator`).
pub async fn user_power_level(ctx: &Ctx, user_id: &str, state: &StateMap<String>) -> Result<i64> {
    let rules = room_version_rules(&room_version_for_state(ctx, state).await?)?;
    user_power_level_with(ctx, user_id, state, &rules).await
}

/// Synapse `get_named_level`: a named power level (`redact`, `invite`, …)
/// with a default when the power-levels event does not set it.
pub async fn named_power_level(
    ctx: &Ctx,
    name: &str,
    default: i64,
    state: &StateMap<String>,
) -> Result<i64> {
    let Some(pl_id) = state.get(&("m.room.power_levels".to_owned(), String::new())) else {
        return Ok(default);
    };
    let Some(pl) = shitpost_data::repo::events::get_event(&ctx.database, pl_id)
        .await
        .map_err(db)?
    else {
        return Ok(default);
    };
    let content = event_content(&pl.event);
    Ok(content
        .get(name)
        .and_then(|v| v.as_i64())
        .unwrap_or(default))
}

/// The MSC2716 event types gated on the `historical` power level.
pub fn is_historical_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        "m.room.insertion" | "m.room.batch" | "m.room.marker"
    )
}

/// MSC2716's `historical` gate: the sender must reach the named level
/// (default 100) to emit insertion, batch, or marker events. The field lives
/// in `m.room.power_levels.content.historical`; old room versions just carry
/// it as an unknown key (MSC2716 §"Power levels").
pub async fn check_historical_power_level(
    ctx: &Ctx,
    event: &EventBase,
    state: &StateMap<String>,
    rules: &RoomVersionRules,
) -> Result<()> {
    let user = user_power_level_with(ctx, &event.sender, state, rules).await?;
    let required = named_power_level(ctx, "historical", 100, state).await?;
    if user < required {
        return Err(ApiError::forbidden(
            "You don't have permission to send historical related events (\"insertion\", \"batch\", and \"marker\")",
        ));
    }
    Ok(())
}

/// [`user_power_level`] with the room version rules already in hand.
pub async fn user_power_level_with(
    ctx: &Ctx,
    user_id: &str,
    state: &StateMap<String>,
    rules: &RoomVersionRules,
) -> Result<i64> {
    let create_id = state.get(&("m.room.create".to_owned(), String::new()));
    let create = match create_id {
        Some(id) => shitpost_data::repo::events::get_event(&ctx.database, id)
            .await
            .map_err(db)?,
        None => None,
    };
    let create_content = create
        .as_ref()
        .map(|event| event_content(&event.event))
        .unwrap_or_default();

    // Room versions that privilege the creator unconditionally (v10+).
    if rules.authorization.explicitly_privilege_room_creators {
        let creator = if rules.authorization.use_room_create_sender {
            create
                .as_ref()
                .map(|event| event.event.sender().to_string())
        } else {
            create_content
                .get("creator")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        };
        if creator.as_deref() == Some(user_id) {
            // CREATOR_POWER_LEVEL is 100 in Synapse's vocabulary.
            return Ok(100);
        }
    }

    let Some(pl_id) = state.get(&("m.room.power_levels".to_owned(), String::new())) else {
        // No power levels event: the creator gets 100 and everyone else 0.
        let creator = if rules.authorization.use_room_create_sender {
            create
                .as_ref()
                .map(|event| event.event.sender().to_string())
        } else {
            create_content
                .get("creator")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        };
        return Ok(if creator.as_deref() == Some(user_id) {
            100
        } else {
            0
        });
    };
    let Some(pl) = shitpost_data::repo::events::get_event(&ctx.database, pl_id)
        .await
        .map_err(db)?
    else {
        return Ok(0);
    };
    let content = event_content(&pl.event);
    let level = content
        .get("users")
        .and_then(|users| users.get(user_id))
        .and_then(|v| v.as_i64())
        .or_else(|| content.get("users_default").and_then(|v| v.as_i64()))
        .unwrap_or(0);
    Ok(level)
}

/// The room version in force at `state` (default `"10"` when the create event
/// is missing — a local-only server always has one).
async fn room_version_for_state(ctx: &Ctx, state: &StateMap<String>) -> Result<String> {
    let Some(create_id) = state.get(&("m.room.create".to_owned(), String::new())) else {
        return Ok("10".to_owned());
    };
    let Some(create) = shitpost_data::repo::events::get_event(&ctx.database, create_id)
        .await
        .map_err(db)?
    else {
        return Ok("10".to_owned());
    };
    Ok(event_content(&create.event)
        .get("room_version")
        .and_then(|v| v.as_str())
        .unwrap_or("10")
        .to_owned())
}

/// The event content as a plain JSON object.
fn event_content(
    event: &ruma::events::AnyTimelineEvent,
) -> serde_json::Map<String, serde_json::Value> {
    match event {
        ruma::events::AnyTimelineEvent::MessageLike(inner) => inner
            .original_content()
            .and_then(|content| serde_json::to_value(&content).ok())
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default(),
        ruma::events::AnyTimelineEvent::State(inner) => serde_json::to_value(inner.content())
            .ok()
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default(),
    }
}

// ---------------------------------------------------------------------------
// restricted-room joins (Synapse handlers/event_auth.py:200-372)
// ---------------------------------------------------------------------------

/// Remote servers tried when looking for an authoriser.
const MAX_AUTHORISER_SERVERS: usize = 3;

/// Does the room gate entry behind `allow` rules (Synapse
/// `EventAuthHandler.has_restricted_join_rules`)? True for `restricted`
/// where the room version supports it and for `knock_restricted` on v10+.
pub async fn has_restricted_join_rules(
    ctx: &Ctx,
    state_ids: &StateMap<String>,
    rules: &RoomVersionRules,
) -> Result<bool> {
    let Some(join_rule) = state_content(ctx, state_ids, "m.room.join_rules", "").await? else {
        return Ok(false);
    };
    let rule = join_rule
        .get("join_rule")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if rules.authorization.restricted_join_rule && rule == "restricted" {
        return Ok(true);
    }
    if rules.authorization.knock_restricted_join_rule && rule == "knock_restricted" {
        return Ok(true);
    }
    Ok(false)
}

/// The rooms whose membership grants entry (Synapse
/// `EventAuthHandler.get_rooms_that_allow_join`), plus whether the `allow`
/// list carried rule types this server cannot evaluate. Unknown types are the
/// authoriser seam: with no remote authoriser lookup there is no way to grant
/// (or correctly refuse) those rules.
async fn get_rooms_that_allow_join(
    ctx: &Ctx,
    state_ids: &StateMap<String>,
) -> Result<(Vec<String>, bool)> {
    let Some(join_rule) = state_content(ctx, state_ids, "m.room.join_rules", "").await? else {
        return Ok((Vec::new(), false));
    };
    let Some(allow_list) = join_rule.get("allow").and_then(|v| v.as_array()) else {
        return Ok((Vec::new(), false));
    };
    let mut rooms = Vec::new();
    let mut unknown_types = false;
    for allow in allow_list {
        let Some(allow) = allow.as_object() else {
            continue;
        };
        match allow.get("type").and_then(|v| v.as_str()) {
            Some("m.room_membership") => {
                if let Some(room_id) = allow.get("room_id").and_then(|v| v.as_str()) {
                    rooms.push(room_id.to_owned());
                }
            }
            Some(_) => unknown_types = true,
            None => {}
        }
    }
    Ok((rooms, unknown_types))
}

/// Is the user joined to any of `room_ids` (Synapse
/// `EventAuthHandler.is_user_in_rooms`)?
pub async fn is_user_in_rooms(ctx: &Ctx, room_ids: &[String], user_id: &str) -> Result<bool> {
    if room_ids.is_empty() {
        return Ok(false);
    }
    let joined = shitpost_data::repo::rooms::get_rooms_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?;
    Ok(room_ids.iter().any(|room| joined.contains(room)))
}

/// Synapse `EventAuthHandler.check_restricted_join_rules` (local-only): a
/// user who is neither joined nor invited may only join a restricted room
/// through membership in an `allow`-listed room.
///
/// Unknown `allow` rule types cannot be evaluated without a remote authoriser,
/// so they surface as `400 M_UNABLE_TO_AUTHORISE_JOIN` (the seam) rather than
/// a plain refusal. Everything else fails `403` with Synapse's message.
pub async fn check_restricted_join_rules(
    ctx: &Ctx,
    state_ids: &StateMap<String>,
    rules: &RoomVersionRules,
    user_id: &str,
    prev_membership: Option<&str>,
) -> Result<()> {
    // If the member is invited or currently joined, then nothing to do.
    if matches!(prev_membership, Some("join") | Some("invite")) {
        return Ok(());
    }
    // Not a restricted room: the standard join rules apply later (ruma's
    // state-dependent auth checks catch e.g. invite-only rooms).
    if !has_restricted_join_rules(ctx, state_ids, rules).await? {
        return Ok(());
    }
    let (allowed_rooms, unknown_types) = get_rooms_that_allow_join(ctx, state_ids).await?;
    if is_user_in_rooms(ctx, &allowed_rooms, user_id).await? {
        return Ok(());
    }
    if unknown_types {
        return Err(custom_code_error(
            http::StatusCode::BAD_REQUEST,
            "M_UNABLE_TO_AUTHORISE_JOIN",
            format!("Unable to check if {user_id} is in allowed rooms."),
        ));
    }
    Err(ApiError::forbidden(
        "You do not belong to any of the required rooms/spaces to join this room.",
    ))
}

/// Synapse `EventAuthHandler.get_user_which_could_invite`: a local, joined
/// user with the power to issue invites — the authoriser recorded in
/// `join_authorised_via_users_server` for a restricted join.
pub async fn get_user_which_could_invite(
    ctx: &Ctx,
    room_id: &str,
    state_ids: &StateMap<String>,
) -> Result<String> {
    let power_levels = state_content(ctx, state_ids, "m.room.power_levels", "")
        .await?
        .unwrap_or_default();
    let users_default = power_levels
        .get("users_default")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let invite_level = power_levels
        .get("invite")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let users = power_levels
        .get("users")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    let create = state_content(ctx, state_ids, "m.room.create", "")
        .await?
        .unwrap_or_default();
    let creator = match create.get("creator").and_then(|v| v.as_str()) {
        Some(creator) => creator.to_owned(),
        None => {
            // Room v11+ identifies the creator by the create event's sender.
            match state_ids.get(&("m.room.create".to_owned(), String::new())) {
                Some(event_id) => shitpost_data::repo::events::get_event(&ctx.database, event_id)
                    .await
                    .map_err(db)?
                    .map(|stored| stored.event.sender().to_string())
                    .unwrap_or_default(),
                None => String::new(),
            }
        }
    };

    let mut candidates: Vec<String> = Vec::new();
    for ((event_type, state_key), event_id) in state_ids {
        if event_type != "m.room.member" {
            continue;
        }
        let Some(member) = state_content_by_id(ctx, event_id).await? else {
            continue;
        };
        if member.get("membership").and_then(|v| v.as_str()) != Some("join") {
            continue;
        }
        // The creator is privileged (MSC4289 / room v12 rule; harmless on
        // earlier versions where the creator sits in the users map anyway).
        if state_key == &creator {
            candidates.push(state_key.clone());
            continue;
        }
        let level = users
            .get(state_key)
            .and_then(|v| v.as_i64())
            .unwrap_or(users_default);
        if level >= invite_level {
            candidates.push(state_key.clone());
        }
    }
    candidates.sort();

    let local_users = shitpost_data::repo::rooms::get_local_users_in_room(&ctx.database, room_id)
        .await
        .map_err(db)?;
    let local: std::collections::HashSet<String> = local_users.into_iter().collect();
    if let Some(user) = candidates.iter().find(|user| local.contains(*user)) {
        return Ok(user.clone());
    }

    // No local user can invite (the room is remote to this server). Ask a
    // remote joined server what its own state says, and authorise through a
    // user it hosts: `join_authorised_via_users_server` must be a resident.
    if let Some(user) =
        remote_user_which_could_invite(ctx, room_id, state_ids, &local, &creator).await?
    {
        return Ok(user);
    }

    Err(custom_code_error(
        http::StatusCode::BAD_REQUEST,
        "M_UNABLE_TO_GRANT_JOIN",
        "Unable to find a user which could issue an invite",
    ))
}

/// Synapse's remote half of `get_user_which_could_invite`: pick joined
/// servers from `state_ids` (plus the room's own server), fetch a remote
/// server's current state over federation, and return a user hosted there
/// whose power level reaches `invite`.
async fn remote_user_which_could_invite(
    ctx: &Ctx,
    room_id: &str,
    state_ids: &StateMap<String>,
    local_users: &std::collections::HashSet<String>,
    _creator: &str,
) -> Result<Option<String>> {
    let local_server = ctx.config.server_name.as_str();
    let mut servers: Vec<String> = Vec::new();
    for ((event_type, state_key), event_id) in state_ids {
        if event_type != "m.room.member" || local_users.contains(state_key) {
            continue;
        }
        let is_join = state_content_by_id(ctx, event_id)
            .await?
            .and_then(|member| member.get("membership").cloned())
            .and_then(|membership| membership.as_str().map(|value| value == "join"))
            .unwrap_or(false);
        if !is_join {
            continue;
        }
        let Ok(user) = state_key.parse::<OwnedUserId>() else {
            continue;
        };
        let server = user.server_name().as_str().to_owned();
        if server != local_server && !servers.contains(&server) {
            servers.push(server);
        }
    }
    if let Ok(room_id) = room_id.parse::<OwnedRoomId>()
        && let Some(server) = room_id.server_name()
        && server.as_str() != local_server
        && !servers.contains(&server.as_str().to_owned())
    {
        servers.push(server.as_str().to_owned());
    }
    servers.sort();
    servers.truncate(MAX_AUTHORISER_SERVERS);

    let uri = format!(
        "/_matrix/federation/v1/state/{}",
        crate::directory::encode_component(room_id)
    );
    for server in servers {
        let (status, bytes) = match crate::directory::federation_get(ctx, &server, &uri).await {
            Ok(reply) => reply,
            Err(error) => {
                tracing::warn!(%room_id, %server, %error, "remote authoriser state");
                continue;
            }
        };
        if status != 200 {
            tracing::info!(%room_id, %server, %status, "remote authoriser state");
            continue;
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let Some(pdus) = value.get("pdus").and_then(|pdus| pdus.as_array()) else {
            continue;
        };
        if let Some(user) = authoriser_from_state(pdus, &server) {
            return Ok(Some(user));
        }
    }
    Ok(None)
}

/// Highest-power joined user hosted on `server`, honouring the remote state's
/// power levels. Returns `None` when no hosted user reaches the invite level.
fn authoriser_from_state(pdus: &[serde_json::Value], server: &str) -> Option<String> {
    let event = |event_type: &str| {
        pdus.iter().find(|pdu| {
            pdu.get("type").and_then(|value| value.as_str()) == Some(event_type)
                && pdu.get("state_key").and_then(|value| value.as_str()) == Some("")
        })
    };
    let power_levels = event("m.room.power_levels")
        .and_then(|pdu| pdu.get("content"))
        .and_then(|content| content.as_object());
    let users_default = power_levels
        .and_then(|content| content.get("users_default"))
        .and_then(|value| value.as_i64())
        .unwrap_or(0);
    let invite_level = power_levels
        .and_then(|content| content.get("invite"))
        .and_then(|value| value.as_i64())
        .unwrap_or(0);
    let users = power_levels
        .and_then(|content| content.get("users"))
        .and_then(|value| value.as_object());
    let creator = event("m.room.create")
        .and_then(|pdu| {
            pdu.get("content")
                .and_then(|content| content.get("creator"))
                .and_then(|value| value.as_str())
                .or_else(|| pdu.get("sender").and_then(|value| value.as_str()))
        })
        .unwrap_or("");

    let mut best: Option<(i64, String)> = None;
    for pdu in pdus {
        if pdu.get("type").and_then(|value| value.as_str()) != Some("m.room.member") {
            continue;
        }
        let Some(user) = pdu.get("state_key").and_then(|value| value.as_str()) else {
            continue;
        };
        let Ok(parsed) = user.parse::<OwnedUserId>() else {
            continue;
        };
        if parsed.server_name().as_str() != server {
            continue;
        }
        if pdu
            .get("content")
            .and_then(|content| content.get("membership"))
            .and_then(|value| value.as_str())
            != Some("join")
        {
            continue;
        }
        let level = if user == creator {
            i64::MAX
        } else {
            users
                .and_then(|users| users.get(user))
                .and_then(|value| value.as_i64())
                .unwrap_or(users_default)
        };
        if level < invite_level {
            continue;
        }
        if best.as_ref().is_none_or(|(best_level, best_user)| {
            level > *best_level || (level == *best_level && user < best_user.as_str())
        }) {
            best = Some((level, user.to_owned()));
        }
    }
    best.map(|(_, user)| user)
}

/// Content of the current state event at `(event_type, state_key)`.
async fn state_content(
    ctx: &Ctx,
    state_ids: &StateMap<String>,
    event_type: &str,
    state_key: &str,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>> {
    let Some(event_id) = state_ids.get(&(event_type.to_owned(), state_key.to_owned())) else {
        return Ok(None);
    };
    state_content_by_id(ctx, event_id).await
}

/// Content of one stored event, as a plain JSON object.
async fn state_content_by_id(
    ctx: &Ctx,
    event_id: &str,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>> {
    let Some(event) = shitpost_data::repo::events::get_event(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    Ok(Some(event_content(&event.event)))
}

// ---------------------------------------------------------------------------
// auth chains (Synapse event_federation.get_auth_chain_ids)
// ---------------------------------------------------------------------------

/// Transitive auth chain of `event_ids`, sorted for stable responses.
///
/// `include_given` keeps the inputs in the result; the federation endpoints
/// (`/event_auth`, `/state`, `/state_ids`) pass `false` because the event or
/// the state itself is returned separately.
pub async fn auth_chain(
    ctx: &Ctx,
    event_ids: &[String],
    include_given: bool,
) -> Result<Vec<String>> {
    let mut ids =
        shitpost_data::repo::rooms::get_auth_chain(&ctx.database, event_ids, include_given)
            .await
            .map_err(db)?;
    let mut out: Vec<String> = ids.drain().collect();
    out.sort();
    Ok(out)
}

/// Auth chain of every event in a state map, excluding the state events
/// themselves (the `auth_chain` half of `/state` and `/send_join`).
pub async fn auth_chain_for_state(ctx: &Ctx, state: &StateMap<String>) -> Result<Vec<String>> {
    let ids: Vec<String> = state.values().cloned().collect();
    auth_chain(ctx, &ids, false).await
}

// ---------------------------------------------------------------------------
// policy servers (spec server-server "Policy Servers", added v1.18)
// ---------------------------------------------------------------------------

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD_NO_PAD
}

/// The room's active policy server and the ed25519 key embedded in its
/// `m.room.policy` event: `(server, base64 public key)`.
///
/// Active means the content is valid (`via` string, `public_keys.ed25519`
/// string) and `via` has a joined user in current state.
async fn policy_server(ctx: &Ctx, room_id: &str) -> Result<Option<(String, String)>> {
    let Some(policy_id) = shitpost_data::repo::state::get_current_state_event_id(
        &ctx.database,
        room_id,
        "m.room.policy",
        "",
    )
    .await
    .map_err(db)?
    else {
        return Ok(None);
    };
    let Some(stored) = shitpost_data::repo::events::get_event(&ctx.database, policy_id.as_str())
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let content = event_content(&stored.event);
    let Some(via) = content.get("via").and_then(|value| value.as_str()) else {
        return Ok(None);
    };
    let Some(key) = content
        .get("public_keys")
        .and_then(|keys| keys.get("ed25519"))
        .and_then(|value| value.as_str())
    else {
        return Ok(None);
    };
    let state = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    for ((event_type, state_key), event_id) in &state {
        if event_type != "m.room.member" {
            continue;
        }
        let Some(member) = state_content_by_id(ctx, event_id.as_str()).await? else {
            continue;
        };
        if member.get("membership").and_then(|value| value.as_str()) != Some("join") {
            continue;
        }
        if state_key
            .parse::<OwnedUserId>()
            .is_ok_and(|user| user.server_name() == via)
        {
            return Ok(Some((via.to_owned(), key.to_owned())));
        }
    }
    Ok(None)
}

/// The sig-able payloads for one PDU: redacted for the room version and the
/// full canonical form (the same two payloads PDU signatures accept).
fn signing_payloads(pdu: &serde_json::Value, rules: &RoomVersionRules) -> Result<Vec<Vec<u8>>> {
    let mut unsigned = pdu.clone();
    if let Some(object) = unsigned.as_object_mut() {
        object.remove("signatures");
        object.remove("unsigned");
    }
    let canonical: ruma::canonical_json::CanonicalJsonObject =
        serde_json::from_value(unsigned).map_err(|error| ApiError::bad_json(error.to_string()))?;
    let redacted = ruma::canonical_json::RedactingSerializer::new()
        .rules(&rules.redaction)
        .serialize(&canonical)
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    // The redaction keep-list predates MSC4242; `prev_state_events` rides on
    // both the event and the payload the sender signs.
    let redacted = match canonical.get("prev_state_events") {
        Some(keep) => {
            let mut parsed: ruma::canonical_json::CanonicalJsonObject =
                serde_json::from_str(&redacted)
                    .map_err(|error| ApiError::bad_json(error.to_string()))?;
            parsed.insert("prev_state_events".to_owned(), keep.clone());
            ruma::signatures::to_canonical_json_string_for_signing(&parsed)
                .map_err(|error| ApiError::bad_json(error.to_string()))?
        }
        None => redacted,
    };
    let full = ruma::signatures::to_canonical_json_string_for_signing(&canonical)
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    Ok(vec![redacted.as_bytes().to_vec(), full.as_bytes().to_vec()])
}

/// Soft-fail hook: does this PDU carry a valid policy-server signature when
/// the room has a policy server enabled?
///
/// `true` means recommended (or no policy server is active); `false` means the
/// event should be persisted as soft-failed. `m.room.policy` with an empty
/// state key is exempt by spec.
pub async fn policy_accepts(
    ctx: &Ctx,
    pdu: &serde_json::Value,
    rules: &RoomVersionRules,
) -> Result<bool> {
    if pdu["type"].as_str() == Some("m.room.policy") && pdu["state_key"].as_str() == Some("") {
        return Ok(true);
    }
    let Some(room_id) = pdu["room_id"].as_str() else {
        return Ok(true);
    };
    let Some((server, key)) = policy_server(ctx, room_id).await? else {
        return Ok(true);
    };
    let Some(signature) = pdu["signatures"]
        .get(&server)
        .and_then(|signatures| signatures.get("ed25519:policy_server"))
        .and_then(|value| value.as_str())
    else {
        return Ok(false);
    };
    let Ok(public) = b64().decode(key) else {
        return Ok(false);
    };
    let payloads = signing_payloads(pdu, rules)?;
    Ok(payloads.iter().any(|payload| {
        shitpost_cluster::signer::verify_signature(&public, payload, signature).is_ok()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        db.execute_unprepared(include_str!(
            "../../shitpost-data/src/migrations/0150_accounts_experimental.sql"
        ))
        .await
        .unwrap();
        db
    }

    async fn test_ctx() -> Ctx {
        Ctx::new(shitpost_core::Config::default(), test_db().await)
            .await
            .unwrap()
    }

    fn body(error: &ApiError) -> serde_json::Value {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => value.clone(),
            _ => serde_json::Value::Null,
        }
    }

    #[tokio::test]
    async fn msc3848_extension_follows_the_switch_and_override() {
        let mut ctx = test_ctx().await;
        let error = not_joined(&ctx, "@a:example.org", "!r:example.org").await;
        assert_eq!(body(&error)["errcode"], serde_json::json!("M_FORBIDDEN"));
        assert!(
            body(&error)
                .get("org.matrix.msc3848.unstable.errcode")
                .is_none()
        );

        ctx.config.msc3848_enabled = true;
        let error = not_joined(&ctx, "@a:example.org", "!r:example.org").await;
        assert_eq!(
            body(&error)["org.matrix.msc3848.unstable.errcode"],
            serde_json::json!("ORG.MATRIX.MSC3848.NOT_JOINED")
        );

        // A per-user row turns it on while the global switch is off.
        ctx.config.msc3848_enabled = false;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@a:example.org', 'org.matrix.msc3848', TRUE)",
            )
            .await
            .unwrap();
        let error = not_joined(&ctx, "@a:example.org", "!r:example.org").await;
        assert_eq!(
            body(&error)["org.matrix.msc3848.unstable.errcode"],
            serde_json::json!("ORG.MATRIX.MSC3848.NOT_JOINED")
        );
    }
}
