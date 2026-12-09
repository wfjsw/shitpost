//! MSC4186 simplified sliding sync — `POST /_matrix/client/v4/sync`.
//!
//! The request and response bodies are local serde structs: ruma's v5 types put
//! `pos`/`timeout`/`set_presence` in the query string and have the wrong
//! `range`/`required_state`/`stripped_state` shapes, so they cannot parse this
//! body. Only ruma vocabulary that is stable (timeline/state event raws,
//! `ErrorKind::UnknownPos`, room ids) is reused.
//!
//! A connection is `(user_id, device_id, conn_id)`; `pos` names one generation
//! and is only accepted from the user and device it was issued to. Every
//! response mints a fresh opaque `pos`. Room data is a delta against the
//! connection's per-room baseline: only rooms whose latest event moved, whose
//! combined config expanded, or whose prior fields changed are emitted, and only
//! changed fields are included. `initial:true` marks the first emission.
//!
//! List membership is the user's current room set (joined/invited/knocked/
//! kicked/banned, plus already-sent self-leaves), ordered by latest received
//! event. `count` is computed before the range slice.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::Json;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::error::ErrorKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shitpost_core::types::{StateFilter, StoredEvent};
use shitpost_core::{ApiError, Result, RoomStreamToken, StreamToken};
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;
use crate::message::{UnsignedExtras, wire_stored};
use crate::visibility;

/// MSC4186 caps lists and subscriptions at 100 each.
const MAX_LISTS: usize = 100;
const MAX_SUBSCRIPTIONS: usize = 100;
/// Hard per-room timeline cap, as allowed for servers by the MSC.
const MAX_TIMELINE_LIMIT: u32 = 100;
/// Default to-device page size of the extension.
const DEFAULT_TO_DEVICE_LIMIT: u64 = 100;
const MAX_TO_DEVICE_LIMIT: u64 = 500;
/// Minimum connection lifetime, regardless of the configured max timeout.
const MIN_CONNECTION_TTL_MS: i64 = 5 * 60 * 1000;
const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Marker `ListRow` that carries the connection's device-list cursor inside the
/// fixed snapshot shape, so the E2EE extension resumes where the client left
/// off without widening the snapshot type.
const DEVICE_LIST_MARKER: &str = "\u{1f}e2ee";

// ---------------------------------------------------------------------------
// request
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Request {
    pos: Option<String>,
    conn_id: Option<String>,
    timeout: Option<u64>,
    set_presence: Option<String>,
    lists: BTreeMap<String, ListConfig>,
    room_subscriptions: BTreeMap<String, RoomSubscription>,
    extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct ListConfig {
    timeline_limit: u64,
    required_state: RequiredStateRequest,
    #[serde(default)]
    range: Option<[i64; 2]>,
    #[serde(default)]
    filters: RoomFilter,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct RoomSubscription {
    timeline_limit: u64,
    required_state: RequiredStateRequest,
}

/// MSC4186 `RequiredStateRequest`: `include` and `exclude` are lists of
/// `{type?, state_key?}`; `{}` is the wildcard. Both sides omitted mean "no
/// state" / "exclude nothing".
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct RequiredStateRequest {
    include: Vec<RequiredState>,
    exclude: Vec<RequiredState>,
    lazy_members: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(default)]
struct RequiredState {
    #[serde(rename = "type")]
    event_type: Option<String>,
    state_key: Option<String>,
}

impl RequiredState {
    fn wildcard(&self) -> bool {
        self.event_type.is_none() && self.state_key.is_none()
    }

    fn matches(&self, event_type: &str, state_key: &str) -> bool {
        match (&self.event_type, &self.state_key) {
            (None, None) => true,
            (Some(t), None) => t == event_type,
            (None, Some(k)) => k == state_key,
            (Some(t), Some(k)) => t == event_type && k == state_key,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct RoomFilter {
    is_dm: Option<bool>,
    spaces: Option<Vec<String>>,
    is_encrypted: Option<bool>,
    is_invited: Option<bool>,
    room_types: Option<Vec<Option<String>>>,
    not_room_types: Option<Vec<Option<String>>>,
    tags: Option<Vec<String>>,
    not_tags: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct ToDeviceExtension {
    enabled: bool,
    limit: Option<u64>,
    since: Option<String>,
}

impl ToDeviceExtension {
    fn since_pos(&self) -> Result<Option<i64>> {
        self.since
            .as_deref()
            .map(|since| {
                since.parse::<i64>().map_err(|_| {
                    ApiError::invalid_param("to_device extension: invalid `since` token")
                })
            })
            .transpose()
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(default)]
struct E2eeExtension {
    enabled: bool,
}

// ---------------------------------------------------------------------------
// response
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize)]
struct ResponseBody {
    pos: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    lists: Option<BTreeMap<String, ListResult>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rooms: Option<BTreeMap<String, RoomResult>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extensions: Option<Value>,
}

#[derive(Debug, Serialize)]
struct ListResult {
    count: u64,
}

#[derive(Debug, Default, Serialize)]
struct RoomResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    bump_stamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    membership: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lists: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    initial: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    avatar: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    heroes: Option<Vec<Hero>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_dm: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required_state: Option<Vec<StateEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stripped_state: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeline: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limited: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_batch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expanded_timeline: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    num_live: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    joined_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invited_count: Option<i64>,
}

#[derive(Debug, Serialize)]
struct Hero {
    user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    displayname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    avatar_url: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum StateEntry {
    Event(Value),
    Stub(StateStub),
}

#[derive(Debug, Serialize)]
struct StateStub {
    #[serde(rename = "type")]
    event_type: String,
    state_key: String,
}

// ---------------------------------------------------------------------------
// validation
// ---------------------------------------------------------------------------

fn parse_request(body: &[u8]) -> Result<Request> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Request::default());
    }
    let request: Request = serde_json::from_slice(body)
        .map_err(|error| ApiError::bad_json(format!("request body: {error}")))?;
    validate(&request)?;
    Ok(request)
}

fn validate(request: &Request) -> Result<()> {
    if request.lists.len() > MAX_LISTS {
        return Err(ApiError::invalid_param(format!(
            "at most {MAX_LISTS} lists"
        )));
    }
    if request.room_subscriptions.len() > MAX_SUBSCRIPTIONS {
        return Err(ApiError::invalid_param(format!(
            "at most {MAX_SUBSCRIPTIONS} room subscriptions"
        )));
    }
    if let Some(presence) = &request.set_presence
        && !matches!(presence.as_str(), "online" | "offline" | "unavailable")
    {
        return Err(ApiError::invalid_param(format!(
            "unknown set_presence {presence:?}"
        )));
    }
    for (key, list) in &request.lists {
        validate_list_key(key)?;
        if let Some([lo, hi]) = list.range
            && lo > hi
        {
            return Err(ApiError::invalid_param(format!(
                "list {key:?} has range [{lo}, {hi}]"
            )));
        }
        validate_required_state(&list.required_state.include)?;
        validate_required_state(&list.required_state.exclude)?;
    }
    for (room_id, subscription) in &request.room_subscriptions {
        if room_id.is_empty() {
            return Err(ApiError::invalid_param("empty room subscription id"));
        }
        validate_required_state(&subscription.required_state.include)?;
        validate_required_state(&subscription.required_state.exclude)?;
    }
    Ok(())
}

fn validate_required_state(state: &[RequiredState]) -> Result<()> {
    for entry in state {
        if entry.event_type.as_deref() == Some("") {
            return Err(ApiError::invalid_param("empty required_state type"));
        }
    }
    Ok(())
}

/// List keys must follow the appendices' Opaque Identifier Grammar
/// (`[0-9A-Za-z._~-]`, 1-255 characters).
fn validate_list_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 255 {
        return Err(ApiError::invalid_param(format!(
            "list key {key:?} must be 1-255 characters"
        )));
    }
    if !key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(ApiError::invalid_param(format!(
            "list key {key:?} is not an opaque identifier"
        )));
    }
    Ok(())
}

fn timeline_limit(limit: u64) -> u32 {
    limit.min(u64::from(MAX_TIMELINE_LIMIT)) as u32
}

/// The combined config of one room across every list and subscription that
/// matched it: max limit, union of required state, and `lazy_members` iff some
/// config asks for lazy and none asks for full membership without lazy.
#[derive(Clone, Debug, Default)]
struct Selection {
    lists: BTreeSet<String>,
    timeline_limit: u64,
    required_state: Vec<RequiredState>,
    exclude: Vec<RequiredState>,
    lazy: bool,
    has_full_membership: bool,
}

impl Selection {
    fn merge(&mut self, list: Option<&str>, config: &ListConfig) {
        if let Some(list) = list {
            self.lists.insert(list.to_owned());
        }
        self.timeline_limit = self.timeline_limit.max(config.timeline_limit);
        for entry in &config.required_state.include {
            if !self.required_state.contains(entry) {
                self.required_state.push(entry.clone());
            }
        }
        for entry in &config.required_state.exclude {
            if !self.exclude.contains(entry) {
                self.exclude.push(entry.clone());
            }
        }
        self.lazy |= config.required_state.lazy_members;
        let full = config.required_state.include.iter().any(|entry| {
            entry.wildcard()
                || (entry.state_key.is_none()
                    && entry.event_type.as_deref() == Some("m.room.member"))
        });
        self.has_full_membership |= full;
    }

    fn lazy(&self) -> bool {
        self.lazy && !self.has_full_membership
    }

    fn config_hash(&self) -> String {
        let mut entries: Vec<(Option<String>, Option<String>)> = self
            .required_state
            .iter()
            .chain(self.exclude.iter())
            .map(|entry| (entry.event_type.clone(), entry.state_key.clone()))
            .collect();
        entries.sort();
        sha_hex(&format!(
            "{}\u{1f}{}\u{1f}{:?}",
            self.timeline_limit,
            self.lazy(),
            entries
        ))
    }
}

fn sha_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("operating system entropy source failed");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// positions and connections
// ---------------------------------------------------------------------------

struct Pos {
    connection_id: String,
    generation: i64,
}

fn encode_pos(connection_id: &str, generation: i64) -> String {
    format!("{connection_id}.{generation}.{}", random_hex())
}

fn decode_pos(pos: &str) -> Option<Pos> {
    let mut parts = pos.split('.');
    let connection_id = parts.next()?;
    let generation = parts.next()?.parse().ok()?;
    let random = parts.next()?;
    if connection_id.is_empty() || random.is_empty() || parts.next().is_some() {
        return None;
    }
    Some(Pos {
        connection_id: connection_id.to_owned(),
        generation,
    })
}

fn unknown_pos() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorKind::UnknownPos,
        "Unknown or expired pos",
    )
}

/// Does `token` have the shape of a sliding-sync `pos`
/// (`connection_id.generation.random`)? StreamTokens join their fields with
/// `_`, so a dotted, underscore-free token is unambiguous.
pub(crate) fn is_pos(token: &str) -> bool {
    if token.contains('_') {
        return false;
    }
    let mut parts = token.split('.');
    let (Some(connection_id), Some(generation), Some(random), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !connection_id.is_empty() && generation.parse::<i64>().is_ok() && !random.is_empty()
}

/// Resolve a `pos` to the stream position it stands for, for `/messages` and
/// `/relations` `from`/`to`. Ownership is user **and** device and the token
/// only names its own connection generation, so a foreign or stale token is
/// rejected instead of silently paginating from another connection.
pub(crate) async fn pos_to_stream_token(
    ctx: &Ctx,
    user_id: &str,
    device_id: &str,
    pos: &str,
) -> Result<StreamToken> {
    let parsed = decode_pos(pos).ok_or_else(unknown_pos)?;
    let connection =
        shitpost_data::repo::sliding_sync::get_connection(&ctx.database, &parsed.connection_id)
            .await
            .map_err(crate::sync::db)?
            .ok_or_else(unknown_pos)?;
    let now = shitpost_data::repo::sliding_sync::now_ms();
    if connection.user_id != user_id
        || connection.device_id != device_id
        || connection.generation != parsed.generation
        || connection.expires_ts <= now
    {
        return Err(unknown_pos());
    }
    let snapshot =
        shitpost_data::repo::sliding_sync::get_snapshot(&ctx.database, &parsed.connection_id, pos)
            .await
            .map_err(crate::sync::db)?
            .ok_or_else(unknown_pos)?;
    Ok(StreamToken {
        room_key: RoomStreamToken::live(snapshot.frontier),
        ..Default::default()
    })
}

/// The live connection a `conn_id` already names, if any. `conn_id` is unique
/// per user and device: an initial request that carries one resumes that
/// connection instead of starting a second one.
async fn connection_for_conn_id(
    ctx: &Ctx,
    user_id: &str,
    device_id: &str,
    conn_id: &str,
    now: i64,
) -> Result<Option<shitpost_data::repo::sliding_sync::Connection>> {
    use shitpost_data::sea_orm::ConnectionTrait;
    let row = ctx
        .database
        .query_one_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            "SELECT connection_id FROM sliding_sync_connections \
             WHERE user_id = ? AND device_id = ? AND conn_id = ? AND expires_ts > ? \
             ORDER BY generation DESC LIMIT 1",
            vec![
                user_id.to_owned().into(),
                device_id.to_owned().into(),
                conn_id.to_owned().into(),
                now.into(),
            ],
        ))
        .await
        .map_err(crate::sync::db)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let connection_id: String = row.try_get("", "connection_id").map_err(crate::sync::db)?;
    shitpost_data::repo::sliding_sync::get_connection(&ctx.database, &connection_id)
        .await
        .map_err(crate::sync::db)
}

/// Resolve the request's connection, creating a generation when `pos` is
/// absent. Ownership is user **and** device; an expired or foreign token is
/// `M_UNKNOWN_POS`.
async fn resolve_connection(
    ctx: &Ctx,
    user_id: &str,
    device_id: &str,
    request: &Request,
) -> Result<shitpost_data::repo::sliding_sync::Connection> {
    let now = shitpost_data::repo::sliding_sync::now_ms();
    shitpost_data::repo::sliding_sync::reap_expired(&ctx.database, now)
        .await
        .map_err(crate::sync::db)?;
    if let Some(raw) = &request.pos {
        let pos = decode_pos(raw).ok_or_else(unknown_pos)?;
        let connection =
            shitpost_data::repo::sliding_sync::get_connection(&ctx.database, &pos.connection_id)
                .await
                .map_err(crate::sync::db)?
                .ok_or_else(unknown_pos)?;
        if connection.user_id != user_id
            || connection.device_id != device_id
            || connection.generation != pos.generation
            || connection.conn_id != request.conn_id.as_deref().unwrap_or_default()
            || connection.expires_ts <= now
        {
            return Err(unknown_pos());
        }
        return Ok(connection);
    }

    // An initial request starts a new connection for its `conn_id`: only one
    // generation is live per key, and positions from the replaced generation
    // become unknown rather than silently sharing a new baseline.
    let conn_id = request.conn_id.clone().unwrap_or_default();
    if let Some(connection) = connection_for_conn_id(ctx, user_id, device_id, &conn_id, now).await?
    {
        shitpost_data::repo::sliding_sync::delete_connection(
            &ctx.database,
            &connection.connection_id,
        )
        .await
        .map_err(crate::sync::db)?;
    }

    let max_connections = ctx.config.sliding_sync.max_connections;
    let live =
        shitpost_data::repo::sliding_sync::count_connections(&ctx.database, user_id, device_id)
            .await
            .map_err(crate::sync::db)?;
    if max_connections > 0 && live >= max_connections {
        shitpost_data::repo::sliding_sync::evict_oldest(
            &ctx.database,
            user_id,
            device_id,
            live + 1 - max_connections,
        )
        .await
        .map_err(crate::sync::db)?;
    }
    let connection_id = random_hex();
    let expires = expires_at(ctx, now);
    let generation = shitpost_data::repo::sliding_sync::create_connection(
        &ctx.database,
        &connection_id,
        user_id,
        device_id,
        &conn_id,
        now,
        expires,
    )
    .await
    .map_err(crate::sync::db)?;
    Ok(shitpost_data::repo::sliding_sync::Connection {
        connection_id,
        user_id: user_id.to_owned(),
        device_id: device_id.to_owned(),
        conn_id,
        generation,
        frontier: 0,
        to_device_pos: 0,
        expires_ts: expires,
    })
}

fn expires_at(ctx: &Ctx, now: i64) -> i64 {
    let ttl =
        (ctx.config.sliding_sync.max_timeout.as_millis() as i64 * 10).max(MIN_CONNECTION_TTL_MS);
    now + ttl
}

// ---------------------------------------------------------------------------
// handler
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v4/sync` and the unstable alias.
pub async fn sync(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = crate::sync::authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    // MSC3575's simplified endpoint is per-user gated: a row beats the
    // server-wide default in both directions.
    if !crate::experimental_features::enabled(
        &ctx.database,
        &user_id,
        "org.matrix.simplified_msc3575",
        ctx.config.sliding_sync.enabled,
    )
    .await?
    {
        return Err(ApiError::not_found("sliding sync is disabled"));
    }
    // A missing device has no connection key of its own; appservice-only
    // callers use the empty device, which is still distinct from any real one.
    let device_id = session
        .device_id
        .as_ref()
        .map(|device| device.to_string())
        .unwrap_or_default();

    let parsed = parse_request(request.body())?;
    let mut connection = resolve_connection(ctx, &user_id, &device_id, &parsed).await?;
    let snapshot = if let Some(pos) = parsed.pos.as_deref() {
        let snapshot = shitpost_data::repo::sliding_sync::get_snapshot(
            &ctx.database,
            &connection.connection_id,
            pos,
        )
        .await
        .map_err(crate::sync::db)?
        .ok_or_else(unknown_pos)?;
        connection.frontier = snapshot.frontier;
        connection.to_device_pos = snapshot.to_device_pos;
        snapshot
    } else {
        shitpost_data::repo::sliding_sync::Snapshot::default()
    };
    let baseline: HashMap<String, shitpost_data::repo::sliding_sync::ConnectionRoom> = snapshot
        .rooms
        .into_iter()
        .map(|room| (room.room_id.clone(), room))
        .collect();
    // The acknowledged device-list cursor rides in a marker list row.
    let device_list_pos = snapshot
        .lists
        .iter()
        .find(|row| row.list_key == DEVICE_LIST_MARKER)
        .and_then(|row| row.range_lo);

    // MSC4186: an omitted `set_presence` marks the client online; `offline`
    // and `unavailable` map to their presence states. Always applied so a
    // client that stops polling does not stay online.
    apply_sync_presence(
        ctx,
        &user_id,
        parsed.set_presence.as_deref().unwrap_or("online"),
    )
    .await?;

    let to_device = parsed
        .extensions
        .get("to_device")
        .cloned()
        .map(serde_json::from_value::<ToDeviceExtension>)
        .transpose()
        .map_err(|error| ApiError::invalid_param(format!("to_device extension: {error}")))?;
    let e2ee = parsed
        .extensions
        .get("e2ee")
        .cloned()
        .map(serde_json::from_value::<E2eeExtension>)
        .transpose()
        .map_err(|error| ApiError::invalid_param(format!("e2ee extension: {error}")))?;

    let timeout = parsed
        .timeout
        .unwrap_or(0)
        .min(ctx.config.sliding_sync.max_timeout.as_millis() as u64);
    let frontier = if parsed.pos.is_some() {
        long_poll(ctx, &connection, timeout, to_device.as_ref()).await?
    } else {
        shitpost_data::repo::events::current_events_stream_token(&ctx.database)
            .await
            .map_err(crate::sync::db)?
    };

    let response = generate(
        ctx,
        &user_id,
        &mut connection,
        &parsed,
        frontier,
        to_device,
        e2ee,
        device_list_pos,
        &baseline,
    )
    .await?;
    let pos = encode_pos(&connection.connection_id, connection.generation);
    let now = shitpost_data::repo::sliding_sync::now_ms();
    let to_device_pos = response.1;
    shitpost_data::repo::sliding_sync::save_snapshot(
        &ctx.database,
        &connection.connection_id,
        &pos,
        &shitpost_data::repo::sliding_sync::Snapshot {
            frontier,
            to_device_pos,
            rooms: response.3,
            lists: response.2.clone(),
        },
        now,
    )
    .await
    .map_err(crate::sync::db)?;
    shitpost_data::repo::sliding_sync::touch_connection(
        &ctx.database,
        &connection.connection_id,
        now,
        expires_at(ctx, now),
        frontier,
        to_device_pos,
        &pos,
    )
    .await
    .map_err(crate::sync::db)?;

    let mut body = response.0;
    body.pos = pos;
    Ok(Json(
        serde_json::to_value(body)
            .map_err(|error| ApiError::internal_error(format!("response body: {error}")))?,
    )
    .into_response())
}

async fn apply_sync_presence(ctx: &Ctx, user_id: &str, presence: &str) -> Result<()> {
    let now = shitpost_data::repo::auth::now_ms();
    let update = shitpost_core::types::UserPresenceState {
        user_id: user_id.to_owned(),
        state: presence.to_owned(),
        last_active_ts: now,
        last_user_sync_ts: now,
        status_msg: None,
        currently_active: presence == "online",
    };
    let (_, token) = shitpost_data::repo::ephemeral::update_presence(
        &ctx.database,
        std::slice::from_ref(&update),
    )
    .await
    .map_err(crate::sync::db)?;
    crate::appservice::ephemeral::notify_presence(
        ctx,
        std::slice::from_ref(&update.user_id),
        token,
    )
    .await;
    // The live cache is optional (no Redis in tests / single process).
    if ctx.temp.is_available() {
        ctx.temp
            .set_presence_live(
                user_id,
                shitpost_ephemeral::PresenceLive {
                    last_active_ts: now as u64,
                    currently_active: presence == "online",
                },
                std::time::Duration::from_secs(30 * 60),
            )
            .await
            .map_err(|error| ApiError::internal_error(format!("presence: {error}")))?;
    }
    Ok(())
}

/// Wait until the events frontier or the to-device stream moves past the
/// connection's watermark, or the timeout elapses. Returns the current events
/// frontier regardless.
async fn long_poll(
    ctx: &Ctx,
    connection: &shitpost_data::repo::sliding_sync::Connection,
    timeout_ms: u64,
    to_device: Option<&ToDeviceExtension>,
) -> Result<i64> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    if timeout_ms == 0 {
        return shitpost_data::repo::events::current_events_stream_token(&ctx.database)
            .await
            .map_err(crate::sync::db);
    }
    let wants_to_device = to_device.is_some_and(|extension| extension.enabled);
    let to_device_from = match to_device {
        Some(extension) if extension.enabled => {
            extension.since_pos()?.unwrap_or(connection.to_device_pos)
        }
        _ => connection.to_device_pos,
    };
    let mut hint = ctx.notify.subscribe();
    loop {
        let frontier = shitpost_data::repo::events::current_events_stream_token(&ctx.database)
            .await
            .map_err(crate::sync::db)?;
        let to_device_token =
            shitpost_data::repo::to_device::get_to_device_stream_token(&ctx.database)
                .await
                .map_err(crate::sync::db)?;
        if frontier != connection.frontier || (wants_to_device && to_device_token > to_device_from)
        {
            return Ok(frontier);
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Ok(frontier);
        }
        tokio::select! {
            biased;
            _ = hint.recv() => {}
            _ = tokio::time::sleep(POLL_INTERVAL.min(deadline - now)) => {}
        }
    }
}

/// Build the response body and the new to-device cursor.
#[allow(clippy::too_many_arguments)]
async fn generate(
    ctx: &Ctx,
    user_id: &str,
    connection: &mut shitpost_data::repo::sliding_sync::Connection,
    request: &Request,
    frontier: i64,
    to_device: Option<ToDeviceExtension>,
    e2ee: Option<E2eeExtension>,
    device_list_pos: Option<i64>,
    baseline: &HashMap<String, shitpost_data::repo::sliding_sync::ConnectionRoom>,
) -> Result<(
    ResponseBody,
    i64,
    Vec<shitpost_data::repo::sliding_sync::ListRow>,
    Vec<shitpost_data::repo::sliding_sync::ConnectionRoom>,
)> {
    let dm_rooms: BTreeSet<String> =
        shitpost_data::repo::sliding_sync::direct_rooms(&ctx.database, user_id)
            .await
            .map_err(crate::sync::db)?
            .into_iter()
            .collect();
    let tags = shitpost_data::repo::account_data::get_tags_for_user(&ctx.database, user_id)
        .await
        .map_err(crate::sync::db)?;
    let mut spaces: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (parent, child) in shitpost_data::repo::sliding_sync::space_children(&ctx.database, user_id)
        .await
        .map_err(crate::sync::db)?
    {
        spaces.entry(parent).or_default().insert(child);
    }
    let mut metas: HashMap<String, shitpost_data::repo::sliding_sync::RoomMeta> = HashMap::new();

    // Eligible set. A self-leave stays only if this connection already sent the
    // room; a kick (someone else sent the leave) and a ban are always eligible.
    // An explicit room subscription can still keep a self-left room, so the
    // unfiltered list is kept too.
    let all_rooms = shitpost_data::repo::sliding_sync::eligible_rooms(&ctx.database, user_id)
        .await
        .map_err(crate::sync::db)?;
    let mut eligible = Vec::new();
    for room in &all_rooms {
        let self_leave =
            room.membership == "leave" && room.membership_sender.as_deref() == Some(user_id);
        if self_leave && !baseline.contains_key(&room.room_id) {
            continue;
        }
        eligible.push(room.clone());
    }

    // Filter each list and slice its range. A room can match several lists; the
    // selection merges their configs.
    let mut selections: BTreeMap<String, Selection> = BTreeMap::new();
    let mut list_results: BTreeMap<String, ListResult> = BTreeMap::new();
    for (key, list) in &request.lists {
        let mut matching = Vec::new();
        for room in &eligible {
            let meta = load_meta(ctx, &mut metas, &room.room_id).await?;
            if matches_filters(
                &list.filters,
                &room.room_id,
                &room.membership,
                meta,
                &dm_rooms,
                &tags,
                &spaces,
            ) {
                matching.push(room.room_id.clone());
            }
        }
        let count = matching.len() as u64;
        list_results.insert(key.clone(), ListResult { count });
        let (lo, hi) = match list.range {
            Some([lo, hi]) => (lo.max(0) as usize, hi.max(0) as usize),
            None => (0, matching.len().saturating_sub(1)),
        };
        for room_id in matching.iter().take(hi.saturating_add(1)).skip(lo) {
            let selection = selections.entry(room_id.clone()).or_default();
            selection.merge(Some(key), list);
        }
    }

    // Subscriptions match by id and do not appear in `lists`. An explicit
    // subscription keeps the room even when it is a self-leave the list set
    // dropped.
    for (room_id, subscription) in &request.room_subscriptions {
        if !all_rooms.iter().any(|room| &room.room_id == room_id) && !baseline.contains_key(room_id)
        {
            continue;
        }
        let config = ListConfig {
            timeline_limit: subscription.timeline_limit,
            required_state: subscription.required_state.clone(),
            range: None,
            filters: RoomFilter::default(),
        };
        selections
            .entry(room_id.clone())
            .or_default()
            .merge(None, &config);
    }

    let instances = crate::sync::stream_instances(ctx).await?;
    let mut rooms: BTreeMap<String, RoomResult> = BTreeMap::new();
    let mut writes = Vec::new();
    for (room_id, selection) in &selections {
        let Some(room) = all_rooms.iter().find(|room| &room.room_id == room_id) else {
            continue;
        };
        if let Some((result, write)) = build_room(
            ctx, user_id, connection, baseline, room, selection, frontier, &instances, &dm_rooms,
        )
        .await?
        {
            rooms.insert(room_id.clone(), result);
            writes.push(write);
        }
    }

    let mut new_baseline: HashMap<String, shitpost_data::repo::sliding_sync::ConnectionRoom> =
        baseline.clone();
    for write in &writes {
        shitpost_data::repo::sliding_sync::upsert_connection_room(
            &ctx.database,
            &connection.connection_id,
            &write.0,
            write.1.as_deref(),
        )
        .await
        .map_err(crate::sync::db)?;
        new_baseline.insert(write.0.room_id.clone(), write.0.clone());
    }

    for (room_id, previous) in baseline {
        if selections.contains_key(room_id)
            || previous
                .sent_lists
                .as_deref()
                .is_none_or(|lists| lists == "[]")
        {
            continue;
        }
        let mut cleared = previous.clone();
        cleared.sent_lists = Some("[]".to_owned());
        shitpost_data::repo::sliding_sync::upsert_connection_room(
            &ctx.database,
            &connection.connection_id,
            &cleared,
            None,
        )
        .await
        .map_err(crate::sync::db)?;
        new_baseline.insert(room_id.clone(), cleared);
        rooms.insert(
            room_id.clone(),
            RoomResult {
                lists: Some(Vec::new()),
                ..Default::default()
            },
        );
    }

    let mut lists_persist = Vec::new();
    for (key, list) in &request.lists {
        lists_persist.push(shitpost_data::repo::sliding_sync::ListRow {
            list_key: key.clone(),
            range_lo: list.range.map(|range| range[0]),
            range_hi: list.range.map(|range| range[1]),
            config_json: serde_json::to_string(list).unwrap_or_default(),
            filters_json: serde_json::to_string(&list.filters).ok(),
        });
    }
    shitpost_data::repo::sliding_sync::replace_lists(
        &ctx.database,
        &connection.connection_id,
        &lists_persist,
    )
    .await
    .map_err(crate::sync::db)?;

    let mut extensions = serde_json::Map::new();
    let mut device_list_cursor = None;
    if let Some(extension) = e2ee
        && extension.enabled
    {
        // Resolve device-list churn at the acknowledged cursor. A first sync
        // has no cursor and reports no `device_lists`.
        let mut value = serde_json::Map::new();
        if let Some(device_list_pos) = device_list_pos {
            let shared: BTreeSet<String> =
                shitpost_data::repo::rooms::get_users_who_share_room_with_user(
                    &ctx.database,
                    user_id,
                )
                .await
                .map_err(crate::sync::db)?
                .into_iter()
                .collect();
            let changed: Vec<String> =
                shitpost_data::repo::devices::get_user_ids_changed_on_device_list_stream(
                    &ctx.database,
                    device_list_pos,
                )
                .await
                .map_err(crate::sync::db)?
                .into_iter()
                .filter(|other| other != user_id && shared.contains(other))
                .collect();
            let left = shitpost_data::repo::devices::get_users_left_shared_rooms(
                &ctx.database,
                user_id,
                device_list_pos,
            )
            .await
            .map_err(crate::sync::db)?;
            value.insert(
                "device_lists".to_owned(),
                json!({ "changed": changed, "left": left }),
            );
        }
        let mut counts = BTreeMap::new();
        if !connection.device_id.is_empty() {
            for (algorithm, count) in shitpost_data::repo::keys::count_e2e_one_time_keys(
                &ctx.database,
                user_id,
                &connection.device_id,
            )
            .await
            .map_err(crate::sync::db)?
            {
                counts.insert(algorithm, i64::from(count.max(0)));
            }
        }
        value.insert("device_one_time_keys_count".to_owned(), json!(counts));
        let unused = if connection.device_id.is_empty() {
            Vec::new()
        } else {
            shitpost_data::repo::keys::get_e2e_unused_fallback_key_types(
                &ctx.database,
                user_id,
                &connection.device_id,
            )
            .await
            .map_err(crate::sync::db)?
        };
        value.insert("device_unused_fallback_key_types".to_owned(), json!(unused));
        extensions.insert("e2ee".to_owned(), Value::Object(value));
        // Acknowledge the cursor even without a room or to-device change, so
        // the next sync resumes from here. An idle connection advances it.
        device_list_cursor = Some(
            shitpost_data::repo::streams::stream_id_alloc::get_max_allocated(
                &ctx.database,
                shitpost_data::repo::devices::DEVICE_LISTS_STREAM,
            )
            .await
            .map_err(crate::sync::db)?,
        );
    }
    let mut to_device_pos = connection.to_device_pos;
    if let Some(extension) = to_device
        && extension.enabled
    {
        let from = extension.since_pos()?.unwrap_or(connection.to_device_pos);
        let to = shitpost_data::repo::to_device::get_to_device_stream_token(&ctx.database)
            .await
            .map_err(crate::sync::db)?;
        let limit = extension
            .limit
            .unwrap_or(DEFAULT_TO_DEVICE_LIMIT)
            .min(MAX_TO_DEVICE_LIMIT);
        let (events, last) = if let (Ok(user), Ok(device)) = (
            user_id.parse::<ruma::OwnedUserId>(),
            Ok::<_, ()>(ruma::OwnedDeviceId::from(connection.device_id.as_str())),
        ) {
            // An explicit since acknowledges everything through that token.
            // Unlike the sliding pos fallback, it may move backwards to retry
            // a lost response without being clamped to the latest cursor.
            if extension.since.is_some() {
                let txn = ctx.database.begin().await.map_err(crate::sync::db)?;
                shitpost_data::repo::to_device::delete_messages_for_device(
                    &txn, &user, &device, from,
                )
                .await
                .map_err(crate::sync::db)?;
                txn.commit().await.map_err(crate::sync::db)?;
            }
            shitpost_data::repo::to_device::get_messages_for_device(
                &ctx.database,
                &user,
                &device,
                from,
                to,
                limit,
            )
            .await
            .map_err(crate::sync::db)?
        } else {
            (Vec::new(), from)
        };
        to_device_pos = last.max(connection.to_device_pos);
        extensions.insert(
            "to_device".to_owned(),
            json!({
                "next_batch": to_device_pos.to_string(),
                "events": events.into_iter().map(Value::Object).collect::<Vec<_>>(),
            }),
        );
    }
    connection.to_device_pos = to_device_pos;
    // The cursor is persisted with the snapshot only; the list table keeps the
    // real list rows.
    if let Some(cursor) = device_list_cursor {
        lists_persist.push(shitpost_data::repo::sliding_sync::ListRow {
            list_key: DEVICE_LIST_MARKER.to_owned(),
            range_lo: Some(cursor),
            ..Default::default()
        });
    }

    let body = ResponseBody {
        pos: String::new(),
        lists: (!list_results.is_empty()).then_some(list_results),
        rooms: (!rooms.is_empty()).then_some(rooms),
        extensions: (!extensions.is_empty()).then_some(Value::Object(extensions)),
    };
    Ok((
        body,
        to_device_pos,
        lists_persist,
        new_baseline.into_values().collect(),
    ))
}

async fn load_meta<'a>(
    ctx: &Ctx,
    cache: &'a mut HashMap<String, shitpost_data::repo::sliding_sync::RoomMeta>,
    room_id: &str,
) -> Result<&'a shitpost_data::repo::sliding_sync::RoomMeta> {
    if !cache.contains_key(room_id) {
        let meta = shitpost_data::repo::sliding_sync::room_meta(&ctx.database, room_id)
            .await
            .map_err(crate::sync::db)?;
        cache.insert(room_id.to_owned(), meta);
    }
    Ok(&cache[room_id])
}

fn matches_filters(
    filter: &RoomFilter,
    room_id: &str,
    membership: &str,
    meta: &shitpost_data::repo::sliding_sync::RoomMeta,
    dm_rooms: &BTreeSet<String>,
    tags: &BTreeMap<String, BTreeMap<String, Value>>,
    spaces: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let is_dm = dm_rooms.contains(room_id);
    if let Some(want) = filter.is_dm
        && want != is_dm
    {
        return false;
    }
    if let Some(wanted) = &filter.spaces {
        if wanted.is_empty() {
            return false;
        }
        let direct = wanted.iter().any(|space| {
            spaces
                .get(space)
                .is_some_and(|children| children.contains(room_id))
        });
        if !direct {
            return false;
        }
    }
    if let Some(want) = filter.is_encrypted
        && want != meta.encryption.is_some()
    {
        return false;
    }
    if let Some(want) = filter.is_invited
        && want != (membership == "invite")
    {
        return false;
    }
    if let Some(types) = &filter.room_types
        && !types
            .iter()
            .any(|ty| ty.as_deref() == meta.room_type.as_deref())
    {
        return false;
    }
    if let Some(types) = &filter.not_room_types
        && types
            .iter()
            .any(|ty| ty.as_deref() == meta.room_type.as_deref())
    {
        return false;
    }
    let room_tags = tags.get(room_id);
    if let Some(wanted) = &filter.tags
        && !wanted
            .iter()
            .any(|tag| room_tags.is_some_and(|tags| tags.contains_key(tag)))
    {
        return false;
    }
    if let Some(denied) = &filter.not_tags
        && denied
            .iter()
            .any(|tag| room_tags.is_some_and(|tags| tags.contains_key(tag)))
    {
        return false;
    }
    true
}

/// One room's delta. `None` means nothing changed. The write is the new
/// baseline plus its state hash.
#[allow(clippy::too_many_arguments)]
async fn build_room(
    ctx: &Ctx,
    user_id: &str,
    connection: &shitpost_data::repo::sliding_sync::Connection,
    baseline: &HashMap<String, shitpost_data::repo::sliding_sync::ConnectionRoom>,
    room: &shitpost_data::repo::sliding_sync::EligibleRoom,
    selection: &Selection,
    frontier: i64,
    instances: &shitpost_core::StreamInstances,
    dm_rooms: &BTreeSet<String>,
) -> Result<
    Option<(
        RoomResult,
        (
            shitpost_data::repo::sliding_sync::ConnectionRoom,
            Option<String>,
        ),
    )>,
> {
    let previous = baseline.get(&room.room_id);
    let config_hash = selection.config_hash();
    let meta = shitpost_data::repo::sliding_sync::room_meta(&ctx.database, &room.room_id)
        .await
        .map_err(crate::sync::db)?;
    let is_dm = dm_rooms.contains(&room.room_id);
    let is_joined = room.membership == "join";
    let lists_json = serde_json::to_string(&selection.lists.iter().collect::<Vec<_>>())
        .unwrap_or_else(|_| "[]".to_owned());

    let mut result = RoomResult::default();
    let mut changed = previous.is_none();
    if let Some(previous) = previous {
        changed |= room.latest_stream > previous.last_sent_stream
            || previous.config_hash.as_deref() != Some(config_hash.as_str())
            || previous.sent_membership.as_deref() != Some(room.membership.as_str())
            || previous.sent_name != meta.name
            || previous.sent_avatar != meta.avatar
            || previous.sent_is_dm != Some(is_dm)
            || previous.sent_lists.as_deref() != Some(lists_json.as_str());
    }

    // The timeline is read before required state: lazy membership targets the
    // batch's senders, and a limit increase must replay history.
    let limit = timeline_limit(selection.timeline_limit);
    let limit_expanded = previous.is_some_and(|previous| {
        u64::from(limit) > u64::try_from(previous.sent_timeline).unwrap_or(0)
    });
    let (timeline, limited, prev_batch, lazy_keys, live) = if is_joined {
        timeline(
            ctx,
            user_id,
            room,
            previous,
            limit_expanded,
            frontier,
            instances,
            limit,
        )
        .await?
    } else {
        (Vec::new(), false, None, Vec::new(), 0)
    };

    // Required state is computed before the emit decision: a state change is
    // itself a reason to emit.
    let mut state_entries = Vec::new();
    let mut state_hash = None;
    let mut sent_state = None;
    if is_joined {
        let (entries, hash, map, state_changed) =
            state_delta(ctx, user_id, room, selection, previous, &lazy_keys, limited).await?;
        changed |= state_changed;
        state_entries = entries;
        state_hash = Some(hash);
        sent_state = Some(map);
    }

    if !changed {
        return Ok(None);
    }

    let initial = previous.is_none() || !previous.is_some_and(|room| room.sent_initial);
    if initial {
        result.initial = Some(true);
    }
    result.membership = Some(room.membership.clone());
    if !selection.lists.is_empty()
        || previous
            .and_then(|previous| previous.sent_lists.as_deref())
            .is_some_and(|lists| lists != "[]")
    {
        result.lists = Some(selection.lists.iter().cloned().collect());
    }
    result.bump_stamp = Some(if is_joined {
        shitpost_data::repo::sliding_sync::proper_bump(&ctx.database, &room.room_id)
            .await
            .map_err(crate::sync::db)?
    } else {
        room.membership_stream
    });

    if is_joined {
        let counts = shitpost_data::repo::rooms::get_member_counts(&ctx.database, &room.room_id)
            .await
            .map_err(crate::sync::db)?;
        result.joined_count = Some(*counts.get("join").unwrap_or(&0));
        result.invited_count = Some(*counts.get("invite").unwrap_or(&0));
        if initial || previous.is_some_and(|previous| previous.sent_name != meta.name) {
            result.name = Some(meta.name.clone());
        }
        if initial || previous.is_some_and(|previous| previous.sent_avatar != meta.avatar) {
            result.avatar = Some(meta.avatar.clone());
        }
        if initial || previous.is_some_and(|previous| previous.sent_is_dm != Some(is_dm)) {
            result.is_dm = Some(is_dm);
        }
        if meta.name.is_none()
            && (initial || previous.is_some_and(|previous| previous.sent_name.is_some()))
        {
            let heroes = shitpost_data::repo::sliding_sync::room_heroes(
                &ctx.database,
                &room.room_id,
                user_id,
            )
            .await
            .map_err(crate::sync::db)?;
            result.heroes = Some(
                heroes
                    .into_iter()
                    .map(|hero| Hero {
                        user_id: hero.user_id,
                        displayname: hero.display_name,
                        avatar_url: hero.avatar_url,
                    })
                    .collect(),
            );
        }
        if !state_entries.is_empty() {
            result.required_state = Some(state_entries);
        }

        result.timeline = Some(timeline);
        result.limited = Some(limited);
        result.num_live = Some(live);
        if let Some(prev_batch) = prev_batch {
            result.prev_batch = Some(prev_batch);
        }
        // A client that asks for more history than it had must not double
        // count: mark the replay and re-send the latest N.
        if limit_expanded {
            result.expanded_timeline = Some(true);
        }
    } else {
        result.stripped_state = Some(stripped_state(ctx, user_id, room).await?);
        // A non-joined room has no timeline block.
        result.limited = None;
    }

    let heroes_json = result
        .heroes
        .as_ref()
        .and_then(|heroes| serde_json::to_string(heroes).ok());
    let write = shitpost_data::repo::sliding_sync::ConnectionRoom {
        room_id: room.room_id.clone(),
        last_sent_stream: frontier,
        sent_initial: true,
        sent_timeline: i64::from(timeline_limit(selection.timeline_limit)),
        sent_membership: Some(room.membership.clone()),
        sent_name: meta.name,
        sent_avatar: meta.avatar,
        sent_heroes: heroes_json,
        sent_is_dm: Some(is_dm),
        sent_lists: Some(lists_json),
        sent_state,
        config_hash: Some(config_hash),
    };
    let _ = connection;
    Ok(Some((result, (write, state_hash))))
}

fn state_filter(state: &[RequiredState]) -> StateFilter {
    StateFilter {
        types: state
            .iter()
            .map(|entry| (entry.event_type.clone(), entry.state_key.clone()))
            .collect(),
    }
}

fn wants_state(
    include: &[RequiredState],
    exclude: &[RequiredState],
    event_type: &str,
    state_key: &str,
) -> bool {
    include
        .iter()
        .any(|entry| entry.matches(event_type, state_key))
        && !exclude
            .iter()
            .any(|entry| entry.matches(event_type, state_key))
}

/// Current state delta: newly matching or changed keys as events, vanished
/// keys as stubs. Returns entries, the hash of the current selected map, and
/// the serialized current map.
///
/// Lazy members are the timeline's senders and membership targets; they
/// bypass `exclude` and are only flushed when the batch is not limited.
async fn state_delta(
    ctx: &Ctx,
    _user_id: &str,
    room: &shitpost_data::repo::sliding_sync::EligibleRoom,
    selection: &Selection,
    previous: Option<&shitpost_data::repo::sliding_sync::ConnectionRoom>,
    lazy_keys: &[(String, String)],
    limited: bool,
) -> Result<(Vec<StateEntry>, String, String, bool)> {
    let include = &selection.required_state;
    let exclude = &selection.exclude;
    let previous_map: BTreeMap<String, String> = previous
        .and_then(|previous| previous.sent_state.as_deref())
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let mut lazy: BTreeSet<(String, String)> = if selection.lazy() {
        lazy_keys.iter().cloned().collect()
    } else {
        BTreeSet::new()
    };
    if selection.lazy() && !limited {
        // A limited batch only carries the senders it showed; membership that
        // changed since the last sync but was clipped from the timeline is
        // flushed here on the next unlimited batch.
        let current = shitpost_data::repo::state::get_current_state_ids(
            &ctx.database,
            &room.room_id,
            StateFilter {
                types: vec![(Some("m.room.member".to_owned()), None)],
            },
        )
        .await
        .map_err(crate::sync::db)?;
        for (key, event_id) in current {
            let previous = previous_map
                .get(&format!("{}\u{1f}{}", key.0, key.1))
                .map(String::as_str);
            if previous != Some(event_id.as_str()) {
                lazy.insert(key);
            }
        }
    }
    let wanted = |event_type: &str, state_key: &str| {
        wants_state(include, exclude, event_type, state_key)
            || lazy.contains(&(event_type.to_owned(), state_key.to_owned()))
    };

    let mut ids: BTreeMap<(String, String), String> = BTreeMap::new();
    if !include.is_empty() || !lazy.is_empty() {
        let mut filter = state_filter(include);
        filter
            .types
            .extend(lazy.iter().map(|(event_type, state_key)| {
                (Some(event_type.clone()), Some(state_key.clone()))
            }));
        let current =
            shitpost_data::repo::state::get_current_state_ids(&ctx.database, &room.room_id, filter)
                .await
                .map_err(crate::sync::db)?;
        for ((event_type, state_key), event_id) in current {
            if wanted(&event_type, &state_key) {
                ids.insert((event_type, state_key), event_id.to_string());
            }
        }
    }

    let mut entries = Vec::new();
    let mut changed = false;
    let mut selected = BTreeMap::new();
    for ((event_type, state_key), event_id) in &ids {
        let key = format!("{event_type}\u{1f}{state_key}");
        selected.insert(key.clone(), event_id.clone());
        if previous_map.get(&key) != Some(event_id) {
            changed = true;
            if let Some(event) = shape_state_event(ctx, event_id).await? {
                entries.push(StateEntry::Event(event));
            }
        }
    }
    for key in previous_map.keys() {
        let Some((event_type, state_key)) = key
            .split_once('\u{1f}')
            .map(|(event_type, state_key)| (event_type.to_owned(), state_key.to_owned()))
        else {
            continue;
        };
        // A key dropped from the new config is not a deletion; it is simply no
        // longer part of the delta baseline.
        if !wanted(&event_type, &state_key) {
            continue;
        }
        if !ids.contains_key(&(event_type.clone(), state_key.clone())) {
            changed = true;
            entries.push(StateEntry::Stub(StateStub {
                event_type,
                state_key,
            }));
        }
    }
    let hash = sha_hex(&serde_json::to_string(&selected).unwrap_or_default());
    let map = serde_json::to_string(&selected).unwrap_or_default();
    Ok((entries, hash, map, changed))
}

async fn shape_state_event(ctx: &Ctx, event_id: &str) -> Result<Option<Value>> {
    let Some(event) = shitpost_data::repo::events::get_event(&ctx.database, event_id)
        .await
        .map_err(crate::sync::db)?
    else {
        return Ok(None);
    };
    let mut json = wire_stored(&event, &UnsignedExtras::new())?;
    if let Some(object) = json.as_object_mut() {
        object.remove("room_id");
    }
    Ok(Some(json))
}

async fn shape_timeline_event(
    ctx: &Ctx,
    user_id: &str,
    event: StoredEvent,
) -> Result<Option<Value>> {
    let mut extras = UnsignedExtras::new();
    extras.insert(
        "age".to_owned(),
        json!(
            shitpost_data::repo::auth::now_ms()
                - crate::event_auth::millis_as_i64(event.event.origin_server_ts())
        ),
    );
    let always: std::collections::HashSet<String> = std::collections::HashSet::new();
    let kept = visibility::filter_and_transform_events_for_client(
        ctx,
        user_id,
        vec![event],
        false,
        &always,
    )
    .await?;
    let Some(event) = kept.into_iter().next() else {
        return Ok(None);
    };
    let mut json = wire_stored(&event, &extras)?;
    if let Some(object) = json.as_object_mut() {
        object.remove("room_id");
    }
    Ok(Some(json))
}

/// Timeline window. An expansion replays the latest `limit` events from the
/// room's head; otherwise only `(last_sent, frontier]` is read.
#[allow(clippy::too_many_arguments)]
async fn timeline(
    ctx: &Ctx,
    user_id: &str,
    room: &shitpost_data::repo::sliding_sync::EligibleRoom,
    previous: Option<&shitpost_data::repo::sliding_sync::ConnectionRoom>,
    expanded: bool,
    frontier: i64,
    instances: &shitpost_core::StreamInstances,
    limit: u32,
) -> Result<(Vec<Value>, bool, Option<String>, Vec<(String, String)>, u64)> {
    if limit == 0 {
        return Ok((Vec::new(), false, None, Vec::new(), 0));
    }
    let limit = limit as usize;
    let from = RoomStreamToken::live(frontier);
    let to = if expanded || previous.is_none() {
        None
    } else {
        previous.map(|previous| RoomStreamToken::live(previous.last_sent_stream))
    };
    let mut events = shitpost_data::repo::sliding_sync::recent_events(
        &ctx.database,
        &room.room_id,
        from,
        to,
        limit as i64 + 1,
    )
    .await
    .map_err(crate::sync::db)?;
    let limited = events.len() > limit || previous.is_none() || expanded;
    if events.len() > limit {
        events.truncate(limit);
    }
    // Newest-first fetch; the client timeline is oldest-last.
    let oldest = events
        .last()
        .map(|event| (event.topological_ordering, event.stream_ordering));
    let previous_stream = previous.map(|previous| previous.last_sent_stream);
    let mut live = 0u64;
    let mut lazy = Vec::new();
    let mut shaped = Vec::with_capacity(events.len());
    for event in events {
        let stream_ordering = event.stream_ordering;
        lazy.push(("m.room.member".to_owned(), event.event.sender().to_string()));
        if event.event.event_type().to_string() == "m.room.member"
            && let ruma::events::AnyTimelineEvent::State(state) = &*event.event
        {
            lazy.push(("m.room.member".to_owned(), state.state_key().to_string()));
        }
        if let Some(value) = shape_timeline_event(ctx, user_id, event).await? {
            shaped.push(value);
            if previous_stream.is_some_and(|stream| stream_ordering > stream) && !expanded {
                live += 1;
            }
        }
    }
    // `prev_batch` must page backwards through `/messages` and `/relations`
    // (MSC4186), whose bounds are `(topological_ordering, stream_ordering)`
    // with the backwards `stream - 1` convention — a bare live token would
    // bound by stream alone and skip out-of-order events.
    let prev_batch = match (limited, oldest) {
        (true, Some((topological, stream))) => {
            let token = StreamToken {
                room_key: RoomStreamToken {
                    topological: Some(topological),
                    stream: stream - 1,
                    instance_map: Default::default(),
                },
                ..Default::default()
            };
            token.encode(instances).ok()
        }
        _ => None,
    };
    Ok((shaped, limited, prev_batch, lazy, live))
}

/// The `/v3/sync` stripped prejoin state, with the user's own membership event
/// last. For an invite the `unsigned.invite_room_state` body is preferred.
async fn stripped_state(
    ctx: &Ctx,
    user_id: &str,
    room: &shitpost_data::repo::sliding_sync::EligibleRoom,
) -> Result<Vec<Value>> {
    if room.membership == "invite"
        && let Some(invite) = shitpost_data::repo::rooms::get_invite_for_local_user_in_room(
            &ctx.database,
            user_id,
            &room.room_id,
        )
        .await
        .map_err(crate::sync::db)?
        && !invite.event_state.is_empty()
    {
        return Ok(invite.event_state.into_values().collect());
    }
    const STRIPPED: [(&str, &str); 7] = [
        ("m.room.join_rules", ""),
        ("m.room.canonical_alias", ""),
        ("m.room.avatar", ""),
        ("m.room.encryption", ""),
        ("m.room.name", ""),
        ("m.room.create", ""),
        ("m.room.topic", ""),
    ];
    let mut out = Vec::new();
    for (event_type, state_key) in STRIPPED {
        let Some(event_id) = shitpost_data::repo::state::get_current_state_event_id(
            &ctx.database,
            &room.room_id,
            event_type,
            state_key,
        )
        .await
        .map_err(crate::sync::db)?
        else {
            continue;
        };
        if let Some(value) = shape_state_event(ctx, event_id.as_str()).await? {
            out.push(stripped_view(&value));
        }
    }
    if let Some((event_id, membership)) =
        shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
            &ctx.database,
            user_id,
            &room.room_id,
        )
        .await
        .map_err(crate::sync::db)?
    {
        let value = match shitpost_data::repo::events::get_event(&ctx.database, &event_id)
            .await
            .map_err(crate::sync::db)?
        {
            Some(event) => {
                let json = wire_stored(&event, &UnsignedExtras::new())?;
                stripped_view(&json)
            }
            None => json!({
                "content": { "membership": membership },
                "sender": user_id,
                "state_key": user_id,
                "type": "m.room.member",
                "origin_server_ts": 0,
            }),
        };
        out.push(value);
    }
    Ok(out)
}

fn stripped_view(json: &Value) -> Value {
    json!({
        "content": json.get("content").cloned().unwrap_or_else(|| json!({})),
        "sender": json.get("sender").cloned().unwrap_or_else(|| json!("")),
        "state_key": json.get("state_key").cloned().unwrap_or_else(|| json!("")),
        "type": json.get("type").cloned().unwrap_or_else(|| json!("")),
        "origin_server_ts": json.get("origin_server_ts").cloned().unwrap_or_else(|| json!(0)),
    })
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_core::config::{
        IdpConfig, MediaConfig, RegistrationConfig, SlidingSyncConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::DatabaseConnection;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};
    use std::time::Duration;

    const USER: &str = "@alice:example.org";
    const DEVICE: &str = "ALICE";
    const TOKEN: &str = "alice-token";
    const OTHER: &str = "@bob:example.org";
    const OTHER_DEVICE: &str = "BOB";
    const OTHER_TOKEN: &str = "bob-token";

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
        ] {
            let body: String = file
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            for chunk in body.split(';') {
                let chunk = chunk.trim();
                if chunk.is_empty() {
                    continue;
                }
                db.execute_unprepared(chunk).await.expect("migration");
            }
        }
        db
    }

    async fn test_ctx() -> Ctx {
        let config = shitpost_core::Config {
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            media: MediaConfig::default(),
            registration: RegistrationConfig::default(),
            turn: Box::new(TurnConfig::default()),
            ephemeral: shitpost_core::config::EphemeralConfig::default(),
            threepid: ThreepidConfig::default(),
            idp: IdpConfig::default(),
            sliding_sync: SlidingSyncConfig {
                enabled: true,
                max_connections: 8,
                max_timeout: Duration::from_secs(60),
            },
            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    async fn seed_user(ctx: &Ctx, user_id: &str, device_id: &str, token: &str) {
        shitpost_data::repo::accounts::register_user(
            &ctx.database,
            user_id,
            Some("hash"),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .expect("register");
        let user: ruma::OwnedUserId = user_id.try_into().unwrap();
        let device: ruma::OwnedDeviceId = device_id.into();
        shitpost_data::repo::devices::store_device(&ctx.database, &user, &device, Some("test"))
            .await
            .expect("device");
        shitpost_data::repo::auth::add_access_token_to_user(
            &ctx.database,
            user_id,
            token,
            Some(device_id),
            None,
            None,
            None,
        )
        .await
        .expect("token");
    }

    async fn seed_room(ctx: &Ctx, room_id: &str, name: &str) {
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO rooms (room_id, is_public, creator, room_version) \
                 VALUES ('{room_id}', false, '{USER}', '11')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO room_stats_state (room_id, name) VALUES ('{room_id}', '{name}')"
            ))
            .await
            .unwrap();
    }

    fn state_event(
        room_id: &str,
        event_type: &str,
        sender: &str,
        state_key: &str,
        content: Value,
    ) -> Value {
        json!({
            "event_id": format!("$s{}:example.org", random_hex()),
            "room_id": room_id,
            "sender": sender,
            "type": event_type,
            "state_key": state_key,
            "content": content,
            "origin_server_ts": 1,
        })
    }

    /// Persist one membership transition, returning the event id.
    async fn seed_membership(
        ctx: &Ctx,
        room_id: &str,
        user_id: &str,
        membership: &str,
        sender: &str,
        stream: i64,
    ) -> String {
        let mut json = state_event(
            room_id,
            "m.room.member",
            sender,
            user_id,
            json!({ "membership": membership }),
        );
        let event_id = json["event_id"].as_str().unwrap().to_owned();
        if user_id == sender {
            json["unsigned"] = json!({});
        }
        let body = serde_json::to_string(&json).unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
                 origin_server_ts, received_ts, sender, stream_ordering, state_key) \
                 VALUES ({stream}, '{event_id}', 'm.room.member', '{room_id}', false, {stream}, 1, 1, \
                 '{sender}', {stream}, '{user_id}')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
                 VALUES ('{event_id}', '{room_id}', '{{}}', '{}', 1)",
                body.replace('\'', "''")
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "DELETE FROM current_state_events WHERE room_id = '{room_id}' \
                 AND type = 'm.room.member' AND state_key = '{user_id}'"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key, membership, \
                 event_stream_ordering) VALUES ('{event_id}', '{room_id}', 'm.room.member', \
                 '{user_id}', '{membership}', {stream})"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO local_current_membership (room_id, user_id, event_id, membership, \
                 event_stream_ordering) VALUES ('{room_id}', '{user_id}', '{event_id}', \
                 '{membership}', {stream}) \
                 ON CONFLICT (user_id, room_id) DO UPDATE SET event_id = excluded.event_id, \
                 membership = excluded.membership, \
                 event_stream_ordering = excluded.event_stream_ordering"
            ))
            .await
            .unwrap();
        event_id
    }

    async fn seed_state(
        ctx: &Ctx,
        room_id: &str,
        event_type: &str,
        state_key: &str,
        content: Value,
        stream: i64,
    ) {
        let json = state_event(room_id, event_type, USER, state_key, content);
        let event_id = json["event_id"].as_str().unwrap().to_owned();
        let body = serde_json::to_string(&json).unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
                 origin_server_ts, received_ts, sender, stream_ordering, state_key) \
                 VALUES ({stream}, '{event_id}', '{event_type}', '{room_id}', false, {stream}, 1, 1, \
                 '{USER}', {stream}, '{state_key}')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
                 VALUES ('{event_id}', '{room_id}', '{{}}', '{}', 1)",
                body.replace('\'', "''")
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key, \
                 event_stream_ordering) VALUES ('{event_id}', '{room_id}', '{event_type}', \
                 '{state_key}', {stream})"
            ))
            .await
            .unwrap();
    }

    /// One `m.room.message` event (no `state_key`, so not current state).
    async fn seed_message(ctx: &Ctx, room_id: &str, stream: i64) -> String {
        let event_id = format!("$m{stream}:example.org");
        let json = json!({
            "event_id": event_id,
            "room_id": room_id,
            "sender": USER,
            "type": "m.room.message",
            "content": { "body": "hi", "msgtype": "m.text" },
            "origin_server_ts": 1,
        });
        let body = serde_json::to_string(&json).unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
                 origin_server_ts, received_ts, sender, stream_ordering) \
                 VALUES ({stream}, '{event_id}', 'm.room.message', '{room_id}', false, {stream}, 1, \
                 1, '{USER}', {stream})"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
                 VALUES ('{event_id}', '{room_id}', '{{}}', '{}', 1)",
                body.replace('\'', "''")
            ))
            .await
            .unwrap();
        event_id
    }

    async fn presence_of(ctx: &Ctx, user: &ruma::OwnedUserId) -> String {
        shitpost_data::repo::ephemeral::get_presence_for_user(&ctx.database, user)
            .await
            .unwrap()
            .unwrap()
            .state
    }

    /// A thread relation from `child` onto `root`.
    async fn relate(ctx: &Ctx, room_id: &str, child: &str, root: &str) {
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
                 VALUES ('{child}', '{root}', 'm.thread') /* {room_id} */"
            ))
            .await
            .unwrap();
    }

    fn body(range: Option<[i64; 2]>) -> Value {
        json!({
            "lists": { "a": {
                "timeline_limit": 10,
                "required_state": { "include": [{}] },
                "range": range,
            }},
        })
    }

    async fn call(ctx: &Ctx, token: &str, body: Value) -> Result<Response> {
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/_matrix/client/v4/sync")
            .header("authorization", format!("Bearer {token}"))
            .body(Bytes::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        sync(ctx, request).await
    }

    async fn read(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn errcode(error: ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Standard(body) => body.kind.errcode().as_str().to_owned(),
            _ => String::new(),
        }
    }

    #[tokio::test]
    async fn validation_rejects_limits_ranges_and_presence() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;

        let mut lists = serde_json::Map::new();
        for index in 0..101 {
            lists.insert(
                format!("l{index}"),
                json!({ "timeline_limit": 1, "required_state": {} }),
            );
        }
        let error = call(&ctx, TOKEN, json!({ "lists": lists }))
            .await
            .unwrap_err();
        assert_eq!(errcode(error), "M_INVALID_PARAM");

        let error = call(&ctx, TOKEN, body(Some([2, 1]))).await.unwrap_err();
        assert_eq!(errcode(error), "M_INVALID_PARAM");

        let mut subscriptions = serde_json::Map::new();
        for index in 0..101 {
            subscriptions.insert(
                format!("!r{index}:example.org"),
                json!({ "timeline_limit": 1, "required_state": {} }),
            );
        }
        let error = call(&ctx, TOKEN, json!({ "room_subscriptions": subscriptions }))
            .await
            .unwrap_err();
        assert_eq!(errcode(error), "M_INVALID_PARAM");

        let error = call(&ctx, TOKEN, json!({ "set_presence": "nap" }))
            .await
            .unwrap_err();
        assert_eq!(errcode(error), "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn wide_timeline_limits_are_capped_not_rejected() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        for stream in 2..=105 {
            seed_message(&ctx, "!a:example.org", stream).await;
        }
        let request = json!({
            "lists": { "a": {
                "timeline_limit": u64::MAX,
                "required_state": {},
            }},
        });
        let value = read(call(&ctx, TOKEN, request).await.unwrap()).await;
        let room = &value["rooms"]["!a:example.org"];
        assert_eq!(room["timeline"].as_array().unwrap().len(), 100);
        assert_eq!(room["limited"], true);
    }

    #[tokio::test]
    async fn endpoint_follows_the_per_user_simplified_msc3575_switch() {
        let mut ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;

        // Global on, per-user FALSE row: 404.
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('{USER}', 'org.matrix.simplified_msc3575', FALSE)"
            ))
            .await
            .unwrap();
        let error = call(&ctx, TOKEN, body(None)).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        // Global off, per-user TRUE row: served.
        ctx.config.sliding_sync.enabled = false;
        ctx.database
            .execute_unprepared(&format!(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '{USER}' AND feature = 'org.matrix.simplified_msc3575'"
            ))
            .await
            .unwrap();
        let response = call(&ctx, TOKEN, body(None)).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);

        // No row follows the global switch.
        ctx.database
            .execute_unprepared("DELETE FROM per_user_experimental_features")
            .await
            .unwrap();
        let error = call(&ctx, TOKEN, body(None)).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        ctx.config.sliding_sync.enabled = true;
        call(&ctx, TOKEN, body(None)).await.unwrap();
    }

    #[tokio::test]
    async fn list_and_subscription_config_fields_are_required() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;

        for missing in [
            json!({ "lists": { "a": { "required_state": {} } } }),
            json!({ "lists": { "a": { "timeline_limit": 1 } } }),
            json!({ "room_subscriptions": { "!a:example.org": { "required_state": {} } } }),
            json!({ "room_subscriptions": { "!a:example.org": { "timeline_limit": 1 } } }),
        ] {
            let error = call(&ctx, TOKEN, missing.clone()).await.unwrap_err();
            assert_eq!(
                error.0.status_code,
                http::StatusCode::BAD_REQUEST,
                "{missing}"
            );
        }

        call(
            &ctx,
            TOKEN,
            json!({
                "lists": { "a": { "timeline_limit": 1, "required_state": {} } },
                "room_subscriptions": { "!a:example.org": { "timeline_limit": 1, "required_state": {} } },
            }),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn count_is_taken_before_the_range_is_sliced() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        for (index, room) in ["!a:example.org", "!b:example.org", "!c:example.org"]
            .into_iter()
            .enumerate()
        {
            seed_room(&ctx, room, room).await;
            seed_membership(&ctx, room, USER, "join", USER, index as i64 + 1).await;
        }

        let value = read(call(&ctx, TOKEN, body(Some([0, 1]))).await.unwrap()).await;
        assert_eq!(value["lists"]["a"]["count"], 3);
        assert_eq!(value["rooms"].as_object().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn unchanged_rooms_are_suppressed_on_the_next_pos() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;

        let first = read(call(&ctx, TOKEN, body(None)).await.unwrap()).await;
        assert_eq!(first["rooms"]["!a:example.org"]["initial"], true);
        let mut second_body = body(None);
        second_body["pos"] = first["pos"].clone();
        let second = read(call(&ctx, TOKEN, second_body).await.unwrap()).await;
        assert!(second.get("rooms").is_none());
    }

    #[tokio::test]
    async fn pos_belongs_to_the_user_and_device_that_was_issued_it() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_user(&ctx, OTHER, OTHER_DEVICE, OTHER_TOKEN).await;

        let first = read(call(&ctx, TOKEN, body(None)).await.unwrap()).await;
        let mut stolen = body(None);
        stolen["pos"] = first["pos"].clone();
        let error = call(&ctx, OTHER_TOKEN, stolen).await.unwrap_err();
        assert_eq!(errcode(error), "M_UNKNOWN_POS");
    }

    #[tokio::test]
    async fn self_left_rooms_survive_only_after_being_sent() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!joined:example.org", "Joined").await;
        seed_membership(&ctx, "!joined:example.org", USER, "join", USER, 1).await;
        // Joined and left before the first sync: never sent while joined, so it
        // stays out even though it is a current self-leave.
        seed_room(&ctx, "!gone:example.org", "Gone").await;
        seed_membership(&ctx, "!gone:example.org", USER, "join", USER, 2).await;
        seed_membership(&ctx, "!gone:example.org", USER, "leave", USER, 3).await;

        let first = read(call(&ctx, TOKEN, body(None)).await.unwrap()).await;
        assert!(first["rooms"].get("!gone:example.org").is_none());
        assert!(first["rooms"].get("!joined:example.org").is_some());

        // Leave a room the connection already sent: it stays, as a leave delta.
        seed_membership(&ctx, "!joined:example.org", USER, "leave", USER, 4).await;
        let mut second_body = body(None);
        second_body["pos"] = first["pos"].clone();
        let second = read(call(&ctx, TOKEN, second_body).await.unwrap()).await;
        assert_eq!(
            second["rooms"]["!joined:example.org"]["membership"],
            "leave"
        );
    }

    #[tokio::test]
    async fn to_device_extension_delivers_resumes_and_acknowledges() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO device_inbox (user_id, device_id, stream_id, message_json) \
                 VALUES ('@alice:example.org', 'ALICE', 1, \
                 '{\"type\":\"m.test\",\"sender\":\"@alice:example.org\",\"content\":{}}')",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "UPDATE stream_sequences SET last_id = 1 WHERE stream_name = 'to_device'",
            )
            .await
            .unwrap();

        let mut request = body(None);
        request["extensions"] = json!({ "to_device": { "enabled": true, "limit": 10 } });
        let first = read(call(&ctx, TOKEN, request.clone()).await.unwrap()).await;
        assert_eq!(
            first["extensions"]["to_device"]["events"][0]["type"],
            "m.test"
        );
        assert_eq!(first["extensions"]["to_device"]["next_batch"], "1");

        // `since` is a string token independent of the sliding pos. Retrying
        // from zero must replay the unacknowledged event even though the
        // connection's fallback cursor has already advanced to one.
        request["pos"] = first["pos"].clone();
        request["extensions"]["to_device"]["since"] = json!("0");
        let second = read(call(&ctx, TOKEN, request.clone()).await.unwrap()).await;
        assert_eq!(
            second["extensions"]["to_device"]["events"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Acknowledging next_batch deletes the event permanently, so an older
        // since cannot resurrect it later.
        request["pos"] = second["pos"].clone();
        request["extensions"]["to_device"]["since"] =
            second["extensions"]["to_device"]["next_batch"].clone();
        let third = read(call(&ctx, TOKEN, request.clone()).await.unwrap()).await;
        assert_eq!(
            third["extensions"]["to_device"]["events"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        request["pos"] = third["pos"].clone();
        request["extensions"]["to_device"]["since"] = json!("0");
        let fourth = read(call(&ctx, TOKEN, request).await.unwrap()).await;
        assert_eq!(
            fourth["extensions"]["to_device"]["events"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn to_device_limit_is_capped_at_five_hundred() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        ctx.database
            .execute_unprepared(
                "WITH RECURSIVE seq(stream_id) AS ( \
                   SELECT 1 UNION ALL SELECT stream_id + 1 FROM seq WHERE stream_id < 501 \
                 ) \
                 INSERT INTO device_inbox (user_id, device_id, stream_id, message_json) \
                 SELECT '@alice:example.org', 'ALICE', stream_id, \
                 '{\"type\":\"m.test\",\"sender\":\"@alice:example.org\",\"content\":{}}' FROM seq",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "UPDATE stream_sequences SET last_id = 501 WHERE stream_name = 'to_device'",
            )
            .await
            .unwrap();
        let mut request = body(None);
        request["extensions"] = json!({ "to_device": { "enabled": true, "limit": u64::MAX } });
        let response = read(call(&ctx, TOKEN, request).await.unwrap()).await;
        let extension = &response["extensions"]["to_device"];
        assert_eq!(extension["events"].as_array().unwrap().len(), 500);
        assert_eq!(extension["next_batch"], "500");
    }

    #[tokio::test]
    async fn required_state_honours_exclude() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        seed_state(
            &ctx,
            "!a:example.org",
            "m.room.name",
            "",
            json!({ "name": "A" }),
            2,
        )
        .await;

        let request = json!({
            "lists": { "a": {
                "timeline_limit": 10,
                "required_state": {
                    "include": [{}],
                    "exclude": [{ "type": "m.room.name" }],
                },
            }},
        });
        let value = read(call(&ctx, TOKEN, request).await.unwrap()).await;
        let state = value["rooms"]["!a:example.org"]["required_state"]
            .as_array()
            .unwrap();
        assert!(state.iter().all(|entry| entry["type"] != "m.room.name"));
        assert!(state.iter().any(|entry| entry["type"] == "m.room.member"));
    }

    #[tokio::test]
    async fn prev_batch_pages_backwards_through_messages() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        for stream in 2..=15 {
            seed_message(&ctx, "!a:example.org", stream).await;
        }
        let first = read(call(&ctx, TOKEN, body(Some([0, 9]))).await.unwrap()).await;
        let prev = first["rooms"]["!a:example.org"]["prev_batch"]
            .as_str()
            .expect("prev_batch")
            .to_owned();
        let request = HttpRequest::builder()
            .method("GET")
            .uri(format!(
                "/_matrix/client/v3/rooms/!a:example.org/messages?dir=b&limit=5&from={prev}"
            ))
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Bytes::new())
            .unwrap();
        let page = read(
            crate::room_events::get_room_events(&ctx, request)
                .await
                .expect("messages with prev_batch"),
        )
        .await;
        assert_eq!(page["chunk"].as_array().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn prev_batch_pages_backwards_through_relations() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        let root = seed_message(&ctx, "!a:example.org", 2).await;
        for stream in 3..=7 {
            let child = seed_message(&ctx, "!a:example.org", stream).await;
            relate(&ctx, "!a:example.org", &child, &root).await;
        }
        for stream in 8..=20 {
            seed_message(&ctx, "!a:example.org", stream).await;
        }
        let first = read(call(&ctx, TOKEN, body(Some([0, 9]))).await.unwrap()).await;
        let prev = first["rooms"]["!a:example.org"]["prev_batch"]
            .as_str()
            .expect("prev_batch")
            .to_owned();
        let request = HttpRequest::builder()
            .method("GET")
            .uri(format!(
                "/_matrix/client/v1/rooms/!a:example.org/relations/{root}?dir=b&limit=5&from={prev}"
            ))
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Bytes::new())
            .unwrap();
        let page = read(
            crate::room_events::get_relating_events(&ctx, request)
                .await
                .expect("relations with prev_batch"),
        )
        .await;
        assert_eq!(page["chunk"].as_array().unwrap().len(), 5);
    }

    /// An MSC4186 `pos` is a valid `/messages` `from`, resolving to the
    /// connection frontier; the response tokens round-trip back into
    /// `/messages`.
    #[tokio::test]
    async fn sliding_pos_decodes_as_a_messages_token() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        for stream in 2..=15 {
            seed_message(&ctx, "!a:example.org", stream).await;
        }
        let first = read(call(&ctx, TOKEN, body(Some([0, 9]))).await.unwrap()).await;
        let pos = first["pos"].as_str().expect("pos").to_owned();

        let messages = |from: String| {
            let ctx = &ctx;
            async move {
                let request = HttpRequest::builder()
                    .method("GET")
                    .uri(format!(
                        "/_matrix/client/v3/rooms/!a:example.org/messages?dir=b&limit=5&from={from}"
                    ))
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Bytes::new())
                    .unwrap();
                read(
                    crate::room_events::get_room_events(ctx, request)
                        .await
                        .unwrap(),
                )
                .await
            }
        };
        let page = messages(pos).await;
        assert_eq!(page["chunk"].as_array().unwrap().len(), 5);
        let end = page["end"].as_str().expect("end token").to_owned();
        // The token the pos-based page minted decodes again.
        let next = messages(end).await;
        assert_eq!(next["chunk"].as_array().unwrap().len(), 5);
    }

    /// Every pos resolves to its own response snapshot, even after the same
    /// connection has advanced and minted another pos.
    #[tokio::test]
    async fn older_pos_resolves_to_its_own_snapshot() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        for stream in 2..=10 {
            seed_message(&ctx, "!a:example.org", stream).await;
        }
        let first = read(call(&ctx, TOKEN, body(None)).await.unwrap()).await;
        let old_pos = first["pos"].as_str().unwrap().to_owned();
        for stream in 11..=15 {
            seed_message(&ctx, "!a:example.org", stream).await;
        }
        let mut next = body(None);
        next["pos"] = first["pos"].clone();
        let second = read(call(&ctx, TOKEN, next).await.unwrap()).await;

        let old = pos_to_stream_token(&ctx, USER, DEVICE, &old_pos)
            .await
            .unwrap();
        assert_eq!(old.room_key.stream, 10);
        let current = pos_to_stream_token(&ctx, USER, DEVICE, second["pos"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(current.room_key.stream, 15);
        let error = pos_to_stream_token(&ctx, USER, DEVICE, &format!("{old_pos}.extra"))
            .await
            .unwrap_err();
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_POS");
    }

    /// The same `pos` decodes in `/relations`, and the returned token
    /// round-trips.
    #[tokio::test]
    async fn sliding_pos_decodes_as_a_relations_token() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        let root = seed_message(&ctx, "!a:example.org", 2).await;
        for stream in 3..=10 {
            let child = seed_message(&ctx, "!a:example.org", stream).await;
            relate(&ctx, "!a:example.org", &child, &root).await;
        }
        for stream in 11..=20 {
            seed_message(&ctx, "!a:example.org", stream).await;
        }
        let first = read(call(&ctx, TOKEN, body(Some([0, 9]))).await.unwrap()).await;
        let pos = first["pos"].as_str().expect("pos").to_owned();

        let relations = |from: String| {
            let ctx = &ctx;
            let root = root.clone();
            async move {
                let request = HttpRequest::builder()
                    .method("GET")
                    .uri(format!(
                        "/_matrix/client/v1/rooms/!a:example.org/relations/{root}?dir=b&limit=5&from={from}"
                    ))
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Bytes::new())
                    .unwrap();
                read(
                    crate::room_events::get_relating_events(ctx, request)
                        .await
                        .unwrap(),
                )
                .await
            }
        };
        let page = relations(pos).await;
        assert_eq!(page["chunk"].as_array().unwrap().len(), 5);
        let end = page["next_batch"].as_str().expect("next_batch").to_owned();
        let next = relations(end).await;
        assert!(!next["chunk"].as_array().unwrap().is_empty());
    }

    /// A pos names one user/device/generation: another user's token is
    /// `M_UNKNOWN_POS`, not silently honoured.
    #[tokio::test]
    async fn a_foreign_pos_is_unknown_in_messages() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_user(&ctx, OTHER, OTHER_DEVICE, OTHER_TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        seed_membership(&ctx, "!a:example.org", OTHER, "join", OTHER, 2).await;
        seed_message(&ctx, "!a:example.org", 3).await;
        let first = read(call(&ctx, OTHER_TOKEN, body(Some([0, 9]))).await.unwrap()).await;
        let pos = first["pos"].as_str().expect("pos").to_owned();
        let request = HttpRequest::builder()
            .method("GET")
            .uri(format!(
                "/_matrix/client/v3/rooms/!a:example.org/messages?dir=b&from={pos}"
            ))
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Bytes::new())
            .unwrap();
        let error = crate::room_events::get_room_events(&ctx, request)
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN_POS");
    }

    #[tokio::test]
    async fn lazy_membership_flushes_changes_on_unlimited_batches() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!a:example.org", "A").await;
        seed_membership(&ctx, "!a:example.org", USER, "join", USER, 1).await;
        seed_message(&ctx, "!a:example.org", 2).await;
        let request = json!({
            "lists": { "a": {
                "timeline_limit": 10,
                "required_state": {
                    "include": [{ "type": "m.room.message" }],
                    "lazy_members": true,
                },
            }},
        });
        let first = read(call(&ctx, TOKEN, request.clone()).await.unwrap()).await;

        // Bob joins after the first sync. The next request asks for no
        // timeline at all, so only the changed-membership flush can surface
        // him.
        seed_membership(&ctx, "!a:example.org", OTHER, "join", OTHER, 3).await;
        let mut second = request;
        second["pos"] = first["pos"].clone();
        second["lists"]["a"]["timeline_limit"] = json!(0);
        let body = read(call(&ctx, TOKEN, second).await.unwrap()).await;
        let state = body["rooms"]["!a:example.org"]["required_state"]
            .as_array()
            .expect("required_state");
        assert!(
            state
                .iter()
                .any(|entry| { entry["type"] == "m.room.member" && entry["state_key"] == OTHER })
        );
    }

    #[tokio::test]
    async fn list_keys_must_be_opaque_identifiers() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        for key in ["a b", "", "x/y"] {
            let error = call(
                &ctx,
                TOKEN,
                json!({ "lists": { (key): { "timeline_limit": 1, "required_state": {} } } }),
            )
            .await
            .unwrap_err();
            assert_eq!(errcode(error), "M_INVALID_PARAM", "{key:?}");
        }
        let value = read(
            call(
                &ctx,
                TOKEN,
                json!({ "lists": { "a.b_c-d~e": { "timeline_limit": 1, "required_state": {} } } }),
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(value["pos"].is_string());
    }

    #[tokio::test]
    async fn conn_id_restarts_a_single_connection_and_enforces_cap() {
        let mut ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        ctx.config.sliding_sync.max_connections = 1;
        let mut first = body(None);
        first["conn_id"] = json!("main");
        let first = read(call(&ctx, TOKEN, first).await.unwrap()).await;
        let mut second = body(None);
        second["conn_id"] = json!("main");
        let second = read(call(&ctx, TOKEN, second).await.unwrap()).await;
        let connection = |value: &Value| {
            value["pos"]
                .as_str()
                .unwrap()
                .split('.')
                .next()
                .unwrap()
                .to_owned()
        };
        // A request without pos is a new sync loop, not a reuse of the old
        // baseline. The old generation's positions cease to be valid.
        assert_ne!(connection(&first), connection(&second));
        let live =
            shitpost_data::repo::sliding_sync::count_connections(&ctx.database, USER, DEVICE)
                .await
                .unwrap();
        assert_eq!(live, 1);

        let mut old = body(None);
        old["conn_id"] = json!("main");
        old["pos"] = first["pos"].clone();
        assert_eq!(
            errcode(call(&ctx, TOKEN, old).await.unwrap_err()),
            "M_UNKNOWN_POS"
        );
        let mut wrong_conn = body(None);
        wrong_conn["conn_id"] = json!("other");
        wrong_conn["pos"] = second["pos"].clone();
        assert_eq!(
            errcode(call(&ctx, TOKEN, wrong_conn).await.unwrap_err()),
            "M_UNKNOWN_POS"
        );

        // A distinct conn_id at max_connections=1 evicts the previous loop.
        let mut third = body(None);
        third["conn_id"] = json!("other");
        let third = read(call(&ctx, TOKEN, third).await.unwrap()).await;
        let live =
            shitpost_data::repo::sliding_sync::count_connections(&ctx.database, USER, DEVICE)
                .await
                .unwrap();
        assert_eq!(live, 1);
        let mut evicted = body(None);
        evicted["conn_id"] = json!("main");
        evicted["pos"] = second["pos"].clone();
        assert_eq!(
            errcode(call(&ctx, TOKEN, evicted).await.unwrap_err()),
            "M_UNKNOWN_POS"
        );
        let mut current = body(None);
        current["conn_id"] = json!("other");
        current["pos"] = third["pos"].clone();
        call(&ctx, TOKEN, current).await.unwrap();
    }

    #[tokio::test]
    async fn set_presence_defaults_to_online_and_keeps_the_others() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        let user: ruma::OwnedUserId = USER.try_into().unwrap();
        let presence = presence_of(&ctx, &user);

        read(call(&ctx, TOKEN, body(None)).await.unwrap()).await;
        assert_eq!(presence.await, "online");

        let mut offline = body(None);
        offline["set_presence"] = json!("offline");
        read(call(&ctx, TOKEN, offline).await.unwrap()).await;
        assert_eq!(presence_of(&ctx, &user).await, "offline");

        let mut unavailable = body(None);
        unavailable["set_presence"] = json!("unavailable");
        read(call(&ctx, TOKEN, unavailable).await.unwrap()).await;
        assert_eq!(presence_of(&ctx, &user).await, "unavailable");
    }

    #[tokio::test]
    async fn a_subscription_keeps_a_left_room() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_room(&ctx, "!gone:example.org", "Gone").await;
        seed_membership(&ctx, "!gone:example.org", USER, "join", USER, 1).await;
        seed_membership(&ctx, "!gone:example.org", USER, "leave", USER, 2).await;

        let mut request = body(None);
        request["lists"] = json!({});
        request["room_subscriptions"] =
            json!({ "!gone:example.org": { "timeline_limit": 10, "required_state": {} } });
        let value = read(call(&ctx, TOKEN, request).await.unwrap()).await;
        assert_eq!(
            value["rooms"]["!gone:example.org"]["membership"],
            json!("leave")
        );
    }

    #[tokio::test]
    async fn e2ee_extension_reports_device_churn_keys_and_fallbacks() {
        let ctx = test_ctx().await;
        seed_user(&ctx, USER, DEVICE, TOKEN).await;
        seed_user(&ctx, OTHER, OTHER_DEVICE, OTHER_TOKEN).await;
        seed_room(&ctx, "!shared:example.org", "Shared").await;
        seed_membership(&ctx, "!shared:example.org", USER, "join", USER, 1).await;
        seed_membership(&ctx, "!shared:example.org", OTHER, "join", OTHER, 2).await;
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO e2e_one_time_keys_json \
                 (user_id, device_id, algorithm, key_id, ts_added_ms, key_json) \
                 VALUES ('{USER}', '{DEVICE}', 'signed_curve25519', 'k1', 1, '{{}}')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO e2e_fallback_keys_json \
                 (user_id, device_id, algorithm, key_id, key_json, used) \
                 VALUES ('{USER}', '{DEVICE}', 'signed_curve25519', 'f1', '{{}}', false)"
            ))
            .await
            .unwrap();

        let mut request = body(None);
        request["extensions"] = json!({ "e2ee": { "enabled": true } });
        let first = read(call(&ctx, TOKEN, request.clone()).await.unwrap()).await;
        let extension = &first["extensions"]["e2ee"];
        assert_eq!(
            extension["device_one_time_keys_count"]["signed_curve25519"],
            json!(1)
        );
        assert_eq!(
            extension["device_unused_fallback_key_types"],
            json!(["signed_curve25519"])
        );
        assert!(extension.get("device_lists").is_none());

        // A device-list change for another shared-room user is reported.
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO device_lists_stream (stream_id, user_id, device_id, instance_name) \
                 VALUES (5, '{OTHER}', '{OTHER_DEVICE}', 'master')"
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO stream_sequences (stream_name, last_id) \
                 VALUES ('device_lists_stream', 5) \
                 ON CONFLICT (stream_name) DO UPDATE SET last_id = 5",
            )
            .await
            .unwrap();
        request["pos"] = first["pos"].clone();
        let second = read(call(&ctx, TOKEN, request).await.unwrap()).await;
        assert_eq!(
            second["extensions"]["e2ee"]["device_lists"]["changed"],
            json!([OTHER])
        );

        // The cursor advanced: a third call reports no repeat.
        let mut third = body(None);
        third["extensions"] = json!({ "e2ee": { "enabled": true } });
        third["pos"] = second["pos"].clone();
        let third = read(call(&ctx, TOKEN, third).await.unwrap()).await;
        assert_eq!(
            third["extensions"]["e2ee"]["device_lists"]["changed"],
            json!([])
        );
    }
}
