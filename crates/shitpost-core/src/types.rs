//! Shared record types: the things more than one layer returns.
//!
//! Handlers, repositories, and generated routes all name these records
//! without depending on each other. They are plain data: `Clone + Debug`,
//! no IO, no caches, no process-local anything. Wire and storage formats
//! live in the repository / serializer layers; this module only carries the
//! decoded shapes.
//!
//! Shapes for the cross-domain records (`UserInfo`, `TokenLookupResult`,
//! `StoredEvent`, ...) come from `docs/design/impl-plan.json` shared_types
//! and the repo signatures in `docs/design/schema-*.json`. Where a record is
//! used by exactly one domain, it still lives here so the repository module
//! and its callers share one definition.

use std::collections::{BTreeMap, HashMap};

/// JSON object payload (`serde_json::Map`).
pub type JsonDict = serde_json::Map<String, serde_json::Value>;
/// JSON value payload.
pub type JsonValue = serde_json::Value;
/// `(event_type, state_key) -> T`. Synapse `StateMap`.
pub type StateMap<T> = BTreeMap<(String, String), T>;
/// Mutable variant of [`StateMap`] — same shape, name kept for signatures.
pub type MutableStateMap<T> = StateMap<T>;
/// Event type as stored in state keys. Plain string; parsing lives with ruma.
pub type EventType = String;
/// `(protocol, network_id)` of a third-party network instance.
pub type ThirdPartyInstanceID = (String, String);

/// The authenticated caller, after the access token has been resolved.
///
/// There is no "current user" ambient state: a handler receives a `Session`
/// (or does not get to act on behalf of anyone). Synapse's `@attr` request
/// attributes and `Requester` hierarchy are replaced by this value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub user_id: ruma::OwnedUserId,
    /// The device the token belongs to, when it is a user token rather than an
    /// application service token.
    pub device_id: Option<ruma::OwnedDeviceId>,
    /// The application service **acting** — the one that authenticated the
    /// request. `Some` only for an `as_token` caller (Synapse
    /// `Requester.app_service_id`), never `users.appservice_id` (the service
    /// that registered the account; ownership is not authentication).
    pub appservice_id: Option<String>,
    pub is_guest: bool,
}

impl Session {
    /// A session for a real user on a real device — the common case.
    pub fn user(user_id: ruma::OwnedUserId, device_id: ruma::OwnedDeviceId) -> Self {
        Self {
            user_id,
            device_id: Some(device_id),
            appservice_id: None,
            is_guest: false,
        }
    }

    /// A session for a guest user.
    pub fn guest(user_id: ruma::OwnedUserId, device_id: ruma::OwnedDeviceId) -> Self {
        Self {
            user_id,
            device_id: Some(device_id),
            appservice_id: None,
            is_guest: true,
        }
    }

    /// A session for a request authenticated by an application service
    /// `as_token` (Synapse `get_appservice_user` ->
    /// `create_requester(app_service=...)`).
    ///
    /// `appservice_id` is the service's registry id. `is_guest` is `false`:
    /// a service acting as its own sender is not a guest, and a service
    /// masquerading a guest via `?user_id=` is checked against the guest
    /// gates by the caller, not by this field.
    pub fn appservice(
        user_id: ruma::OwnedUserId,
        device_id: Option<ruma::OwnedDeviceId>,
        appservice_id: String,
    ) -> Self {
        Self {
            user_id,
            device_id,
            appservice_id: Some(appservice_id),
            is_guest: false,
        }
    }
}

/// Metadata about one or more OpenAPI operations that a generated route serves.
///
/// A merged endpoint (`inviteUser`/`inviteBy3PID`, `getEvents`/`peekEvents`) is
/// already triaged by the generated code before dispatch; by the time this
/// reaches `dispatch`, `operation_ids` is exactly one id.
#[derive(Clone, Copy, Debug)]
pub struct GeneratedEndpoint {
    pub source_categories: &'static [&'static str],
    pub operation_ids: &'static [&'static str],
    pub method: &'static str,
    pub spec_paths: &'static [&'static str],
    pub route_path: &'static str,
    pub auth_required: bool,
}

impl GeneratedEndpoint {
    pub const fn new(
        source_categories: &'static [&'static str],
        operation_ids: &'static [&'static str],
        method: &'static str,
        spec_paths: &'static [&'static str],
        route_path: &'static str,
        auth_required: bool,
    ) -> Self {
        Self {
            source_categories,
            operation_ids,
            method,
            spec_paths,
            route_path,
            auth_required,
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-domain records (impl-plan.json shared_types)
// ---------------------------------------------------------------------------

/// A local account as every domain sees it. `users` is owned by the accounts
/// domain; this is the read model the rest of the server shares.
#[derive(Clone, Debug, PartialEq)]
pub struct UserInfo {
    pub user_id: String,
    pub is_guest: bool,
    pub appservice_id: Option<String>,
    pub shadow_banned: bool,
    pub suspended: bool,
    pub locked: bool,
    pub deactivated: bool,
}

/// The auth authority's answer to "what does this opaque access token mean?".
#[derive(Clone, Debug, PartialEq)]
pub struct TokenLookupResult {
    pub user_id: String,
    pub device_id: Option<String>,
    pub token_id: Option<i64>,
    pub is_guest: bool,
    pub appservice_id: Option<String>,
    pub valid_until_ms: Option<i64>,
}

/// A timeline event as the persist path stores it.
///
/// ruma 0.35 names this `AnyTimelineEvent`; the alias keeps the design's
/// vocabulary (`StoredEvent.event: Arc<TimelineEvent>`) stable.
pub type TimelineEvent = ruma::events::AnyTimelineEvent;

/// One persisted timeline event with its stream positions.
#[derive(Clone, Debug)]
pub struct StoredEvent {
    pub event: std::sync::Arc<TimelineEvent>,
    pub stream_ordering: i64,
    pub topological_ordering: i64,
    /// `unsigned.replaces_state`: the state entry this event replaced. Kept
    /// beside the parsed event because ruma's unsigned types drop it for
    /// member events.
    pub replaces_state: Option<String>,
}

/// What a persist batch produced: ids and the stream ids it consumed.
#[derive(Clone, Debug, PartialEq)]
pub struct PersistResult {
    pub event_ids: Vec<String>,
    pub stream_orderings: Vec<i64>,
    pub max_stream_id: i64,
}

/// The durable committed frontier of a multi-writer stream, per writer.
#[derive(Clone, Debug, PartialEq)]
pub struct StreamFrontier {
    pub current: i64,
    pub per_writer: BTreeMap<String, i64>,
}

/// Proof that this process holds a worker lock. Dropping does not release —
/// release is an explicit repository call (a process can die holding it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerLockGuard {
    pub lock_name: String,
    pub lock_key: String,
    pub token: String,
}

/// Identity of one durable HTTP transaction cache slot (`http_txn_id`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxnCacheKey {
    pub requester_key: String,
    pub txn_id: String,
}

/// Opaque threads_list pagination token, serialized
/// `'{topological_ordering}_{stream_ordering}'`. Not a stream id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadsNextBatch {
    pub topological_ordering: i64,
    pub stream_ordering: i64,
}

// ---------------------------------------------------------------------------
// Domain records (repo signatures in docs/design/schema-*.json)
// ---------------------------------------------------------------------------

/// `user_threepids` row: GET /account/3pid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreepidResult {
    pub medium: String,
    pub address: String,
    pub validated_at: i64,
    pub added_at: i64,
}

/// `threepid_validation_session` row for requestToken + validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreepidValidationSession {
    pub session_id: String,
    pub medium: String,
    pub address: String,
    pub client_secret: String,
    pub last_send_attempt: i64,
    pub validated_at: Option<i64>,
}

/// `user_ips` row for admin whois.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserIpResult {
    pub user_id: String,
    pub access_token: String,
    pub device_id: Option<String>,
    pub ip: String,
    pub user_agent: String,
    pub last_seen: i64,
}

/// What `consume_login_token` hands back: the user plus SSO mapping ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginTokenLookupResult {
    pub user_id: String,
    pub auth_provider_id: Option<String>,
    pub auth_provider_session_id: Option<String>,
}

/// `lookup_refresh_token` row (Synapse `lookup_refresh_token`).
#[derive(Clone, Debug, PartialEq)]
pub struct RefreshTokenLookupResult {
    pub user_id: String,
    pub device_id: String,
    pub token: String,
    pub next_token_id: Option<i64>,
    pub has_next_refresh_token_been_refreshed: bool,
    pub has_next_access_token_been_used: bool,
    pub expiry_ts: Option<i64>,
    pub ultimate_session_expiry_ts: Option<i64>,
}

/// A UIAA session (`ui_auth_sessions`). Session store is SQL, never process
/// memory — two processes must see the same session.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UIAuthSessionData {
    pub session_id: String,
    pub creation_time: i64,
    pub serverdict: JsonValue,
    pub clientdict: JsonValue,
    pub uri: String,
    pub method: String,
    pub description: String,
}

/// Profile / membership display record for member lists and GET /profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileInfo {
    pub user_id: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
}

/// `devices` row (non-hidden unless asked). GET /devices shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRow {
    pub user_id: String,
    pub device_id: String,
    pub display_name: Option<String>,
    pub last_seen: Option<i64>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub hidden: bool,
}

/// `application_services` row — the durable mirror of the AS registry.
#[derive(Clone, Debug, PartialEq)]
pub struct ApplicationService {
    pub id: String,
    pub token: String,
    pub sender: String,
    pub url: Option<String>,
    pub hs_token: Option<String>,
    pub namespaces: Option<JsonValue>,
    pub protocols: Option<JsonValue>,
    pub rate_limited: bool,
    pub supports_ephemeral: bool,
    pub ip_range_whitelist: Option<String>,
}

/// `application_services_txns` row: event ids plus the ephemeral EDU payload
/// (Synapse persists both so a retry cannot lose them).
#[derive(Clone, Debug, PartialEq)]
pub struct ApplicationServiceTxn {
    pub as_id: String,
    pub txn_id: i64,
    pub event_ids: Vec<String>,
    pub ephemeral: Vec<JsonValue>,
}

/// AS connectivity state as the scheduler stores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationServiceState {
    Up,
    Down,
}

impl ApplicationServiceState {
    /// The Synapse wire/storage spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

/// Which per-type stream cursor on `application_services_state` is meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsStreamType {
    ReadReceipt,
    Presence,
    ToDevice,
    DeviceList,
}

/// One stored thumbnail geometry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThumbnailInfo {
    pub width: i32,
    pub height: i32,
    pub thumbnail_type: String,
    pub method: String,
    pub length: Option<i64>,
}

/// `pushers` row / GET /pushers entry.
#[derive(Clone, Debug, PartialEq)]
pub struct PusherConfig {
    pub user_name: String,
    pub profile_tag: String,
    pub kind: String,
    pub app_id: String,
    pub app_display_name: String,
    pub device_display_name: String,
    pub pushkey: String,
    pub ts: i64,
    pub lang: Option<String>,
    pub data: Option<JsonValue>,
    pub enabled: bool,
    pub device_id: Option<String>,
    pub last_stream_ordering: Option<i64>,
}

/// One `current_state_delta_stream` row in a sync window.
#[derive(Clone, Debug, PartialEq)]
pub struct StateDelta {
    pub event_type: String,
    pub state_key: String,
    pub event_id: Option<String>,
    pub prev_event_id: Option<String>,
}

/// Push rules for one user, with the baked-in defaults merged in.
#[derive(Clone, Debug, PartialEq)]
pub struct FilteredPushRules {
    pub rules: JsonValue,
    pub enabled: HashMap<String, bool>,
}

/// `rooms` + `room_stats_current` + `room_stats_state`.
#[derive(Clone, Debug, PartialEq)]
pub struct RoomWithStats {
    pub room_id: String,
    pub is_public: Option<bool>,
    pub creator: Option<String>,
    pub room_version: Option<String>,
    pub has_auth_chain_index: Option<bool>,
    pub joined_members: i32,
    pub invited_members: i32,
    pub left_members: i32,
    pub banned_members: i32,
    pub knocked_members: Option<i32>,
    pub name: Option<String>,
    pub canonical_alias: Option<String>,
    pub topic: Option<String>,
}

/// `room_retention` row: min/max lifetime in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub min_lifetime: Option<i64>,
    pub max_lifetime: Option<i64>,
}

/// POST /user_directory/search result rows plus the limited flag.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchResult {
    pub results: Vec<ProfileInfo>,
    pub limited: bool,
}

/// Public-room sort row for `/publicRooms` pagination.
#[derive(Clone, Debug, PartialEq)]
pub struct LargestRoomStats {
    pub room_id: String,
    pub joined_members: i32,
}

/// The new stream position of a written receipt, or `None` if it was older.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedPosition {
    pub stream_id: i64,
    pub instance_name: String,
}

/// Ordering of a receipted event, kept for getNotifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptOrderings {
    pub topological_ordering: i64,
    pub stream_ordering: i64,
}

/// `presence_stream` row. Liveness is Redis TTL; this is the durable stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPresenceState {
    pub user_id: String,
    pub state: String,
    pub last_active_ts: i64,
    pub last_user_sync_ts: i64,
    pub status_msg: Option<String>,
    pub currently_active: bool,
}

/// `e2e_device_keys_json` row plus the signatures folded in for queryKeys.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceKeysRow {
    pub user_id: String,
    pub device_id: String,
    pub ts_added_ms: i64,
    pub key_json: JsonValue,
    pub signatures: JsonValue,
}

/// `local_media_repository` metadata row.
#[derive(Clone, Debug, PartialEq)]
pub struct LocalMedia {
    pub media_id: String,
    pub media_type: Option<String>,
    pub media_length: Option<i64>,
    pub created_ts: Option<i64>,
    pub upload_name: Option<String>,
    pub user_id: Option<String>,
    pub quarantined_by: Option<String>,
    pub last_access_ts: Option<i64>,
    pub safe_from_quarantine: bool,
    pub authenticated: bool,
    pub sha256: Option<String>,
}

/// `local_media_repository_url_cache` row.
#[derive(Clone, Debug, PartialEq)]
pub struct UrlCache {
    pub url: String,
    pub response_code: Option<i32>,
    pub etag: Option<String>,
    pub expires_ts: Option<i64>,
    pub og: Option<JsonValue>,
    pub media_id: Option<String>,
    pub download_ts: Option<i64>,
}

/// `remote_media_cache` row, populated by the federation media fetch path.
#[derive(Clone, Debug, PartialEq)]
pub struct RemoteMedia {
    pub media_origin: String,
    pub media_id: String,
    pub media_type: Option<String>,
    pub created_ts: Option<i64>,
    pub upload_name: Option<String>,
    pub media_length: Option<i64>,
    pub filesystem_id: String,
    pub last_access_ts: Option<i64>,
    pub quarantined_by: Option<String>,
    pub authenticated: bool,
}

/// One row of the quarantined-media stream.
#[derive(Clone, Debug, PartialEq)]
pub struct QuarantinedMediaUpdate {
    pub stream_id: i64,
    pub instance_name: String,
    pub origin: Option<String>,
    pub media_id: String,
    pub quarantined: bool,
}

/// A pusher change on the pushers stream (add or delete).
#[derive(Clone, Debug, PartialEq)]
pub struct PusherDelta {
    pub user_name: String,
    pub app_id: String,
    pub pushkey: String,
    pub kind: Option<String>,
    pub deleted: bool,
}

/// One `push_rules_stream` row.
#[derive(Clone, Debug, PartialEq)]
pub struct PushRuleStreamRow {
    pub stream_id: i64,
    pub event_stream_ordering: i64,
    pub user_id: String,
    pub rule_id: String,
    pub op: String,
    pub priority_class: Option<i16>,
    pub priority: Option<i32>,
    pub conditions: Option<JsonValue>,
    pub actions: Option<JsonValue>,
}

/// One notification row for GET /notifications.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UserPushAction {
    pub room_id: String,
    pub event_id: String,
    pub stream_ordering: i64,
    pub topological_ordering: i64,
    pub received_ts: Option<i64>,
    pub actions: Vec<JsonValue>,
    pub highlight: bool,
    pub profile_tag: Option<String>,
}

/// Per-room unread counts for /sync (`unread_notifications` and threads).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomNotifCounts {
    pub notify_count: i64,
    pub unread_count: i64,
}

/// One HTTP-pusher delivery candidate in an event stream range.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HttpPushAction {
    pub room_id: String,
    pub event_id: String,
    pub stream_ordering: i64,
    pub actions: Vec<JsonValue>,
    pub user_id: String,
    pub profile_tag: Option<String>,
}

/// `rooms` row.
#[derive(Clone, Debug, PartialEq)]
pub struct RoomRow {
    pub room_id: String,
    pub is_public: Option<bool>,
    pub creator: Option<String>,
    pub room_version: Option<String>,
    pub has_auth_chain_index: Option<bool>,
}

/// Public-room listing row (rooms + stats + published set).
#[derive(Clone, Debug, PartialEq)]
pub struct PublicRoomRow {
    pub room_id: String,
    pub name: Option<String>,
    pub topic: Option<String>,
    pub canonical_alias: Option<String>,
    pub num_joined_members: i32,
}

/// `room_aliases` lookup result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomAliasMapping {
    pub room_id: String,
    pub creator: Option<String>,
}

/// Per-user member summary for getRoomSummary.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberSummary {
    pub user_id: String,
    pub membership: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
}

/// Invite payload for /sync `rooms.invite` (stripped invite state).
#[derive(Clone, Debug, PartialEq)]
pub struct InviteForUser {
    pub room_id: String,
    pub event_state: StateMap<JsonValue>,
}

/// The half-built event moving through the persist path.
#[derive(Clone, Debug, PartialEq)]
pub struct EventBase {
    pub event_id: String,
    pub room_id: String,
    pub sender: String,
    pub event_type: String,
    pub state_key: Option<String>,
    pub content: JsonValue,
    pub origin_server_ts: i64,
}

/// State resolution context attached to an event being persisted.
#[derive(Clone, Debug, PartialEq)]
pub struct UnpersistedEventContext {
    pub state_group: Option<i64>,
    pub state_before: StateMap<String>,
    pub app_service_requests: Vec<String>,
}

/// An event plus its persist context — the persist path's unit of work.
#[derive(Clone, Debug, PartialEq)]
pub struct Event(pub EventBase, pub UnpersistedEventContext);

/// Persist context alias used alongside [`Event`].
pub type EventContext = UnpersistedEventContext;

/// One row of GET /threads (thread root tip).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadListRow {
    pub thread_id: String,
    pub topological_ordering: i64,
    pub stream_ordering: i64,
}

/// One session of an e2e room-key backup.
#[derive(Clone, Debug, PartialEq)]
pub struct RoomKey {
    pub first_message_index: Option<i32>,
    pub forwarded_count: Option<i32>,
    pub is_verified: Option<bool>,
    pub session_data: JsonValue,
}

/// One signature entry of POST /keys/signatures/upload.
#[derive(Clone, Debug, PartialEq)]
pub struct SignatureListItem {
    pub user_id: String,
    pub key_id: String,
    pub target_user_id: String,
    pub target_device_id: String,
    pub signature: String,
}

/// A room_stats_current counter delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatsDelta {
    pub current_state_events: i32,
    pub joined_members: i32,
    pub invited_members: i32,
    pub left_members: i32,
    pub banned_members: i32,
    pub knocked_members: i32,
    pub local_users_in_room: i32,
}

/// Admin / room-list pagination order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomOrdering {
    Name,
    Size,
    CanonicalAlias,
    RoomId,
}

/// Which `(type, state_key)` rows a state query wants. `None` in either slot
/// is a wildcard; an empty filter includes everything.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StateFilter {
    pub types: Vec<(Option<String>, Option<String>)>,
}

/// GET/POST /publicRooms filter (the `filter.generic_search_term` family).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PublicRoomsFilter {
    pub generic_search_term: Option<String>,
    pub room_types: Option<Vec<String>>,
    pub not_room_types: Option<Vec<String>>,
}

/// A permission an IdP group can grant (see `docs/design/identity-federation.md`).
///
/// Stored as its [`Permission::as_str`] spelling in `group_permissions`;
/// [`Permission::parse`] is the reverse and returns `None` for unknown strings
/// so an operator can add rows by hand without breaking a reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    /// Server-admin operations (the union with `users.admin`).
    ServerAdmin,
    /// `createRoom`.
    CreateRooms,
    /// Media upload.
    MediaUpload,
    /// Register while registration is closed.
    RegistrationBypass,
    /// Raised login rate limit.
    RateLimitLogin,
    /// Raised registration rate limit.
    RateLimitRegister,
    /// Raised media rate limit.
    RateLimitMedia,
}

impl Permission {
    /// The wire/storage spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerAdmin => "server_admin",
            Self::CreateRooms => "create_rooms",
            Self::MediaUpload => "media_upload",
            Self::RegistrationBypass => "registration_bypass",
            Self::RateLimitLogin => "rate_limit_login",
            Self::RateLimitRegister => "rate_limit_register",
            Self::RateLimitMedia => "rate_limit_media",
        }
    }

    /// Parse the storage spelling; unknown values are `None`.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "server_admin" => Self::ServerAdmin,
            "create_rooms" => Self::CreateRooms,
            "media_upload" => Self::MediaUpload,
            "registration_bypass" => Self::RegistrationBypass,
            "rate_limit_login" => Self::RateLimitLogin,
            "rate_limit_register" => Self::RateLimitRegister,
            "rate_limit_media" => Self::RateLimitMedia,
            _ => return None,
        })
    }
}

impl std::str::FromStr for Permission {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value).ok_or(())
    }
}
