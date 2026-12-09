//! `sync` service group. One function per operationId.
//!
//! Synapse's cut: `rest/client/sync.py:SyncRestServlet` on top of
//! `handlers/sync.py:SyncHandler`, plus the sibling servlets this group owns
//! (`rest/client/{events,initial_sync,notifications,presence,filter,
//! read_marker,receipts,typing,sendtodevice}.py`). The deprecated v1 event
//! stream and initial-sync live in [`old_sync`]; the filter collection is
//! [`filter`].
//!
//! Every operation is a pure function of [`Ctx`] and the request. Stream
//! positions come from the durable `stream_sequences` / `stream_positions`
//! rows and are composed into a [`StreamToken`]; typing liveness and presence
//! liveness are Redis TTLs (`shitpost-ephemeral::Temp`), never process memory.
//! A long-poll `/sync` waits by polling the durable frontier with backoff —
//! a missed wake-up costs latency, never correctness (the design's
//! `algo-sync.json` open question on the notifier).

pub mod filter;
pub mod old_sync;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::client::filter::create_filter::v3::Request as CreateFilterRequest;
use ruma::api::client::filter::get_filter::v3::Request as GetFilterRequest;
use ruma::api::client::presence::get_presence::v3::Request as GetPresenceRequest;
use ruma::api::client::presence::get_presence::v3::Response as GetPresenceResponse;
use ruma::api::client::presence::set_presence::v3::{
    Request as SetPresenceRequest, Response as SetPresenceResponse,
};
use ruma::api::client::push::get_notifications;
use ruma::api::client::read_marker::set_read_marker;
use ruma::api::client::receipt::create_receipt;
use ruma::api::client::sync::sync_events::v3::LeftRoom;
use ruma::api::client::sync::sync_events::v3::{
    Ephemeral, GlobalAccountData, InviteState, InvitedRoom, JoinedRoom, KnockState, KnockedRoom,
    Presence, Request as SyncRequest, Response as SyncResponse, RoomAccountData, Rooms, State,
    StateEvents, Sticky, Timeline, ToDevice,
};
use ruma::api::client::to_device::send_event_to_device;
use ruma::api::client::typing::create_typing_event;
use ruma::api::error::ErrorKind;
use ruma::api::{IncomingRequestExt, OutgoingResponseExt};
use ruma::events::receipt::ReceiptThread;
use ruma::events::room::member::MembershipState;
use ruma::to_device::DeviceIdOrAllDevices;
use tokio::sync::broadcast::error::RecvError;

use ruma::presence::PresenceState;
use ruma::serde::Raw;
use ruma::{OwnedDeviceId, OwnedRoomId, OwnedUserId};
use serde_json::{Map, Value, json};
use shitpost_core::types::{Session, StoredEvent};
use shitpost_core::{
    ApiError, MultiWriterStreamToken, Result, RoomStreamToken, StreamInstances, StreamToken,
    TokenError,
};
use shitpost_data::sea_orm::ConnectionTrait;
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;
use crate::event_auth;
use crate::message::{UnsignedExtras, wire_stored};
use crate::visibility;
use shitpost_ephemeral::{RateLimit, Temp};

pub use filter::FilterCollection;

/// How long a `timeout=0`-less long-poll waits before answering with an empty
/// batch. Synapse waits the client's full timeout; we poll the durable
/// frontier this often and re-check.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Hard ceiling on a long-poll so a runaway `timeout=` cannot pin a worker.
const MAX_WAIT: Duration = Duration::from_secs(60);

/// Synapse's `status_msg` ceiling (`PresenceStatusRestServlet`): longer
/// messages are a `400 M_INVALID_PARAM`.
const MAX_STATUS_MSG_LENGTH: usize = 5000;

/// Per-user `POST /receipt/{type}/{id}` bucket: ten receipts, then two per
/// second. The bucket is the Redis leaky bucket (`Temp::rate_limit`), shared
/// across the deployment and keyed on the requester.
const RC_RECEIPT: RateLimit = RateLimit {
    burst_count: 10,
    rate_hz: 2.0,
};

// ---------------------------------------------------------------------------
// request plumbing: auth, path args, tokens
// ---------------------------------------------------------------------------

/// Resolve the request's access token to its meaning (Synapse
/// `Auth.get_user_by_req`).
pub(crate) async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    let token = bearer_token(request).ok_or_else(ApiError::missing_token)?;
    // Synapse tries the application service first: an `as_token` is not an
    // access token (api/auth/base.py:get_appservice_user). MSC1144 lets that
    // caller use /sync like any other user.
    if let Some(session) = crate::auth::login::get_appservice_user(ctx, request, &token).await? {
        return Ok(session);
    }
    let lookup = shitpost_data::repo::auth::get_user_by_access_token(&ctx.database, &token)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if let Some(valid_until) = lookup.valid_until_ms
        && valid_until <= shitpost_data::repo::auth::now_ms()
    {
        return Err(ApiError::unknown_token(true));
    }
    Ok(Session {
        user_id: lookup
            .user_id
            .parse()
            .map_err(|error| ApiError::internal_error(format!("users.name: {error}")))?,
        device_id: lookup.device_id.map(Into::into),
        appservice_id: lookup.appservice_id,
        is_guest: lookup.is_guest,
    })
}

fn bearer_token(request: &HttpRequest<Bytes>) -> Option<String> {
    if let Some(header) = request.headers().get(http::header::AUTHORIZATION)
        && let Ok(value) = header.to_str()
        && let Some(token) = value.strip_prefix("Bearer ")
    {
        return Some(token.to_owned());
    }
    let query = request.uri().query()?;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == "access_token")
        .map(|(_, value)| percent_decode(value))
}

/// Parse a ruma request from the HTTP request plus the route template.
///
/// `route` is the OpenAPI path with `{name}` placeholders; the values are
/// extracted from the request path in URL order, which is what
/// `try_from_http_request` wants.
pub(crate) fn parse_request<R>(request: HttpRequest<Bytes>, route: &str) -> Result<R>
where
    R: IncomingRequestExt,
{
    let path = request.uri().path().to_owned();
    let args = path_args(route, &path)?;
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let (parts, body) = request.into_parts();
    R::try_from_http_request(http::Request::from_parts(parts, body.as_ref()), &borrowed)
        .map_err(|error| ApiError::invalid_param(format!("request parse: {error}")))
}

/// `{name}` placeholder values from `path`, in URL order.
pub(crate) fn path_args(route: &str, path: &str) -> Result<Vec<String>> {
    let route_segments: Vec<&str> = route.split('/').filter(|s| !s.is_empty()).collect();
    let path_segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if route_segments.len() != path_segments.len() {
        return Err(ApiError::not_found(format!("no such route {path}")));
    }
    let mut out = Vec::new();
    for (template, actual) in route_segments.iter().zip(path_segments.iter()) {
        if template.starts_with('{') && template.ends_with('}') {
            out.push(percent_decode(actual));
        }
    }
    Ok(out)
}

/// Decode `%XX` escapes in one path or query segment.
pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

pub(crate) fn respond<R: OutgoingResponseExt>(response: R) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

pub(crate) fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

pub(crate) fn token_error(error: TokenError) -> ApiError {
    ApiError::invalid_param(error.to_string())
}

/// The stream-writer name <-> id mapping from `stream_positions`. Passed in to
/// every token encode/decode; never cached in process memory.
pub(crate) async fn stream_instances(ctx: &Ctx) -> Result<StreamInstances> {
    crate::stream_instances(ctx).await
}

/// The current position of every stream that feeds a [`StreamToken`]
/// (Synapse `EventSources.get_current_token`).
pub(crate) async fn current_stream_token(ctx: &Ctx) -> Result<StreamToken> {
    // The /sync `room_key` is the live events-stream position — the same
    // helper `events::current_events_stream_token` uses, so the allocator
    // watermark and `MAX(stream_ordering)` cannot drift apart between the
    // two call sites (Synapse `RoomEventSource.get_current_key` ->
    // `store.get_room_max_token`, stream.py:643-652).
    let events_stream = shitpost_data::repo::events::current_events_stream_token(&ctx.database)
        .await
        .map_err(db)?;
    let presence = shitpost_data::repo::ephemeral::get_current_presence_token(&ctx.database)
        .await
        .map_err(db)?;
    let receipt = shitpost_data::repo::ephemeral::get_max_receipt_stream_id(&ctx.database)
        .await
        .map_err(db)?;
    // The account-data token is the multiwriter-gap-skip watermark
    // (`MAX(stream_positions)`), not the allocator row: writers advance the
    // watermark in the same transaction as the row, so every id at or below
    // this token has committed (RESOLVED.md `multiwriter-gap-skip` step 3).
    let account_data = shitpost_data::repo::streams::stream_positions::get_current_token(
        &ctx.database,
        shitpost_data::repo::account_data::ACCOUNT_DATA_STREAM,
    )
    .await
    .map_err(db)?;
    // Push-rule writes allocate from `PUSH_RULES_STREAM_SEQUENCE`
    // (Synapse `EventSources.get_current_token` ->
    // `store.get_max_push_rules_stream_id`, push_rule.py:192-198 on the
    // `push_rules_stream_sequence` generator). The table is named
    // `push_rules_stream`; the allocator row is not.
    let push_rules = shitpost_data::repo::streams::stream_id_alloc::get_max_allocated(
        &ctx.database,
        shitpost_data::repo::push::PUSH_RULES_STREAM_SEQUENCE,
    )
    .await
    .map_err(db)?;
    // Per-user thread-subscription stream (MSC4306). Only the affected user's
    // token moves, but the shared key is the allocator watermark like every
    // other stream slot.
    let thread_subscriptions =
        shitpost_data::repo::thread_subscriptions::current_token(&ctx.database)
            .await
            .map_err(db)?;
    let to_device = shitpost_data::repo::to_device::get_to_device_stream_token(&ctx.database)
        .await
        .map_err(db)?;
    let device_list = shitpost_data::repo::streams::stream_id_alloc::get_max_allocated(
        &ctx.database,
        "device_lists_stream",
    )
    .await
    .map_err(db)?;
    let quarantined_media = media_quarantine_token(ctx).await?;
    let projection = shitpost_data::repo::streams::stream_positions::get_current_token(
        &ctx.database,
        shitpost_data::repo::membership_projection::STREAM,
    )
    .await
    .map_err(db)?;
    // MSC4429 profile updates. Writers advance the watermark in the same
    // transaction as the `profile_updates` row, so every id at or below this
    // token has committed.
    let profile_updates = shitpost_data::repo::streams::stream_positions::get_current_token(
        &ctx.database,
        crate::profile::PROFILE_UPDATES_STREAM,
    )
    .await
    .map_err(db)?;
    // The typing slot is the Redis `typing:serial` counter (Synapse
    // `EventSources.get_current_token` -> `typing.get_current_key`), NOT the
    // events stream: the two move independently, and feeding the events
    // position in here makes clients unable to advance their typing cursor.
    let typing = typing_stream_id(ctx).await?;
    Ok(StreamToken {
        room_key: RoomStreamToken::live(events_stream),
        presence_key: presence,
        typing_key: typing,
        receipt_key: MultiWriterStreamToken {
            stream: receipt,
            instance_map: BTreeMap::new(),
        },
        account_data_key: account_data,
        push_rules_key: push_rules,
        to_device_key: to_device,
        device_list_key: MultiWriterStreamToken {
            stream: device_list,
            instance_map: BTreeMap::new(),
        },
        groups_key: 0,
        un_partial_stated_rooms_key: 0,
        thread_subscriptions_key: thread_subscriptions,
        sticky_events_key: 0,
        quarantined_media_key: MultiWriterStreamToken {
            stream: quarantined_media,
            instance_map: BTreeMap::new(),
        },
        projection_key: MultiWriterStreamToken {
            stream: projection,
            instance_map: BTreeMap::new(),
        },
        profile_updates_key: profile_updates,
    })
}

async fn media_quarantine_token(ctx: &Ctx) -> Result<i64> {
    // Quarantine writes allocate from `QUARANTINED_MEDIA_SEQUENCE`
    // (`quarantined_media_id_seq`, Synapse `room.py:193`); the
    // `stream_sequences` row is not named after the
    // `quarantined_media_changes` table. Synapse feeds
    // `EventSources.get_current_token` -> `get_quarantined_media_stream_token`
    // (room.py:1332-1335) off that generator.
    shitpost_data::repo::media::get_max_allocated_quarantined_media_stream_id(&ctx.database)
        .await
        .map_err(db)
}

/// The global typing counter, or `0` when the temporary store is not
/// configured (typing is then simply absent).
async fn typing_stream_id(ctx: &Ctx) -> Result<i64> {
    if !ctx.temp.is_available() {
        return Ok(0);
    }
    ctx.temp
        .typing_stream_id()
        .await
        .map_err(|error| ApiError::internal_error(format!("typing: {error}")))
}

/// What one `/sync` must do about typing (RESOLVED.md `typing-presence-reset`).
///
/// The slot never moves backwards: the next token carries
/// `max(redis_counter, since.typing_key)`. When the Redis counter is observed
/// strictly behind the token the temporary stream was reset — emit a full
/// typing refresh and advance the counter past the token so the *next* token
/// still moves forward.
struct TypingWindow {
    /// The token the next batch carries.
    next_key: i64,
    /// Every room re-emits its current typing set this batch.
    reset: bool,
}

async fn prepare_typing_window(ctx: &Ctx, since_typing_key: i64) -> Result<TypingWindow> {
    let floor = since_typing_key;
    if !ctx.temp.is_available() {
        return Ok(TypingWindow {
            next_key: floor,
            reset: false,
        });
    }
    let counter = ctx
        .temp
        .typing_stream_id()
        .await
        .map_err(|error| ApiError::internal_error(format!("typing: {error}")))?;
    let reset = Temp::typing_stream_reset(counter, floor);
    let counter = if reset {
        // Advance the counter past the token so the stream is monotone again,
        // then clamp against the (already advanced) counter.
        ctx.temp
            .advance_typing_stream_id_past(floor)
            .await
            .map_err(|error| ApiError::internal_error(format!("typing: {error}")))?
    } else {
        counter
    };
    Ok(TypingWindow {
        next_key: Temp::clamp_typing_key(counter, floor),
        reset,
    })
}

// ---------------------------------------------------------------------------
// GET /sync
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/sync` — sync
///
/// Synapse: `rest/client/sync.py:SyncRestServlet` +
/// `handlers/sync.py:SyncHandler.wait_for_sync_for_user` /
/// `generate_sync_result`.
pub async fn sync(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    let device_id = session.device_id.as_ref().map(|d| d.to_string());
    crate::membership_projection::consume(ctx, &user_id).await?;
    crate::membership_projection::consume_wakeups(ctx, &user_id).await?;

    // The RAW `filter=` query value is what Synapse's
    // `Filtering.get_filter` parses (api/filtering.py:148-192): ruma's
    // `FilterDefinition`/`RoomEventFilter` have no MSC2326 labels fields, so
    // re-serializing the decoded definition would drop `org.matrix.labels`
    // before `labels_from_value` ever sees it.
    let filter_arg = request
        .uri()
        .query()
        .and_then(|query| old_sync::query_pairs(query).get("filter").cloned());
    let parsed: SyncRequest = parse_request(request, "/_matrix/client/v3/sync")?;
    // sync.yaml (`set_presence`): polling marks the client online by default,
    // `offline` leaves the stored presence alone, and `unavailable` marks it
    // idle.
    match parsed.set_presence {
        _ if !ctx.config.presence.enabled => {}
        PresenceState::Offline => {}
        PresenceState::Unavailable => apply_presence(ctx, &user_id, "unavailable", None).await?,
        _ => apply_presence(ctx, &user_id, "online", None).await?,
    }
    let filter = FilterCollection::resolve(ctx, &user_id, filter_arg.as_deref()).await?;

    let instances = stream_instances(ctx).await?;
    let now_token = current_stream_token(ctx).await?;
    let since = match &parsed.since {
        Some(raw) => Some(StreamToken::decode(raw, &instances).map_err(token_error)?),
        None => None,
    };

    // A `since` at or past `now` with no timeout is the empty fast path.
    // `full_state` ships a whole snapshot anyway, so it must not long-poll: the
    // answer is non-empty regardless of the timeout (Synapse returns the
    // `full_state` result as soon as it is generated).
    let mut now_token = now_token;
    if !parsed.full_state {
        let timeout = parsed.timeout.unwrap_or_default();
        wait_for_stream_progress(ctx, &since, &now_token, timeout).await?;
        now_token = current_stream_token(ctx).await?;
    }

    // Ack the to-device messages the client has already seen (Synapse
    // `generate_sync_result` deletes `<= since.to_device_key`).
    if let Some(since) = &since
        && let Some(device_id) = &device_id
    {
        ack_to_device(ctx, &user_id, device_id, since.to_device_key).await?;
    }

    let (response, unread_counts) = generate_sync_result(
        ctx,
        &user_id,
        device_id.as_deref(),
        &filter,
        since.as_ref(),
        &now_token,
        parsed.full_state,
        parsed.use_state_after,
    )
    .await?;
    let profile_updates =
        generate_profile_updates(ctx, &user_id, &filter, since.as_ref(), &now_token).await?;
    let msc2654 = ctx.config.msc2654_enabled;
    let msc3773_twin = ctx.config.msc3773_enabled && filter.unread_thread_notifications_unstable();
    if msc2654 || msc3773_twin || !profile_updates.is_empty() {
        let encoded = response
            .try_into_http_response::<Vec<u8>>()
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let mut body: Value = serde_json::from_slice(encoded.body())
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if let Some(joined) = body
            .get_mut("rooms")
            .and_then(Value::as_object_mut)
            .and_then(|rooms| rooms.get_mut("join"))
            .and_then(Value::as_object_mut)
        {
            for (room_id, room) in joined.iter_mut() {
                if msc3773_twin
                    && let Some(threads) = room.get("unread_thread_notifications").cloned()
                {
                    // MSC3773: a client that asked through the unstable filter
                    // spelling gets both response spellings for the per-thread
                    // map, but only while the MSC is advertised.
                    room["org.matrix.msc3773.unread_thread_notifications"] = threads;
                }
                if msc2654 && let Some(count) = unread_counts.get(room_id.as_str()) {
                    room["org.matrix.msc2654.unread_count"] = json!(count);
                }
            }
        }
        if !profile_updates.is_empty() {
            // MSC4429: unstable clients get the unstable response key, stable
            // ones the stable one.
            let key = if filter.profile_fields_unstable() {
                "org.matrix.msc4429.users"
            } else {
                "users"
            };
            body[key] = json!(profile_updates);
        }
        return old_sync::json_response(&body);
    }
    respond(response)
}

/// Long-poll: return once the durable frontier has moved past `since`, or the
/// timeout expires. Synapse's `Notifier.wait_for_events` is in-process and
/// forbidden here; polling the frontier is the stateless substitute.
/// Fallback poll when a hint channel exists: idle waits then cost ~0.2 frontier
/// reads/s instead of 2, and a missed hint costs at most one interval of
/// latency. Re-published hints (typing, receipts) regularly cut it short.
const FALLBACK_POLL: Duration = Duration::from_secs(5);

/// Frontier reads the wait loop performs. Relaxed: only tests read it, and only
/// for ratios.
static FRONTIER_READS: AtomicUsize = AtomicUsize::new(0);

/// Spread the fallback deadline by ±20 % so a process restart (or a mass
/// reconnect) does not re-arm every waiter on the same millisecond.
fn jittered(base: Duration) -> Duration {
    static SEED: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    let mut x = SEED.load(Ordering::Relaxed);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    SEED.store(x, Ordering::Relaxed);
    let base_ms = base.as_millis() as u64;
    let span = base_ms / 5;
    let offset = if span == 0 { 0 } else { x % (2 * span + 1) };
    Duration::from_millis(base_ms - span + offset)
}

/// Long-poll: return once the durable frontier has moved past `since`, or the
/// timeout expires.
///
/// Synapse's `Notifier.wait_for_events` is in-process and forbidden here. The
/// substitute is a cross-process hint: writers publish the stream they committed
/// to (`shitpost:streams`), this process fans it into a broadcast, and the wait
/// races `recv()` against a slow fallback poll. The hint is not authoritative —
/// `Lagged`, a closed hub, a dropped publish and a Redis restart all just fall
/// back to reading the frontier, so correctness never depends on it.
async fn wait_for_stream_progress(
    ctx: &Ctx,
    since: &Option<StreamToken>,
    now: &StreamToken,
    timeout: Duration,
) -> Result<()> {
    if timeout.is_zero() {
        return Ok(());
    }
    let Some(since) = since else {
        return Ok(());
    };
    let deadline = Instant::now() + timeout.min(MAX_WAIT);

    // Subscribe BEFORE the first frontier read: a write committing between the
    // read and the wait would otherwise wake nobody (lost wakeup).
    let mut hint = ctx.notify.subscribe();
    // With no Redis the hub never fires; the interval then stays the old poll
    // so behavior without hints is exactly the previous one.
    let fallback = if ctx.notify.is_available() {
        FALLBACK_POLL
    } else {
        POLL_INTERVAL
    };

    let mut current = now.clone();
    while current == *since {
        if Instant::now() >= deadline {
            return Ok(());
        }
        tokio::select! {
            biased;
            received = hint.recv() => match received {
                // Any hint means "maybe changed", a lagged ring most of all:
                // re-read the frontier on the next line either way.
                Ok(_) | Err(RecvError::Lagged(_)) | Err(RecvError::Closed) => {}
            },
            _ = tokio::time::sleep(jittered(fallback)) => {}
        }
        FRONTIER_READS.fetch_add(1, Ordering::Relaxed);
        current = current_stream_token(ctx).await?;
    }
    Ok(())
}

/// Synapse `generate_sync_result` (handlers/sync.py:1848-2019).
#[allow(clippy::too_many_arguments)]
async fn generate_sync_result(
    ctx: &Ctx,
    user_id: &str,
    device_id: Option<&str>,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
    full_state: bool,
    use_state_after: bool,
) -> Result<(SyncResponse, BTreeMap<String, i64>)> {
    let instances = stream_instances(ctx).await?;
    // The typing slot is clamped against the client's token before the next
    // batch is encoded (RESOLVED.md `typing-presence-reset`).
    let typing = prepare_typing_window(ctx, since.map(|s| s.typing_key).unwrap_or(0)).await?;
    let mut now = now.clone();
    now.typing_key = typing.next_key;

    let (rooms, partial, unread_counts) = generate_rooms(
        ctx,
        user_id,
        filter,
        since,
        &now,
        typing.reset,
        full_state,
        use_state_after,
    )
    .await?;
    let account_data =
        generate_global_account_data(ctx, user_id, filter, since, full_state).await?;
    let (presence, presence_key) =
        generate_presence(ctx, user_id, filter, since, &now, full_state, &rooms).await?;
    now.presence_key = presence_key;
    let mut next_batch = now.encode(&instances).map_err(token_error)?;
    if partial {
        next_batch = match since {
            Some(since) => since.encode(&instances).map_err(token_error)?,
            None => {
                let mut retry = now.clone();
                retry.room_key = RoomStreamToken::live(0);
                retry.projection_key = MultiWriterStreamToken::default();
                retry.encode(&instances).map_err(token_error)?
            }
        };
    }
    let to_device = generate_to_device(ctx, user_id, device_id, since, &now).await?;
    let device_lists = generate_device_lists(ctx, user_id, since).await?;

    let mut response = SyncResponse::new(next_batch);
    response.rooms = rooms;
    response.account_data = account_data;
    response.presence = presence;
    response.to_device = to_device;
    response.device_lists = device_lists;
    response.device_one_time_keys_count = one_time_key_counts(ctx, user_id, device_id).await?;
    response.device_unused_fallback_key_types =
        Some(unused_fallback_key_types(ctx, user_id, device_id).await?);
    Ok((response, unread_counts))
}

/// MSC4429 `users.<id>.profile_updates` / `.all` from the profile-updates
/// stream. Only users sharing a joined room with the requester (plus the
/// requester) are visible; `changed` resolves the window's latest value per
/// field (`null` once the field is gone) and `all` reads the current values.
async fn generate_profile_updates(
    ctx: &Ctx,
    user_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
) -> Result<BTreeMap<String, Value>> {
    let selection = filter.profile_fields();
    if selection.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut allowed: BTreeSet<String> = BTreeSet::from([user_id.to_owned()]);
    for room_id in shitpost_data::repo::rooms::get_rooms_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        for member in shitpost_data::repo::rooms::get_users_in_room(&ctx.database, &room_id)
            .await
            .map_err(db)?
        {
            allowed.insert(member);
        }
    }

    let mut out: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    if selection.all {
        for other in &allowed {
            let fields = current_profile_fields(ctx, other, selection).await?;
            if !fields.is_empty() {
                out.entry(other.clone())
                    .or_default()
                    .insert("all".to_owned(), Value::Object(fields));
            }
        }
    }
    if selection.changed
        && let Some(since) = since
    {
        // Later rows win: one entry per (user, field), the latest value.
        let mut changed: BTreeMap<(String, String), Value> = BTreeMap::new();
        for (other, field) in crate::profile::profile_updates_between(
            &ctx.database,
            since.profile_updates_key,
            now.profile_updates_key,
        )
        .await?
        {
            if !allowed.contains(&other) || !selection.includes(&field) {
                continue;
            }
            let value = current_profile_field(ctx, &other, &field).await?;
            changed.insert((other, field), value);
        }
        for ((other, field), value) in changed {
            let entry = out
                .entry(other)
                .or_default()
                .entry("profile_updates".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(object) = entry.as_object_mut() {
                object.insert(field, value);
            }
        }
    }
    Ok(out
        .into_iter()
        .map(|(user, fields)| (user, Value::Object(fields)))
        .collect())
}

/// Every selected, currently set field of one profile.
async fn current_profile_fields(
    ctx: &Ctx,
    user_id: &str,
    selection: &filter::ProfileFields,
) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    let profile = shitpost_data::repo::accounts::get_profileinfo(&ctx.database, user_id).await?;
    if selection.includes("displayname")
        && let Some(value) = profile.display_name
    {
        out.insert("displayname".to_owned(), Value::String(value));
    }
    if selection.includes("avatar_url")
        && let Some(value) = profile.avatar_url
    {
        out.insert("avatar_url".to_owned(), Value::String(value));
    }
    for (field, value) in
        shitpost_data::repo::accounts::get_profile_fields(&ctx.database, user_id).await?
    {
        if selection.includes(&field) {
            out.insert(field, value);
        }
    }
    Ok(out)
}

/// One field's current value, `null` when the profile no longer has it (the
/// MSC4429 clearing signal).
async fn current_profile_field(ctx: &Ctx, user_id: &str, field: &str) -> Result<Value> {
    let value = match field {
        "displayname" => {
            shitpost_data::repo::accounts::get_profile_displayname(&ctx.database, user_id)
                .await?
                .map(Value::String)
        }
        "avatar_url" => {
            shitpost_data::repo::accounts::get_profile_avatar_url(&ctx.database, user_id)
                .await?
                .map(Value::String)
        }
        field => {
            shitpost_data::repo::accounts::get_profile_field(&ctx.database, user_id, field).await?
        }
    };
    Ok(value.unwrap_or(Value::Null))
}

// ---------------------------------------------------------------------------
// rooms
// ---------------------------------------------------------------------------

/// Synapse `_generate_sync_entry_for_rooms` + `_get_room_changes_for_*`.
#[allow(clippy::too_many_arguments)]
async fn generate_rooms(
    ctx: &Ctx,
    user_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
    typing_reset: bool,
    full_state: bool,
    use_state_after: bool,
) -> Result<(Rooms, bool, BTreeMap<String, i64>)> {
    // Synapse `generate_sync_result` (handlers/sync.py:1767-1787) decides
    // whether `_generate_sync_entry_for_rooms` runs AT ALL:
    // `include_presence_data = presence_enabled and not blocks_all_presence()`
    // (presence is always enabled in this cut — `presence_timeout` is the only
    // presence knob) and `include_device_list_updates = bool(since_token and
    // since_token.device_list_key)` — `device_list_key` is a
    // `MultiWriterStreamToken`, which is always truthy, so that clause is just
    // "a since token is provided" (the comment at sync.py:1776 agrees). When
    // `blocks_all_rooms()` (api/filtering.py:278-279, `room.rooms == []`) and
    // neither of those needs the room data, the whole function is skipped:
    // joined, invited, knocked and left all stay empty and `invited` /
    // `knocked` are never extended (sync.py:2347-2348 is inside it). The
    // `since.is_some()` clause means this only ever bites an initial sync —
    // exactly the reachable divergence.
    let include_presence_data =
        ctx.config.presence.enabled && !presence_blocks_all(filter.presence_filter());
    if filter.blocks_all_rooms() && !include_presence_data && since.is_none() {
        return Ok((Rooms::new(), false, BTreeMap::new()));
    }
    let mut rooms = Rooms::new();
    let mut partial = false;
    // MSC2654 `org.matrix.msc2654.unread_count` is a ROOM-level key (Synapse
    // sync.py:2986-2987 is outside the counts block). Only collected while the
    // switch is on, so the disabled path pays nothing.
    let msc2654 = ctx.config.msc2654_enabled;
    let mut unread_counts: BTreeMap<String, i64> = BTreeMap::new();

    // Synapse `_get_room_changes_for_incremental_sync` (sync.py:2411-2461)
    // computes `newly_joined_rooms` once and carries the flag on each
    // `RoomSyncResultBuilder`; `_generate_room_entry` then keys the state
    // delta off it (see `generate_joined_room`). Initial sync has no window,
    // so the flag is empty there — `since` is already `None` and
    // `full_state` covers it.
    let newly_joined: Vec<String> = match since {
        Some(since) => newly_joined_rooms(ctx, user_id, &since.room_key).await?,
        None => Vec::new(),
    };
    let mut joined =
        shitpost_data::repo::membership_projection::joined_rooms(&ctx.database, user_id)
            .await
            .map_err(db)?;
    for room_id in shitpost_data::repo::rooms::get_rooms_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        if !joined.contains(&room_id) {
            joined.push(room_id);
        }
    }
    joined.sort();
    for room_id in joined {
        let placement = match &ctx.cluster {
            Some(cluster) => cluster
                .directory()
                .get_room(&room_id)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?,
            None => None,
        };
        if let Some(placement) = &placement
            && placement.region
                != ctx
                    .cluster
                    .as_ref()
                    .map(|c| c.self_region())
                    .unwrap_or_default()
        {
            // Stopgap until a placement-local resume position is stored: the
            // home token's room_key is from another shard's sequence, so
            // passing it would skip or replay events. Full state is correct.
            match crate::internal::call_room_sync(
                ctx,
                &placement.region,
                &room_id,
                placement.fence,
                user_id,
                None,
                true,
            )
            .await
            {
                Ok(value) => match serde_json::from_value::<JoinedRoom>(value.clone()) {
                    Ok(room) => {
                        if let Ok(id) = room_id.parse() {
                            rooms.join.insert(id, room);
                        }
                        if let Some(count) = value
                            .get("org.matrix.msc2654.unread_count")
                            .and_then(Value::as_i64)
                        {
                            unread_counts.insert(room_id.clone(), count);
                        }
                    }
                    Err(error) => {
                        partial = true;
                        tracing::warn!(%error, %room_id, "remote sync room JSON");
                    }
                },
                Err(error) => {
                    partial = true;
                    tracing::warn!(%error, %room_id, "remote sync room");
                }
            }
            continue;
        }
        let (entry, unread_count) = generate_joined_room(
            ctx,
            user_id,
            &room_id,
            filter,
            since,
            now,
            typing_reset,
            full_state,
            use_state_after,
            newly_joined.iter().any(|r| r == &room_id),
        )
        .await?;
        // Synapse `JoinedSyncResult.__bool__` (handlers/sync.py:158-167)
        // decides emission: timeline/state/ephemeral/account_data/sticky only
        // — "nb the notification count does not, er, count: if there's nothing
        // else in the result, we don't need to send it". The room is appended
        // inside `if room_sync or always_include` (sync.py:2951), where
        // `always_include` is the request's `full_state` (sync.py:2341).
        // Gating on ruma `JoinedRoom::is_empty()` is wrong twice over: it ANDs
        // in `unread_notifications.is_empty()` (never empty once the counts
        // are written explicitly) and `Timeline::is_empty` counts a set
        // `prev_batch` as non-empty, so every joined room was emitted forever.
        if joined_room_has_updates(&entry) || full_state {
            rooms.join.insert(
                room_id.parse().unwrap_or_else(|_| {
                    OwnedRoomId::try_from("!invalid:localhost").expect("static room id")
                }),
                entry,
            );
            if msc2654 {
                unread_counts.insert(room_id.clone(), unread_count);
            }
        }
    }

    // Synapse `_get_room_changes_for_incremental_sync` (sync.py:2463-2495):
    // an invite (or knock) is only reported when its event `persisted_after`
    // the `since` token; an initial sync reports every one. Reporting them
    // unconditionally re-sent every standing invite on every /sync.
    let invited = shitpost_data::repo::rooms::get_rooms_for_local_user_where_membership_is(
        &ctx.database,
        user_id,
        &[MembershipState::Invite],
    )
    .await
    .map_err(db)?;
    for (room_id, stream, _) in invited {
        if since.is_some_and(|since| stream <= since.room_key.stream) {
            continue;
        }
        let entry = generate_invited_room(ctx, user_id, &room_id).await?;
        // `InvitedSyncResult.__bool__` is unconditionally true: an empty
        // stripped state is still a room entry, not a reason to drop it.
        rooms.invite.insert(
            room_id
                .parse()
                .map_err(|error| ApiError::internal_error(format!("room_id {room_id}: {error}")))?,
            entry,
        );
    }

    let knocked = shitpost_data::repo::rooms::get_rooms_for_local_user_where_membership_is(
        &ctx.database,
        user_id,
        &[MembershipState::Knock],
    )
    .await
    .map_err(db)?;
    for (room_id, stream, _) in knocked {
        if since.is_some_and(|since| stream <= since.room_key.stream) {
            continue;
        }
        let entry = generate_knocked_room(ctx, user_id, &room_id).await?;
        // Knocks have the same unconditional emission rule as invites.
        rooms.knock.insert(
            room_id
                .parse()
                .map_err(|error| ApiError::internal_error(format!("room_id {room_id}: {error}")))?,
            entry,
        );
    }

    // Leave/ban. Synapse's two paths both run unconditionally here and gate
    // per room: `_get_room_changes_for_initial_sync` (sync.py:2688-2703)
    // ALWAYS sends down rooms we were banned from or kicked from and applies
    // `include_leave` only to a voluntary leave (the user is the sender of
    // their own leave) — `include_leave` is otherwise ignored, sync.py:2695
    // is its only xref and the incremental path never reads it; while
    // `_get_room_changes_for_incremental_sync` bails on a leave that predates
    // the since token (sync.py:2532-2536).
    {
        let left = shitpost_data::repo::rooms::get_rooms_for_local_user_where_membership_is(
            &ctx.database,
            user_id,
            &[MembershipState::Leave, MembershipState::Ban],
        )
        .await
        .map_err(db)?;
        for (room_id, stream, _topo) in left {
            // Synapse `_get_room_changes_for_incremental_sync` (sync.py:2532-2536):
            // "If the leave event happened before the since token then we bail" —
            // `not leave_position.persisted_after(since_token.room_key)`
            // (types/__init__.py:1523-1527, strictly `token < stream`), i.e.
            // `leave_position.stream <= since.room_key.stream`. Without this an
            // old left room is still emitted whenever the request asks for
            // full_state (the forced state block trips
            // `ArchivedSyncResult.__bool__`) or when room account data moved
            // inside the window; Synapse never even builds the archived entry.
            if since.is_some_and(|since| stream <= since.room_key.stream) {
                continue;
            }
            // Initial sync (sync.py:2688-2696): "Always send down rooms we were
            // banned from or kicked from." `include_leave` gates ONLY a
            // voluntary leave — `leave` whose sender is the user themself.
            if since.is_none() && !filter.include_leave() {
                let voluntary_leave =
                    match shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
                        &ctx.database,
                        user_id,
                        &room_id,
                    )
                    .await
                    .map_err(db)?
                    {
                        Some((event_id, membership)) if membership == "leave" => {
                            let sender = shitpost_data::repo::events::get_event_json(
                                &ctx.database,
                                &event_id,
                            )
                            .await
                            .map_err(db)?
                            .and_then(|json| serde_json::from_str::<Value>(&json).ok())
                            .and_then(|value| {
                                value
                                    .get("sender")
                                    .and_then(|sender| sender.as_str())
                                    .map(str::to_owned)
                            });
                            sender.as_deref() == Some(user_id)
                        }
                        _ => false,
                    };
                if voluntary_leave {
                    continue;
                }
            }
            // Synapse marks a room `newly_joined` when we joined at some point
            // since the last sync EVEN IF we have since left ("We want to
            // figure out if we joined the room at some point since the last
            // sync (even if we have since left)", sync.py:2428-2431), and the
            // archived `RoomSyncResultBuilder` reads the SAME flag
            // (sync.py:2563) so `_generate_room_entry` forces the room-level
            // `full_state` (sync.py:2759-2762). The shared
            // `newly_joined_rooms` set only covers rooms we are still joined
            // to; a join-then-leave in one window is picked up here.
            let newly_joined_room = newly_joined.iter().any(|r| r == &room_id)
                || match since {
                    Some(since) if stream > since.room_key.stream => {
                        newly_joined_before_leave(
                            ctx,
                            user_id,
                            &room_id,
                            since.room_key.stream,
                            stream,
                        )
                        .await?
                    }
                    _ => false,
                };
            let entry = generate_left_room(
                ctx,
                user_id,
                &room_id,
                filter,
                since,
                now,
                stream,
                full_state,
                newly_joined_room,
            )
            .await?;
            // Same `or always_include` as the joined gate (sync.py:2951) and
            // the shared archived gate (sync.py:2999
            // `if archived_room_sync or always_include`, where
            // `always_include` is `sync_result_builder.full_state`,
            // sync.py:2341): a `full_state` request ships the otherwise-empty
            // archived entry too, so a ban/leave that carries no visible
            // timeline, state delta or account data is still reported.
            if left_room_has_updates(&entry) || full_state {
                rooms.leave.insert(
                    room_id.parse().map_err(|error| {
                        ApiError::internal_error(format!("room_id {room_id}: {error}"))
                    })?,
                    entry,
                );
            }
        }
    }
    Ok((rooms, partial, unread_counts))
}

/// Internal fan-in: projection stream rows for one user/room.
pub async fn internal_projection(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    room_id: &str,
    user_id: &str,
    after: i64,
) -> Result<serde_json::Value> {
    let session = crate::internal::session(ctx, request)
        .await?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if session.user_id.as_str() != user_id {
        return Err(ApiError::unknown_token(false));
    }
    let rows = shitpost_data::repo::membership_projection::stream_after(
        &ctx.database,
        room_id,
        user_id,
        after,
        500,
    )
    .await
    .map_err(db)?;
    Ok(serde_json::json!({ "rows": rows }))
}

/// Internal seed: record one membership event into this home's projection.
pub async fn internal_seed_projection(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    room_id: &str,
) -> Result<serde_json::Value> {
    let session = crate::internal::session(ctx, request)
        .await?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    let value: serde_json::Value = serde_json::from_slice(request.body())
        .map_err(|error| ApiError::bad_json(error.to_string()))?;
    let event = &value["event"];
    let event_id = event["event_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_json("projection seed has no event_id"))?;
    if event["room_id"].as_str() != Some(room_id) {
        return Err(ApiError::bad_json("projection seed room mismatch"));
    }
    let user_id = event["state_key"]
        .as_str()
        .ok_or_else(|| ApiError::bad_json("projection seed has no state_key"))?;
    if session.user_id.as_str() != user_id {
        return Err(ApiError::unknown_token(false));
    }
    let membership = event["content"]["membership"].as_str().unwrap_or("leave");
    let stream_ordering = value["stream_ordering"].as_i64().unwrap_or(0);
    let region = value["region"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            ctx.cluster
                .as_ref()
                .map(|cluster| cluster.self_region().to_owned())
        })
        .unwrap_or_default();
    let event_json = event.to_string();
    let position = shitpost_data::repo::membership_projection::record(
        &ctx.database,
        event_id,
        room_id,
        user_id,
        membership,
        stream_ordering,
        &event_json,
        &region,
    )
    .await
    .map_err(db)?;
    Ok(serde_json::json!({ "position": position }))
}

/// Internal fan-in: newest wakeup position for one user/room.
pub async fn internal_wakeups(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    room_id: &str,
    user_id: &str,
    after: i64,
) -> Result<serde_json::Value> {
    let session = crate::internal::session(ctx, request)
        .await?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if session.user_id.as_str() != user_id {
        return Err(ApiError::unknown_token(false));
    }
    let rows = shitpost_data::repo::wakeup::after(&ctx.database, user_id, room_id, after)
        .await
        .map_err(db)?;
    let last = rows.last().map(|row| row.0).unwrap_or(0);
    Ok(serde_json::json!({ "last": last }))
}

/// Internal fan-in: build one joined-room section for a remote home.
pub async fn internal_sync_room(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    room_id: &str,
    user_id: &str,
    since: Option<&str>,
    full_state: bool,
) -> Result<serde_json::Value> {
    let session = crate::internal::session(ctx, request)
        .await?
        .ok_or_else(|| ApiError::unknown_token(false))?;
    if session.user_id.as_str() != user_id {
        return Err(ApiError::unknown_token(false));
    }
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    let placement = cluster
        .directory()
        .get_room(room_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("Room not found"))?;
    if let Some(fence) = request
        .headers()
        .get(crate::internal::FENCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        && fence < placement.fence
    {
        return Err(ApiError::internal_error("stale placement fence"));
    }
    let instances = stream_instances(ctx).await?;
    let since = since
        .map(|value| StreamToken::decode(value, &instances).map_err(token_error))
        .transpose()?;
    let now = current_stream_token(ctx).await?;
    let filter = FilterCollection::new(Default::default());
    let (room, unread_count) = generate_joined_room(
        ctx,
        user_id,
        room_id,
        &filter,
        since.as_ref(),
        &now,
        false,
        full_state,
        false,
        false,
    )
    .await?;
    let mut value =
        serde_json::to_value(room).map_err(|error| ApiError::internal_error(error.to_string()))?;
    if ctx.config.msc2654_enabled
        && let Some(object) = value.as_object_mut()
    {
        object.insert(
            "org.matrix.msc2654.unread_count".to_owned(),
            json!(unread_count),
        );
    }
    Ok(value)
}

/// Synapse `_generate_room_entry` for a joined room.
#[allow(clippy::too_many_arguments)]
async fn generate_joined_room(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
    typing_reset: bool,
    full_state: bool,
    use_state_after: bool,
    newly_joined: bool,
) -> Result<(JoinedRoom, i64)> {
    let mut entry = JoinedRoom::new();

    // Synapse keys BOTH the timeline page and the state delta on the
    // ROOM-level token, not the request's:
    // `_get_room_changes_for_incremental_sync` sets
    // `since_token=None if newly_joined else since_token` (sync.py:2603-2614)
    // and `_generate_room_entry` forces
    // `full_state = room_builder.full_state or newly_joined or sync_result_builder.full_state`
    // (sync.py:2759-2762), so `compute_state_delta` takes the
    // `_compute_state_delta_for_full_sync` branch with
    // `previous_timeline_end={}` (sync.py:1236-1241, 1355-1382). A just-joined
    // room therefore ships its FULL pre-join state block — the client has no
    // earlier state to overlay — instead of an empty (since, now] window.
    let room_since = if newly_joined { None } else { since };
    let room_full_state = full_state || newly_joined;
    let (timeline, timeline_start) = load_filtered_recents(
        ctx,
        user_id,
        room_id,
        filter,
        room_since.map(|s| s.room_key.clone()),
        now.room_key.clone(),
        newly_joined,
    )
    .await?;
    let state = compute_state_delta(
        ctx,
        user_id,
        room_id,
        filter,
        room_since,
        &timeline.events,
        timeline.limited,
        &timeline_start,
        &now.room_key,
        room_full_state,
        use_state_after,
    )
    .await?;
    entry.timeline = timeline;
    entry.state = state;

    entry.ephemeral =
        generate_room_ephemeral(ctx, user_id, room_id, filter, since, now, typing_reset).await?;
    entry.account_data =
        generate_room_account_data(ctx, user_id, room_id, filter, since, now).await?;
    entry.sticky =
        generate_room_sticky(ctx, user_id, room_id, &entry.timeline.events, since).await?;

    // Synapse `_generate_room_entry` (handlers/sync.py:2953-2979): the full
    // `RoomNotifCounts`. When the MSC3773 `unread_thread_notifications` filter
    // flag is ON, `unread_notifications` is the main timeline alone and the
    // per-thread map carries each thread; when it is OFF (the default) the
    // ELSE branch sums every thread's counts into the main block so clients
    // that do not set the flag still see the whole room's badge.
    let counts = shitpost_data::repo::push::get_unread_notif_counts_by_room_for_user(
        &ctx.database,
        user_id,
        room_id,
    )
    .await
    .map_err(db)?;
    // MSC2654's room-level `org.matrix.msc2654.unread_count` is the same value
    // the Synapse branch assigns to `room_sync.unread_count`
    // (handlers/sync.py:4019-4047): main-timeline alone under the MSC3773
    // thread filter, every thread summed otherwise.
    let unread_count;
    if filter.unread_thread_notifications() {
        entry.unread_notifications = unread_notifications_count(&counts.main_timeline);
        unread_count = counts.main_timeline.unread_count;
        let mut threads = BTreeMap::new();
        for (thread_id, thread_counts) in &counts.threads {
            let Ok(root) = thread_id.parse::<ruma::OwnedEventId>() else {
                continue;
            };
            threads.insert(root, unread_notifications_count(thread_counts));
        }
        entry.unread_thread_notifications = threads;
    } else {
        let mut total = counts.main_timeline;
        for thread_counts in counts.threads.values() {
            total.notify_count += thread_counts.notify_count;
            total.unread_count += thread_counts.unread_count;
            total.highlight_count += thread_counts.highlight_count;
        }
        entry.unread_notifications = unread_notifications_count(&total);
        unread_count = total.unread_count;
    }
    Ok((entry, unread_count))
}

/// Synapse's `unread_notifications` block: `notification_count` +
/// `highlight_count`. Both keys are always written once the room entry is
/// emitted (handlers/sync.py:2978-2979, RESOLVED.md `unread-thread-notifications`
/// — the stable counts are emitted ALWAYS), including explicit zeroes, so a
/// client that clears a badge only on an explicit 0 sees the clear.
fn unread_notifications_count(
    counts: &shitpost_data::repo::push::NotifCounts,
) -> ruma::api::client::sync::sync_events::UnreadNotificationsCount {
    let mut out = ruma::api::client::sync::sync_events::UnreadNotificationsCount::new();
    out.notification_count = Some(
        ruma::UInt::try_from(counts.notify_count.max(0) as u64)
            .unwrap_or_else(|_| ruma::UInt::from(0u32)),
    );
    out.highlight_count = Some(
        ruma::UInt::try_from(counts.highlight_count.max(0) as u64)
            .unwrap_or_else(|_| ruma::UInt::from(0u32)),
    );
    out
}

/// The shared emission core of Synapse's `JoinedSyncResult.__bool__`
/// (handlers/sync.py:158-167) and `ArchivedSyncResult.__bool__`
/// (sync.py:170-180): `timeline or state or account_data`.
///
/// Mirroring Synapse exactly matters here: `TimelineBatch.__bool__`
/// (sync.py:133-137) is `bool(self.events)` — `limited` / `prev_batch` alone
/// do not make the timeline "present" — while ruma's `Timeline::is_empty`
/// treats a set `prev_batch` as non-empty, and ruma's `JoinedRoom::is_empty`
/// / `LeftRoom::is_empty` AND that in (plus
/// `unread_notifications.is_empty()` for the joined shape). Using either
/// ruma helper as the emission gate emits every room on every /sync.
fn room_entry_has_updates(
    timeline: &Timeline,
    state: &State,
    account_data: &RoomAccountData,
) -> bool {
    !timeline.events.is_empty() || !state.is_empty() || !account_data.is_empty()
}

/// Synapse `JoinedSyncResult.__bool__` (handlers/sync.py:158-167) on top of
/// [`room_entry_has_updates`]: `ephemeral` counts too, the comment is
/// explicit that the notification counts do NOT ("nb the notification count
/// does not, er, count: if there's nothing else in the result, we don't need
/// to send it"), and `summary` / `unread_thread_notifications` are absent
/// from the `__bool__` as well. (MSC4354 `sticky` would also count per
/// sync.py:167; the workspace does not enable ruma's `unstable-msc4354`, so
/// there is no sticky block to consult.)
fn joined_room_has_updates(entry: &JoinedRoom) -> bool {
    room_entry_has_updates(&entry.timeline, &entry.state, &entry.account_data)
        || !entry.ephemeral.is_empty()
        || !entry.sticky.events.is_empty()
}

/// Synapse `ArchivedSyncResult.__bool__` (handlers/sync.py:170-180) on top of
/// [`room_entry_has_updates`]: an archived (leave/ban) entry is emitted only
/// when the timeline carries EVENTS, the state delta is non-empty, or room
/// account data moved. `LeftRoom::is_empty` cannot be the gate — same
/// `Timeline::is_empty` pitfall as the joined shape, so every left room would
/// ride every /sync on its `prev_batch` alone.
fn left_room_has_updates(entry: &LeftRoom) -> bool {
    room_entry_has_updates(&entry.timeline, &entry.state, &entry.account_data)
}

/// Synapse `_generate_sync_entry_for_invite` / `encode_invited`: the stripped
/// invite state. The original `unsigned.invite_room_state` is preferred; a
/// locally-created invite has none, so its stripped state is derived from the
/// room's canonical state exactly as Synapse's `_get_room_summary` builds it.
async fn generate_invited_room(ctx: &Ctx, user_id: &str, room_id: &str) -> Result<InvitedRoom> {
    let events = stripped_state(ctx, room_id, user_id).await?;
    Ok(InvitedRoom::from(InviteState::from(events)))
}

/// Synapse `_generate_sync_entry_for_knock`: the same stripped shape under
/// `knock_state`.
async fn generate_knocked_room(ctx: &Ctx, user_id: &str, room_id: &str) -> Result<KnockedRoom> {
    let events = stripped_state(ctx, room_id, user_id).await?;
    let mut knock_state = KnockState::default();
    knock_state.events = events;
    Ok(KnockedRoom::from(knock_state))
}

/// Synapse `_generate_sync_entry_for_leave`: the timeline up to the departure,
/// plus the state delta. The delta only when the room is neither newly joined
/// nor the request asked for `full_state` — `_generate_room_entry` forces
/// `full_state = room_builder.full_state or newly_joined or
/// sync_result_builder.full_state` (sync.py:2759-2762) on archived entries as
/// well.
///
/// Both bounds are clipped at the departure: Synapse builds
/// `leave_token = leave_position.to_room_stream_token()` and passes it as
/// `upto_token=leave_token, end_token=leave_token` (sync.py:2542-2567
/// incremental, 2700-2712 initial). A room renamed AFTER the user left must
/// not leak that rename into `rooms.leave`.
#[allow(clippy::too_many_arguments)]
async fn generate_left_room(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
    leave_stream: i64,
    full_state: bool,
    newly_joined: bool,
) -> Result<LeftRoom> {
    let mut entry = LeftRoom::new();
    let leave_token = RoomStreamToken::live(leave_stream);
    // Synapse `_generate_room_entry` computes
    // `full_state = room_builder.full_state or newly_joined or sync_result_builder.full_state`
    // (sync.py:2759-2762) for archived entries too, and the archived
    // `RoomSyncResultBuilder` carries `newly_joined=room_id in newly_joined_rooms`
    // (sync.py:2563) — a join-then-leave in one sync window still forces the
    // room-level full state, because the client never saw the room before.
    // The INITIAL path's archived builder is built with `full_state=True`
    // outright (sync.py:2700-2703), so mirror that here: an initial sync's
    // leave entry always carries the full state at the departure.
    let room_full_state = full_state || newly_joined || since.is_none();
    let (timeline, timeline_start) = load_filtered_recents(
        ctx,
        user_id,
        room_id,
        filter,
        since.map(|token| token.room_key.clone()),
        leave_token.clone(),
        newly_joined,
    )
    .await?;
    entry.state = compute_state_delta(
        ctx,
        user_id,
        room_id,
        filter,
        since,
        &timeline.events,
        timeline.limited,
        &timeline_start,
        &leave_token,
        room_full_state,
        false,
    )
    .await?;
    entry.timeline = timeline;
    entry.account_data =
        generate_room_account_data(ctx, user_id, room_id, filter, since, now).await?;
    Ok(entry)
}

/// The stripped state Synapse sends on an invite/knock: the create event, join
/// rules, canonical alias, name and avatar — with the invite/knock membership
/// event itself appended LAST, exactly as `encode_invited` / `encode_knocked`
/// build `invite_state.events` / `knock_state.events` (see `stripped_state`).
async fn stripped_state(
    ctx: &Ctx,
    room_id: &str,
    member_user_id: &str,
) -> Result<Vec<Raw<ruma::events::AnyStrippedStateEvent>>> {
    // Synapse config/api.py:_DEFAULT_PREJOIN_STATE_TYPES_AND_STATE_KEYS — the
    // seven (type, state_key) pairs, in Synapse's order. `room_prejoin_state`
    // is unset in the default config, so this list is the whole contract.
    const STRIPPED: [(&str, &str); 7] = [
        ("m.room.join_rules", ""),
        ("m.room.canonical_alias", ""),
        ("m.room.avatar", ""),
        ("m.room.encryption", ""),
        ("m.room.name", ""),
        ("m.room.create", ""),
        ("m.room.topic", ""),
    ];

    let membership = shitpost_data::repo::rooms::get_local_current_membership_for_user_in_room(
        &ctx.database,
        member_user_id,
        room_id,
    )
    .await
    .map_err(db)?;
    // Read the membership body once: it supplies both the original stripped
    // state from federation and the member event appended below. In
    // particular, an explicitly empty stripped-state array is authoritative;
    // it must not be confused with an absent field and rebuilt from CURRENT
    // state, which may have changed since the invite/knock.
    let membership_json = match &membership {
        Some((event_id, _)) => {
            shitpost_data::repo::events::get_event_json(&ctx.database, event_id.as_str())
                .await
                .map_err(db)?
                .and_then(|json| serde_json::from_str::<Value>(&json).ok())
        }
        None => None,
    };
    let stored_state = membership_json.as_ref().and_then(|json| {
        let field = match membership
            .as_ref()
            .map(|(_, membership)| membership.as_str())
        {
            Some("invite") => "invite_room_state",
            Some("knock") => "knock_room_state",
            _ => return None,
        };
        json.get("unsigned")?.get(field)?.as_array()
    });

    let mut out = if let Some(stripped) = stored_state {
        stripped
            .iter()
            .map(|event| raw_of(&stripped_view(event)))
            .collect::<Result<Vec<_>>>()?
    } else {
        // Without an unsigned snapshot, use the membership event's state
        // group (state BEFORE the invite/knock) rather than current state.
        // Only old fixtures / outliers without a group need the current-state
        // fallback. This keeps later renames and setting changes out of an
        // older invite's stripped state too.
        let state_at_membership = match &membership {
            Some((event_id, _)) => {
                let filter = shitpost_core::types::StateFilter {
                    types: STRIPPED
                        .iter()
                        .map(|(event_type, state_key)| {
                            (
                                Some((*event_type).to_owned()),
                                Some((*state_key).to_owned()),
                            )
                        })
                        .collect(),
                };
                match shitpost_data::repo::state::get_state_ids_for_event(
                    &ctx.database,
                    event_id,
                    filter,
                )
                .await
                {
                    Ok(ids) => Some(ids),
                    Err(shitpost_data::sea_orm::DbErr::RecordNotFound(_)) => None,
                    Err(error) => return Err(db(error)),
                }
            }
            None => None,
        };
        let mut out = Vec::new();
        for (event_type, state_key) in STRIPPED {
            let event_id = match &state_at_membership {
                Some(ids) => ids
                    .get(&(event_type.to_owned(), state_key.to_owned()))
                    .cloned(),
                None => shitpost_data::repo::state::get_current_state_event_id(
                    &ctx.database,
                    room_id,
                    event_type,
                    state_key,
                )
                .await
                .map_err(db)?,
            };
            let Some(event_id) = event_id else {
                continue;
            };
            let Some(stored) =
                shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
                    .await
                    .map_err(db)?
            else {
                continue;
            };
            let json = crate::message::wire_stored(&stored, &UnsignedExtras::new())?;
            out.push(raw_of(&stripped_view(&json))?);
        }
        out
    };

    // Synapse `encode_invited` / `encode_knocked` always append the invite /
    // knock membership event itself LAST, after the `invite_room_state` /
    // `knock_room_state` list (rest/client/sync.py:461-462
    // `invited_state.append(invite)` and 506-513 `knocked_state.append(knock)`,
    // and MSC4319's `strip_event(room.invite)` in the same slot). If the
    // projection outlived an unavailable event body there is no member event
    // to append; the valid empty stripped-state default still emits the room.
    if let Some(json) = &membership_json {
        out.push(raw_of(&stripped_view(json))?);
    }
    Ok(out)
}

/// Client-shape stripped state event (Synapse `strip_event`, events/utils.py):
/// `content`, `sender`, `state_key`, `type` — plus `origin_server_ts`, which
/// MSC4319 keeps on stripped events and which the invite path needs to date
/// the invite.
fn stripped_view(json: &Value) -> Value {
    json!({
        "content": json.get("content").cloned().unwrap_or_else(|| json!({})),
        "sender": json.get("sender").cloned().unwrap_or_else(|| json!("")),
        "state_key": json.get("state_key").cloned().unwrap_or_else(|| json!("")),
        "type": json.get("type").cloned().unwrap_or_else(|| json!("")),
        "origin_server_ts": json.get("origin_server_ts").cloned().unwrap_or_else(|| json!(0)),
    })
}

/// Synapse `_load_filtered_recents` (handlers/sync.py:736-983).
///
/// Returns the client-format timeline plus the room token at the *start* of
/// the returned chunk (Synapse `TimelineBatch.prev_batch`).
async fn load_filtered_recents(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    filter: &FilterCollection,
    from_key: Option<RoomStreamToken>,
    to_key: RoomStreamToken,
    newly_joined: bool,
) -> Result<(Timeline, RoomStreamToken)> {
    let limit = filter.timeline_limit().max(1);
    // Synapse `_load_filtered_recents` (sync.py:778-781) nulls the lower bound
    // for a newly joined room — `since_key = None` when `newly_joined_room` —
    // so the page backfills UNBOUNDED BELOW up to `timeline_limit`, the same
    // initial-ish shape an initial sync would serve. The room-level
    // `since_token` is already `None` for that case (sync.py:2603-2614); the
    // flag is what forces the retry loop to run and `limited` to stay set.
    let from_key = if newly_joined { None } else { from_key };
    // Synapse's caller fetches `timeline_limit + 1` events per room
    // (handlers/sync.py:2581-2593) and `_load_filtered_recents` derives
    // `limited` from `timeline_limit < len(potential_recents)`
    // (sync.py:686-693) — i.e. from the RAW window only. A filter that
    // removes events does NOT set `limited`.
    //
    // Bounds are reversed deliberately (sync.py:805-815): "The bounds are
    // reversed so we can paginate backwards (from newer to older events)
    // starting at to_bound. This ensures we fill the `limit` with the newest
    // events first". `to_key` is the *upto* (now) token and `from_key` the
    // *since* token, so the newer bound is the helper's `from_key` and the
    // older one its `to_key`.
    let (events, window_start, _) =
        shitpost_data::repo::events::paginate_room_events_by_stream_ordering(
            &ctx.database,
            room_id,
            &to_key,
            from_key.as_ref(),
            ruma::api::Direction::Backward,
            limit as i64 + 1,
        )
        .await
        .map_err(db)?;
    // Synapse sync.py:686-690: `limited = True` when
    // `potential_recents is None or newly_joined_room or
    // timeline_limit < len(potential_recents)` — the raw window alone must
    // not be the only trigger, or a just-joined room whose only in-window
    // event is the join itself would come back unlimited and contextless.
    let mut limited = events.len() > limit || newly_joined;

    // Backwards pagination returns newest-first; the timeline is oldest-first.
    let mut events: Vec<StoredEvent> = events;
    events.reverse();
    let mut filtered = filter_recents_page(ctx, user_id, room_id, filter, events).await?;

    // Synapse sync.py:749-765: an unlimited window — or a timeline filter
    // that blocks every event (`blocks_all_room_timeline`, filtering.py
    // `filters_all_*`) — is served as-is with `limited=False` and the retry
    // loop below never runs. `prev_batch` then points at the oldest event
    // that SURVIVED the filter (or at the window start when none did).
    if !limited || blocks_all_room_timeline(filter) {
        let chunk_start = match filtered.first() {
            Some(oldest) => RoomStreamToken::live(oldest.stream_ordering - 1),
            None => window_start,
        };
        let mut timeline = Timeline::new();
        timeline.limited = false;
        timeline.prev_batch = Some(prev_batch_token(ctx, &chunk_start).await?);
        let delayed = delayed_for(ctx, &filtered).await?;
        for event in &filtered {
            timeline
                .events
                .push(to_sync_timeline_raw(ctx, event, user_id, filter, &delayed).await?);
        }
        return Ok((timeline, chunk_start));
    }

    // Synapse sync.py:767-768, 781-881: over-fetch
    // `load_limit = max(timeline_limit * filtering_factor, 10)` raw events at
    // a time and RETRY up to 5 times to FILL the page after filtering — a
    // labels/type rule may drop most of the window and the page must still
    // come back full (the newest 20 events unlabelled with 10 older `pin`
    // events and `org.matrix.labels=["pin"]` must return the 10 pinned ones,
    // not an empty timeline).
    let filtering_factor = 2;
    let load_limit = (limit * filtering_factor).max(10) as i64;
    let mut end_key = window_start.clone();
    let mut max_repeat = 5;
    while limited && filtered.len() < limit && max_repeat > 0 {
        let (older, next_key, batch_limited) =
            shitpost_data::repo::events::paginate_room_events_by_stream_ordering(
                &ctx.database,
                room_id,
                &end_key,
                from_key.as_ref(),
                ruma::api::Direction::Backward,
                load_limit,
            )
            .await
            .map_err(db)?;
        let mut older: Vec<StoredEvent> = older;
        older.reverse();
        let mut older_filtered = filter_recents_page(ctx, user_id, room_id, filter, older).await?;
        // Older events go in FRONT of the ones already collected (sync.py
        // 870-871: `loaded_filtered_recents.extend(filtered_recents)`).
        older_filtered.append(&mut filtered);
        filtered = older_filtered;
        limited = batch_limited;
        end_key = next_key;
        max_repeat -= 1;
    }

    // Synapse sync.py:872-881: only a page LONGER than the limit is truncated
    // — and that (never the filtering) is what re-sets `limited`. The
    // truncated-away events are what `prev_batch` points past.
    let mut chunk_start = window_start;
    if filtered.len() > limit {
        limited = true;
        filtered.drain(..filtered.len() - limit);
        if let Some(oldest) = filtered.first() {
            chunk_start = RoomStreamToken::live(oldest.stream_ordering - 1);
        }
    }

    let mut timeline = Timeline::new();
    // Synapse sync.py:888-891: `limited = limited or newly_joined_room or
    // gap_token is not None` — "to force client to paginate the gap". The
    // workspace has no timeline-gap tracking, so `gap_token` stays absent.
    timeline.limited = limited || newly_joined;
    timeline.prev_batch = Some(prev_batch_token(ctx, &chunk_start).await?);
    let delayed = delayed_for(ctx, &filtered).await?;
    for event in &filtered {
        timeline
            .events
            .push(to_sync_timeline_raw(ctx, event, user_id, filter, &delayed).await?);
    }
    Ok((timeline, chunk_start))
}

/// One batch of recents through Synapse's per-page pipeline: the client
/// filter (`FilterCollection.filter_room_timeline` = the full `Filter._check`
/// over the `room.timeline` section, api/filtering.py:259-264) first, then
/// the visibility gate with `always_include_ids` taken from the
/// CLIENT-FILTERED set (handlers/sync.py:713-741 and 816-860).
async fn filter_recents_page(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    filter: &FilterCollection,
    events: Vec<StoredEvent>,
) -> Result<Vec<StoredEvent>> {
    let filtered =
        apply_section_filter(ctx, filter, filter::FilterSection::Timeline, events).await?;
    let always_include = current_state_ids_in(ctx, room_id, &filtered).await?;
    let is_peeking = false;
    visibility::filter_and_transform_events_for_client(
        ctx,
        user_id,
        filtered,
        is_peeking,
        &always_include,
    )
    .await
}

/// Synapse `FilterCollection.blocks_all_room_timeline`
/// (api/filtering.py:311-314) — `Filter.filters_all_types` /
/// `filters_all_senders` / `filters_all_rooms` (filtering.py:358-365): an
/// explicit EMPTY allowlist (`types == []`) or a `"*"` denylist entry rejects
/// every event up front. `_load_filtered_recents` then serves an empty
/// UNLIMITED timeline without the retry loop (handlers/sync.py:749-765).
fn blocks_all_room_timeline(filter: &FilterCollection) -> bool {
    let room_filter = filter.room_timeline_filter();
    let all_types = room_filter.types.as_ref().is_some_and(Vec::is_empty)
        || room_filter.not_types.iter().any(|t| t == "*");
    let all_senders = room_filter.senders.as_ref().is_some_and(Vec::is_empty)
        || room_filter.not_senders.iter().any(|s| s.as_str() == "*");
    let all_rooms = room_filter.rooms.as_ref().is_some_and(Vec::is_empty)
        || room_filter.not_rooms.iter().any(|r| r.as_str() == "*");
    all_types || all_senders || all_rooms
}

/// The `always_include` set Synapse passes to the visibility gate: the current
/// state ids that appear among the recents.
async fn current_state_ids_in(
    ctx: &Ctx,
    room_id: &str,
    events: &[StoredEvent],
) -> Result<HashSet<String>> {
    let current = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    let current: HashSet<String> = current.into_values().map(|id| id.to_string()).collect();
    Ok(events
        .iter()
        .filter(|event| current.contains(event.event.event_id().as_str()))
        .map(|event| event.event.event_id().to_string())
        .collect())
}

/// The `prev_batch` token for `/messages` pagination out of a timeline chunk.
async fn prev_batch_token(ctx: &Ctx, chunk_start: &RoomStreamToken) -> Result<String> {
    let instances = stream_instances(ctx).await?;
    chunk_start.encode(&instances).map_err(token_error)
}

/// Synapse `FilterCollection.filter_room_timeline` (api/filtering.py:259-264)
/// over persisted events: `_room_timeline_filter.filter(_room_filter.filter(
/// events))` — the FULL `_check` of one section (rooms, senders, types, the
/// MSC2326 labels rule, `contains_url`), all through the one
/// [`FilterCollection::event_matches`] helper the ephemeral / account-data
/// paths use too. The labels half is resolved from the durable
/// `event_labels` rows (ruma's typed content drops `org.matrix.labels`, so
/// the `content` read at api/filtering.py:410-411 is empty here and those
/// rows are the mirror Synapse itself maintains).
async fn apply_section_filter(
    ctx: &Ctx,
    filter: &FilterCollection,
    section: filter::FilterSection,
    events: Vec<StoredEvent>,
) -> Result<Vec<StoredEvent>> {
    let rule = filter.label_rule(section);
    // An explicit empty allowlist matches nothing (Synapse `_check_fields`:
    // `not any([])`), so no event is kept — skip the label lookups.
    if rule
        .labels
        .as_deref()
        .is_some_and(|allowed| allowed.is_empty())
    {
        return Ok(Vec::new());
    }
    let needs_labels = rule.labels.is_some() || !rule.not_labels.is_empty();
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        let labels = if needs_labels {
            shitpost_data::repo::events::get_labels_for_event(
                &ctx.database,
                event.event.event_id().as_str(),
            )
            .await
            .map_err(db)?
        } else {
            Vec::new()
        };
        if filter.event_matches(section, &stored_event_fields(&event, labels)) {
            out.push(event);
        }
    }
    // MSC3440 `related_by_senders` / `related_by_rel_types` (timeline only):
    // keep events that have at least one matching relation.
    if section == filter::FilterSection::Timeline && filter.has_related_by() {
        let ids: Vec<String> = out
            .iter()
            .map(|event| event.event.event_id().to_string())
            .collect();
        let with_relations = shitpost_data::repo::relations::events_have_relations(
            &ctx.database,
            &ids,
            filter.related_by_senders(),
            filter.related_by_rel_types(),
        )
        .await
        .map_err(db)?;
        out.retain(|event| with_relations.contains(event.event.event_id().as_str()));
    }
    Ok(out)
}

/// The [`filter::EventMatchFields`] Synapse reads off a persisted event: the
/// `event.get(...)` reads of `Filter._check` (api/filtering.py:392-432), with
/// the labels half overridden from the durable `event_labels` rows (see
/// [`apply_section_filter`]).
///
/// The fields come from ruma's accessors rather than `wire_json`, because
/// `wire_json` errors on custom event types and an unparseable event must not
/// silently drop to "matches nothing".
fn stored_event_fields(event: &StoredEvent, labels: Vec<String>) -> filter::EventMatchFields {
    let inner = &event.event;
    // Synapse `contains_url`: `isinstance(content.get("url"), str)`
    // (api/filtering.py:430-432).
    let content_json = match &**inner {
        ruma::events::AnyTimelineEvent::MessageLike(e) => e
            .original_content()
            .map(serde_json::to_value)
            .transpose()
            .ok()
            .flatten(),
        ruma::events::AnyTimelineEvent::State(e) => serde_json::to_value(e.content()).ok(),
    };
    filter::EventMatchFields {
        sender: Some(inner.sender().to_string()),
        event_type: Some(inner.event_type().to_string()),
        relation_type: content_json
            .as_ref()
            .and_then(filter::relation_type_from_content),
        room_id: Some(inner.room_id().to_string()),
        labels,
        has_url: content_json
            .as_ref()
            .and_then(|value| value.get("url"))
            .is_some_and(serde_json::Value::is_string),
    }
}

/// Synapse `filter_room_ephemeral` / `filter_room_account_data`
/// (api/filtering.py:266-278) over serialized EDU / account-data blobs: the
/// room-level `_room_filter` composed with the section's `Filter._check` —
/// rooms, senders, types, the section's MSC2326 labels rule and
/// `contains_url`, all through the same [`FilterCollection::event_matches`]
/// the timeline and state paths use. Unlike persisted events, a blob carries
/// its labels in its own `content["org.matrix.labels"]`
/// (`EventContentFields.LABELS`, api/constants.py:269), so this is a single
/// sync pass.
fn apply_section_filter_json<T>(
    filter: &FilterCollection,
    section: filter::FilterSection,
    events: Vec<Raw<T>>,
) -> Vec<Raw<T>> {
    events
        .into_iter()
        .filter(|raw| {
            let Ok(value) = serde_json::from_str::<Value>(raw.json().get()) else {
                // A blob that does not parse carries no fields, so it clears
                // only an unrestricted section.
                return filter.event_matches(section, &filter::EventMatchFields::default());
            };
            filter.event_matches(section, &filter::EventMatchFields::from_json(&value))
        })
        .collect()
}

/// Fold the `current_state_delta_stream` rows in `(from, to]` to ONE event per
/// `(event_type, state_key)` — the last row in stream order
/// (Synapse handlers/sync.py:1462-1468). When a key changes A -> B -> C inside
/// one window only C may be reported, and the window is not clipped (the
/// storage call has no limit).
async fn fold_state_deltas(
    ctx: &Ctx,
    room_id: &str,
    from: Option<RoomStreamToken>,
    to: RoomStreamToken,
) -> Result<Vec<StoredEvent>> {
    let deltas = shitpost_data::repo::state::get_current_state_deltas_for_room(
        &ctx.database,
        room_id,
        from,
        to,
        // Synapse's `get_current_state_deltas_for_room` has no limit; the repo
        // one clips whole stream groups, so ask for effectively all.
        i64::MAX as usize - 1,
    )
    .await
    .map_err(db)?;
    let mut latest: BTreeMap<(String, String), String> = BTreeMap::new();
    for delta in deltas {
        // Synapse handlers/sync.py:1462-1465: a state reset
        // (`event_id IS NULL`) is skipped — "we have no way of informing the
        // client about this, so we just skip it for now" — and rows are in
        // stream order, so the last write per key wins.
        let Some(event_id) = delta.event_id else {
            continue;
        };
        latest.insert((delta.event_type, delta.state_key), event_id);
    }
    let ids: Vec<String> = latest.into_values().collect();
    Ok(
        shitpost_data::repo::events::get_events_as_list(&ctx.database, &ids)
            .await
            .map_err(db)?
            .into_iter()
            .flatten()
            .collect(),
    )
}

/// The client-format `event_id` of a timeline event.
fn timeline_event_id(raw: &Raw<ruma::events::AnySyncTimelineEvent>) -> Result<String> {
    let value: Value = serde_json::from_str(raw.json().get())
        .map_err(|error| ApiError::internal_error(format!("timeline event: {error}")))?;
    value
        .get("event_id")
        .and_then(|id| id.as_str())
        .map(str::to_owned)
        .ok_or_else(|| ApiError::internal_error("timeline event without event_id".to_owned()))
}

/// The timeline's own contribution to the room state — the LAST event per
/// `(event_type, state_key)` (Synapse `timeline_state`, handlers/sync.py:1122-1125).
fn timeline_state_map(
    events: &[Raw<ruma::events::AnySyncTimelineEvent>],
) -> Result<BTreeMap<(String, String), String>> {
    let mut out = BTreeMap::new();
    for raw in events {
        let value: Value = serde_json::from_str(raw.json().get())
            .map_err(|error| ApiError::internal_error(format!("timeline event: {error}")))?;
        let (Some(event_id), Some(event_type), Some(state_key)) = (
            value.get("event_id").and_then(|v| v.as_str()),
            value.get("type").and_then(|v| v.as_str()),
            value.get("state_key").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        out.insert(
            (event_type.to_owned(), state_key.to_owned()),
            event_id.to_owned(),
        );
    }
    Ok(out)
}

/// Synapse `_compute_state_delta_for_incremental_sync`'s non-gappy check
/// (handlers/sync.py:1487-1506): the batch is a linear chain continuing the
/// previous batch's last event, one prev-event per step.
async fn timeline_is_linear(
    ctx: &Ctx,
    room_id: &str,
    timeline_events: &[Raw<ruma::events::AnySyncTimelineEvent>],
    since: &RoomStreamToken,
) -> Result<bool> {
    if timeline_events.is_empty() {
        return Ok(true);
    }
    // Synapse `get_last_event_id_in_room_before_stream_ordering`
    // (storage/databases/main/stream.py:1497-1520): the newest event at or
    // before the token.
    let (last, _, _) = shitpost_data::repo::events::paginate_room_events_by_stream_ordering(
        &ctx.database,
        room_id,
        since,
        None,
        ruma::api::Direction::Backward,
        1,
    )
    .await
    .map_err(db)?;
    let mut prev_expected: Option<String> =
        last.first().map(|event| event.event.event_id().to_string());
    for raw in timeline_events {
        let event_id = timeline_event_id(raw)?;
        let prevs = shitpost_data::repo::rooms::get_prev_events_for_event(&ctx.database, &event_id)
            .await
            .map_err(db)?;
        if prevs.len() != 1 || Some(&prevs[0]) != prev_expected.as_ref() {
            return Ok(false);
        }
        prev_expected = Some(event_id);
    }
    Ok(true)
}

/// Synapse `StateStorageController.get_state_ids_at`
/// (storage/controllers/state.py:420-469): the state AFTER the last event at or
/// before `pos`. A position with no events yet carries no state.
async fn state_ids_at(
    ctx: &Ctx,
    room_id: &str,
    pos: &RoomStreamToken,
) -> Result<BTreeMap<(String, String), String>> {
    let (events, _, _) = shitpost_data::repo::events::paginate_room_events_by_stream_ordering(
        &ctx.database,
        room_id,
        pos,
        None,
        ruma::api::Direction::Backward,
        1,
    )
    .await
    .map_err(db)?;
    match events.first() {
        Some(event) => state_ids_after_event(ctx, event.event.event_id().as_str()).await,
        None => Ok(BTreeMap::new()),
    }
}

/// Synapse `get_state_after_event` (storage/controllers/state.py:396-419):
/// the state AFTER `event_id`. An event with no recorded state group (a raw
/// row, an outlier) contributes no state, like the empty-room fallback.
async fn state_ids_after_event(
    ctx: &Ctx,
    event_id: &str,
) -> Result<BTreeMap<(String, String), String>> {
    use shitpost_data::sea_orm::DbErr;
    match shitpost_data::repo::state::get_state_after_event(
        &ctx.database,
        event_id,
        Default::default(),
    )
    .await
    {
        Ok(ids) => Ok(ids
            .into_iter()
            .map(|(key, id)| (key, id.to_string()))
            .collect()),
        Err(DbErr::RecordNotFound(_)) => Ok(BTreeMap::new()),
        Err(error) => Err(db(error)),
    }
}

/// Synapse `compute_state_delta` (handlers/sync.py:1039-1378) with the
/// `_calculate_state` set arithmetic (handlers/sync.py:3016-3126).
///
/// With `use_state_after` (MSC4222) the answer is served in `state_after` and
/// covers the state changes made by the batch's own timeline events. The plain
/// `state` block is the state at the *start* of the timeline, so the
/// timeline's own state events are SUBTRACTED — they already land in
/// `timeline` (sync.py:3120-3126).
#[allow(clippy::too_many_arguments)]
async fn compute_state_delta(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    timeline_events: &[Raw<ruma::events::AnySyncTimelineEvent>],
    timeline_limited: bool,
    timeline_start: &RoomStreamToken,
    timeline_end: &RoomStreamToken,
    full_state: bool,
    use_state_after: bool,
) -> Result<State> {
    // `timeline_start` is the `prev_batch` / `chunk_start` token. Synapse's
    // `_calculate_state` never reads it — it measures against the first
    // timeline event instead (handlers/sync.py:1522-1531) — but the callers
    // already track it for `prev_batch`.
    let _ = timeline_start;

    // Sync.py:1487-1513: for a non-gappy sync whose events are simply a linear
    // chain the plain state delta is EMPTY (c.f. Synapse #16941 — this
    // shortcut is only sound for the unlimited linear case).
    let empty_linear = !use_state_after
        && !timeline_limited
        && match since.filter(|_| !full_state) {
            Some(since) => {
                timeline_is_linear(ctx, room_id, timeline_events, &since.room_key).await?
            }
            None => false,
        };

    let events: Vec<StoredEvent> = if empty_linear {
        Vec::new()
    } else if use_state_after {
        // Synapse `use_state_after` (sync.py:1435-1468 incremental, 1303-1327
        // full): the state delta runs to the END of the batch, so the
        // timeline's own state changes land in `state_after`.
        if let Some(since) = since.filter(|_| !full_state) {
            fold_state_deltas(
                ctx,
                room_id,
                Some(since.room_key.clone()),
                timeline_end.clone(),
            )
            .await?
        } else {
            // Synapse `_compute_state_delta_for_full_sync` (sync.py:1303-1331)
            // rolls the CURRENT state back to `end_token` by replaying
            // `get_current_state_deltas_for_room(end_token -> room_max)` in
            // reverse. `state_ids_at(timeline_end)` is the same state AFTER
            // the last event at or before the batch end, without reading rows
            // that landed after the token was taken.
            let ids = state_ids_at(ctx, room_id, timeline_end).await?;
            let mut ids: Vec<String> = ids.into_values().collect();
            ids.sort();
            shitpost_data::repo::events::get_events_as_list(&ctx.database, &ids)
                .await
                .map_err(db)?
                .into_iter()
                .flatten()
                .collect()
        }
    } else {
        // Plain `state`: `(timeline_end | timeline_start) - previous -
        // timeline_contains` (sync.py:3120-3126), where `timeline_start` is
        // the state AFTER the first timeline event (sync.py:1368-1374) and
        // `timeline_contains` the timeline's own state events
        // (sync.py:1122-1125).
        let timeline_state = timeline_state_map(timeline_events)?;
        let contains_ids: HashSet<&str> = timeline_state.values().map(String::as_str).collect();

        let previous_state = if let Some(since) = since.filter(|_| !full_state) {
            state_ids_at(ctx, room_id, &since.room_key).await?
        } else {
            // Initial / full-state sync: `previous_timeline_end={}`
            // (sync.py:1376-1382).
            BTreeMap::new()
        };

        let end_state = state_ids_at(ctx, room_id, timeline_end).await?;
        let start_state = match timeline_events.first() {
            Some(first) => {
                let event_id = timeline_event_id(first)?;
                state_ids_after_event(ctx, &event_id).await?
            }
            // Sync.py:1522-1531: an empty batch measures at the batch end.
            None => end_state.clone(),
        };

        let previous_ids: HashSet<&str> = previous_state.values().map(String::as_str).collect();
        let mut ids: BTreeMap<(String, String), String> = BTreeMap::new();
        // Both maps can survive for one key (a state event excluded from the
        // timeline mid-window); the later value wins so the client converges
        // on the batch end — Synapse's `{id: key for id in set}` is arbitrary
        // here (sync.py:3126).
        for (key, event_id) in start_state.into_iter().chain(end_state) {
            if contains_ids.contains(event_id.as_str()) || previous_ids.contains(event_id.as_str())
            {
                continue;
            }
            ids.insert(key, event_id);
        }

        let ids: Vec<String> = ids.into_values().collect();
        shitpost_data::repo::events::get_events_as_list(&ctx.database, &ids)
            .await
            .map_err(db)?
            .into_iter()
            .flatten()
            .collect()
    };

    // Sync.py:1477-1516 / MSC2261 lazy-loading: with `lazy_load_members` the
    // state block only carries membership events for users appearing in the
    // timeline plus the syncing user's own membership (SPEC: "servers MUST
    // include the syncing user's own membership event when they join a room,
    // or when the full state of rooms is requested"); without
    // `include_redundant_members` a member already present in the timeline is
    // dropped from the state block.
    let mut events = events;
    if filter.lazy_load_members() {
        let mut members_to_fetch: HashSet<String> = HashSet::new();
        let mut redundant: HashSet<String> = HashSet::new();
        for raw in timeline_events {
            let Ok(value) = serde_json::from_str::<Value>(raw.json().get()) else {
                continue;
            };
            if let Some(sender) = value.get("sender").and_then(Value::as_str) {
                members_to_fetch.insert(sender.to_owned());
            }
            if value.get("type").and_then(Value::as_str) == Some("m.room.member")
                && let Some(state_key) = value.get("state_key").and_then(Value::as_str)
            {
                members_to_fetch.insert(state_key.to_owned());
                redundant.insert(state_key.to_owned());
            }
        }
        let include_redundant = filter.include_redundant_members();
        events.retain(|event| {
            let Some(state_key) = (match &*event.event {
                ruma::events::AnyTimelineEvent::State(ruma::events::AnyStateEvent::RoomMember(
                    member,
                )) => Some(member.state_key()),
                _ => None,
            }) else {
                return true;
            };
            let state_key = state_key.as_str();
            if state_key != user_id && !members_to_fetch.contains(state_key) {
                return false;
            }
            include_redundant || !redundant.contains(state_key)
        });
    }

    // Synapse `FilterCollection.filter_room_state` (handlers/sync.py:1230-1236)
    // is the ONLY gate on the `state` block: `_room_state_filter.filter(
    // _room_filter.filter(events))` (api/filtering.py:254-257) — the same
    // full `Filter._check` the timeline / ephemeral / account-data paths run,
    // over the `room.state` section, plus MSC2261 below. There is NO
    // history-visibility / membership check over state: Synapse runs
    // `filter_and_transform_events_for_client` on the TIMELINE alone
    // (`_load_filtered_recents`, sync.py:739, 854), so a room whose
    // `m.room.history_visibility` is `joined` still
    // ships its pre-join state after a join and the client can render the
    // room. An explicit EMPTY `types` / `senders` allowlist rejects every
    // event (Synapse `_check_fields`: `allowed_values is not None and not
    // any(...)`) — matching the timeline path, which runs the SAME
    // [`apply_section_filter`] helper.
    let _ = user_id;
    let events = apply_section_filter(ctx, filter, filter::FilterSection::State, events).await?;

    let mut serialized: Vec<Raw<ruma::events::AnySyncStateEvent>> = Vec::new();
    for event in events.iter().filter(|event| {
        // MSC2261: drop m.room.aliases from state.
        event.event.event_type().to_string() != "m.room.aliases"
    }) {
        serialized.push(to_sync_state_raw(ctx, event, filter).await?);
    }

    Ok(if use_state_after {
        State::After(StateEvents::with_events(serialized))
    } else {
        State::Before(StateEvents::with_events(serialized))
    })
}

// ---------------------------------------------------------------------------
// ephemeral / account data / presence / to-device
// ---------------------------------------------------------------------------

/// Synapse `_generate_sync_entry_for_room_ephemeral`: typing + receipts.
///
/// Typing is Redis-only. Synapse's `TypingNotificationEventSource.get_new_events`
/// (handlers/typing.py:578+) emits a room's `m.typing` exactly when the room's
/// serial has moved past the client's `typing_key`; the room's serial is
/// compared against `since.typing_key` (the clamped slot, RESOLVED.md
/// `typing-presence-reset`). A stream reset forces a full refresh of every
/// room, which after a flush is the empty set — CS-visible as "typing cleared".
async fn generate_room_ephemeral(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
    typing_reset: bool,
) -> Result<Ephemeral> {
    // Synapse `_generate_room_entry`: an ephemeral block whose section
    // filter drops everything is not fetched at all (the
    // `blocks_all_room_ephemeral` short-circuit).
    if filter.blocks_all_room_ephemeral() {
        return Ok(Ephemeral::new());
    }
    let mut events: Vec<Raw<ruma::events::AnySyncEphemeralRoomEvent>> = Vec::new();

    if ctx.temp.is_available() {
        let typing = ctx
            .temp
            .typing_in_room(room_id)
            .await
            .map_err(|error| ApiError::internal_error(format!("typing: {error}")))?;
        // Synapse's `get_new_events(from_key=0)` on an initial sync is just the
        // same comparison with the floor at 0.
        let floor = since.map(|s| s.typing_key).unwrap_or(0);
        if Temp::should_emit_typing(typing.serial, floor, typing_reset) {
            // Synapse's typing EDUs carry `room_id` at filter time
            // (`ephemeral_by_room` buckets on `event["room_id"]`,
            // handlers/sync.py:597-598) and only the OUTGOING shape has it
            // stripped (sync.py:2847-2857). The `rooms` matcher in
            // `Filter._check` therefore sees it — so it stays on the payload
            // until after the filter below.
            let payload = json!({
                "type": "m.typing",
                "room_id": room_id,
                "content": { "user_ids": typing.user_ids },
            });
            events.push(raw_of(&payload)?);
        }
    }

    // Receipts in the (since, now] window.
    let from = since.map(|s| s.receipt_key.clone());
    let room: &ruma::RoomId = room_id
        .try_into()
        .map_err(|error| ApiError::internal_error(format!("room_id {room_id}: {error}")))?;
    let receipts = shitpost_data::repo::ephemeral::get_linearized_receipts_for_room(
        &ctx.database,
        room,
        &now.receipt_key,
        from.as_ref(),
    )
    .await
    .map_err(db)?;
    // `get_linearized_receipts_for_room` returns whole `m.receipt` EDUs
    // (Synapse `receipt_edu`) with their `room_id` still on — Synapse filters
    // first and strips `room_id` from the OUTGOING shape only.
    //
    // Another user's `m.read.private` receipt must not be disclosed to this
    // recipient (Synapse `ReceiptEventSource.filter_out_private_receipts`).
    let receipts = crate::room_events::filter_out_private_receipts(receipts, user_id);
    for receipt in receipts {
        events.push(raw_of(&receipt)?);
    }

    // Synapse `FilterCollection.filter_room_ephemeral` (api/filtering.py:
    // 266-270) runs the FULL `Filter._check` over each EDU — rooms, senders,
    // types, the `room.ephemeral` section's MSC2326 labels matchers and
    // `contains_url` (filtering.py:371-466) — composed with the room-level
    // `_room_filter`. Every section path goes through the same
    // `FilterCollection::event_matches` helper.
    let events = apply_section_filter_json(filter, filter::FilterSection::Ephemeral, events);

    // Per spec, ephemeral events (typing notifications and read receipts)
    // should not have a `room_id` field when sent to clients
    // (Synapse sync.py:2847-2857 strips it after the filter).
    let events = events
        .into_iter()
        .map(|raw| {
            let Ok(mut value) = serde_json::from_str::<Value>(raw.json().get()) else {
                return Ok(raw);
            };
            if let Some(object) = value.as_object_mut() {
                object.remove("room_id");
            }
            raw_of(&value)
        })
        .collect::<Result<Vec<_>>>()?;

    let mut ephemeral = Ephemeral::new();
    ephemeral.events = events;
    Ok(ephemeral)
}

/// MSC4354 unexpired sticky events outside the current timeline page.
/// The stream floor prevents re-sending events already acknowledged by the
/// client's room token; timeline IDs are only deduplication, not filtering.
async fn generate_room_sticky(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    timeline: &[Raw<ruma::events::AnySyncTimelineEvent>],
    since: Option<&StreamToken>,
) -> Result<Sticky> {
    if !ctx.config.msc4354_enabled {
        return Ok(Sticky::new());
    }
    let now = now_ms();
    let floor = since.map(|token| token.room_key.stream).unwrap_or(0);
    let rows = ctx
        .database
        .query_all_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            "SELECT event_id, expires_ts FROM sticky_events \
             WHERE room_id = ? AND expires_ts > ? AND stream_ordering > ? \
             ORDER BY stream_ordering LIMIT 100",
            [room_id.into(), now.into(), floor.into()],
        ))
        .await
        .map_err(db)?;
    let ignored: HashSet<String> =
        shitpost_data::repo::relations::get_ignored_users(&ctx.database, user_id)
            .await
            .map_err(db)?
            .into_iter()
            .collect();
    let timeline_ids: HashSet<String> = timeline
        .iter()
        .filter_map(|event| timeline_event_id(event).ok())
        .collect();
    let mut events = Vec::new();
    for row in rows {
        let event_id: String = row.try_get_by_index(0).map_err(db)?;
        if timeline_ids.contains(&event_id) {
            continue;
        }
        let expires: i64 = row.try_get_by_index(1).map_err(db)?;
        let Some(event) = shitpost_data::repo::events::get_event(&ctx.database, &event_id)
            .await
            .map_err(db)?
        else {
            continue;
        };
        if ignored.contains(event.event.sender().as_str()) {
            continue;
        }
        let mut extras = UnsignedExtras::new();
        let remaining = (expires - now).max(1);
        extras.insert(
            "msc4354_sticky_duration_ttl_ms".to_owned(),
            json!(remaining),
        );
        let mut json = wire_stored(&event, &extras)?;
        if let Some(object) = json.as_object_mut() {
            object.remove("room_id");
        }
        events.push(raw_of(&json)?);
    }
    let mut sticky = Sticky::new();
    sticky.events = events;
    Ok(sticky)
}

/// Synapse `AccountDataEventSource.get_new_events` per room: room account data
/// plus `m.tag` (Synapse emits tags as room account data).
async fn generate_room_account_data(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
) -> Result<RoomAccountData> {
    // Same short-circuit as ephemeral (Synapse
    // `blocks_all_room_account_data`).
    if filter.blocks_all_room_account_data() {
        return Ok(RoomAccountData::new());
    }
    let from = since.map(|s| s.account_data_key).unwrap_or(0);
    let mut events: Vec<Raw<ruma::events::AnyRoomAccountDataEvent>> = Vec::new();

    let updated =
        shitpost_data::repo::account_data::get_updated_room_account_data_for_user_for_room(
            &ctx.database,
            user_id,
            room_id,
            from,
            now.account_data_key,
        )
        .await
        .map_err(db)?;
    for (account_data_type, content) in updated {
        let payload = json!({
            "type": account_data_type,
            "content": content,
        });
        events.push(raw_of(&payload)?);
    }

    if since.is_some()
        && shitpost_data::repo::account_data::has_tags_changed_for_room(
            &ctx.database,
            user_id,
            room_id,
            from,
            now.account_data_key,
        )
        .await
        .map_err(db)?
    {
        let tags =
            shitpost_data::repo::account_data::get_tags_for_room(&ctx.database, user_id, room_id)
                .await
                .map_err(db)?;
        let payload = json!({
            "type": "m.tag",
            "content": { "tags": tags },
        });
        events.push(raw_of(&payload)?);
    }

    // Synapse `FilterCollection.filter_room_account_data`
    // (api/filtering.py:271-278) runs the FULL `Filter._check` over each blob
    // — rooms, senders, types, the `room.account_data` section's MSC2326
    // labels matchers and `contains_url` (filtering.py:371-466) — composed
    // with the room-level `_room_filter`. Synapse's blobs carry NO `room_id`
    // (handlers/sync.py:2828-2837 builds `{"type", "content"}` only), which
    // is exactly what the payload shape above produces, so the `rooms`
    // matcher sees `None` here just as it does there.
    let events = apply_section_filter_json(filter, filter::FilterSection::AccountData, events);

    let mut account_data = RoomAccountData::new();
    account_data.events = events;
    Ok(account_data)
}

/// Synapse `_generate_sync_entry_for_account_data` (handlers/sync.py:2078-2131).
///
/// sync.py:1758 gates the whole block on
/// `not filter_collection.blocks_all_global_account_data()`
/// (api/filtering.py:287-292) — the empty `types` / `senders` allowlist or a
/// `*` in `not_types` / `not_senders` spelling drops every blob before any
/// fetch. Whatever survives that gate is then run through
/// `filter_collection.filter_global_account_data` per blob (sync.py:2124-2131,
/// api/filtering.py:249-252 — the `account_data` filter's own `_check`, with
/// no `_room_filter` half), so a narrowing allowlist like
/// `{"account_data": {"types": ["m.push_rules"]}}` keeps only the named types.
///
/// Two fetch-side halves (both mirrored here):
///
/// 1. `m.push_rules` is NOT stored account data — `PUT
///    /account_data/m.push_rules` is a 400 (account.rs:1004-1008) — so the
///    blob is synthesised at read time from the push-rules store, exactly as
///    Synapse's `PushRulesHandler.push_rules_for_user` does
///    (handlers/push_rules.py:128-137, `format_push_rules_for_user` → the
///    wrapped `{"global": {...}}` content, push/clientformat.py:30-65).
///    sync.py:2104-2112 injects it on an incremental sync only when
///    `have_push_rules_changed_for_user(user_id, since.push_rules_key)` says
///    the rules moved (a change made on another device must reach this one);
///    sync.py:2118-2121 injects it UNCONDITIONALLY on an initial or
///    `full_state` sync. The synthesised blob then goes through
///    `filter_global_account_data` like every real one (sync.py:2124-2131).
///
/// 2. The `full_state` fallback (sync.py:2094-2097 else-branch and 2116-2121):
///    only `since_token and not full_state` slices the window from
///    `account_data_key`; an initial or `full_state` sync instead ships
///    EVERY global blob via `get_global_account_data_for_user`, so a
///    `?since=S&full_state=true` resync does not silently drop the blobs
///    that predate `S`.
async fn generate_global_account_data(
    ctx: &Ctx,
    user_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    full_state: bool,
) -> Result<GlobalAccountData> {
    let mut out = GlobalAccountData::new();
    if filter.blocks_all_global_account_data() {
        return Ok(out);
    }
    // Synapse sync.py:2094-2121: `if since_token and not full_state` slices
    // the window; otherwise (initial, or `full_state`) take the whole set.
    let incremental = since.filter(|_| !full_state);
    let mut updated: BTreeMap<String, Value> = match incremental {
        Some(s) => shitpost_data::repo::account_data::get_updated_global_account_data_for_user(
            &ctx.database,
            user_id,
            s.account_data_key,
        )
        .await
        .map_err(db)?,
        None => shitpost_data::repo::account_data::get_global_account_data_for_user(
            &ctx.database,
            user_id,
        )
        .await
        .map_err(db)?,
    };
    // Synapse sync.py:2104-2112 / 2118-2121. `m.push_rules` is synthesised
    // from the push-rules store (it is not a stored account-data row).
    let push_rules_changed = match incremental {
        Some(s) => shitpost_data::repo::push::have_push_rules_changed_for_user(
            &ctx.database,
            user_id,
            s.push_rules_key,
        )
        .await
        .map_err(db)?,
        None => true,
    };
    if push_rules_changed {
        let document = push_rules_document(ctx, user_id).await?;
        // Dict assignment: overwrites a (never-written) stored row in place.
        updated.insert("m.push_rules".to_owned(), document);
    }
    let mut events: Vec<Raw<ruma::events::AnyGlobalAccountDataEvent>> = Vec::new();
    for (account_data_type, content) in updated {
        let payload = json!({ "type": account_data_type, "content": content });
        if !filter.global_account_data_matches(&filter::EventMatchFields::from_json(&payload)) {
            continue;
        }
        events.push(raw_of(&payload)?);
    }
    out.events = events;
    Ok(out)
}

/// Synapse `PushRulesHandler.push_rules_for_user` (handlers/push_rules.py:
/// 128-137) — the `m.push_rules` account-data CONTENT, i.e. the wrapped
/// `{"global": {...}}` shape of `format_push_rules_for_user`
/// (push/clientformat.py:30-65). Same composition `GET
/// /account_data/m.push_rules` answers with (account.rs:1174-1184); unlike
/// `push::global_ruleset`, which returns only the unwrapped inner object.
async fn push_rules_document(ctx: &Ctx, user_id: &str) -> Result<Value> {
    let user: OwnedUserId = user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("users.name: {error}")))?;
    let rows = shitpost_data::repo::push::get_push_rules_rows_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?;
    let enabled =
        shitpost_data::repo::push::get_push_rules_enabled_for_user(&ctx.database, user_id)
            .await
            .map_err(db)?;
    let msc4306 = crate::experimental_features::enabled(
        &ctx.database,
        user_id,
        "org.matrix.msc4306",
        ctx.config.msc4306_enabled,
    )
    .await?;
    let merged = crate::push::base_rules::merged_rules(&rows, &enabled, msc4306);
    Ok(crate::push::clientformat::format_push_rules_for_user(
        user_id,
        user.localpart(),
        &merged,
    ))
}

/// Synapse `_generate_sync_entry_for_presence` (handlers/sync.py:2134-2192) +
/// `PresenceEventSource.get_new_events` (handlers/presence.py:2002-2186) +
/// `rest/client/sync.py:encode_presence`.
///
/// `presence_key = None; include_offline = False` unless `since_token and not
/// full_state` (sync.py:2158-2170). With `presence_key = None` — an initial
/// sync, or any `full_state` sync — `get_new_events` returns the CURRENT
/// presence of every user who shares a room with the requester (presence.py:
/// 2157-2164) and `_filter_offline_presence_state` drops the offline ones
/// (presence.py:2181-2183). An incremental sync instead fans out only the
/// presence that moved in `(since.presence_key, current_presence_token]`
/// (Synapse `get_all_presence_updates`), filtered to the users who share a
/// room with the requester — but the requester is NEVER dropped ("We always
/// care about our own presence", presence.py:2089). The upper bound is the
/// actual current presence token, deliberately not the sync-wide `now` token:
/// presence commits after that snapshot still belong in this response, and the
/// response's presence slot advances to the token used for the read. Either
/// way the result is
/// extended with the CURRENT presence of everyone in a room the requester
/// just joined and of every user who joined / was invited / knocked into one
/// of the returned room entries (sync.py:2179-2190 + `calculate_user_changes`
/// sync.py:3180-3213), minus self, deduped one-per-user (the fanout wins).
/// Finally `filter_collection.filter_presence` runs (sync.py:2188-2190,
/// api/filtering.py:244-247) and `blocks_all_presence`
/// (api/filtering.py:281-285, wired at sync.py:1767-1775) drops the whole
/// block. `last_active_ago` is an age in ms (`format_user_presence_state`),
/// not the absolute `last_active_ts`.
///
/// Synapse never applies the presence filter's `limit`:
/// `FilterCollection.presence_limit` (api/filtering.py:229) has no callers and
/// `Filter.filter` (api/filtering.py:509-516) only runs `_check`, so neither
/// do we.
async fn generate_presence(
    ctx: &Ctx,
    user_id: &str,
    filter: &FilterCollection,
    since: Option<&StreamToken>,
    now: &StreamToken,
    full_state: bool,
    rooms: &Rooms,
) -> Result<(Presence, i64)> {
    let mut out = Presence::new();
    // sync.py:1767-1775: `include_presence_data = presence_enabled and not
    // filter_collection.blocks_all_presence()` — without it the presence
    // block stays empty.
    if !ctx.config.presence.enabled || presence_blocks_all(filter.presence_filter()) {
        return Ok((out, now.presence_key));
    }
    // PresenceEventSource.get_new_events reads through the current presence
    // token, not the sync-wide snapshot (presence.py:2014-2016), and returns
    // that token for `_generate_sync_entry_for_presence` to put in next_batch.
    let max_token = shitpost_data::repo::ephemeral::get_current_presence_token(&ctx.database)
        .await
        .map_err(db)?;
    // sync.py:2158-2170: `presence_key = None; include_offline = False` unless
    // `since_token and not full_state`.
    let windowed = match since {
        Some(since) if !full_state => Some(since.presence_key),
        _ => None,
    };
    let mut entries: BTreeMap<String, shitpost_core::types::UserPresenceState> = BTreeMap::new();
    match windowed {
        Some(presence_key) => {
            let updates = shitpost_data::repo::ephemeral::get_presence_for_users_since(
                &ctx.database,
                presence_key,
                max_token,
            )
            .await
            .map_err(db)?;
            // Rows are in stream order; a user who moved twice in the window
            // appears once, keeping the latest state (Synapse dedups by
            // `user_id`).
            let mut states: BTreeMap<String, shitpost_core::types::UserPresenceState> =
                BTreeMap::new();
            for (_stream_id, state) in updates {
                states.insert(state.user_id.clone(), state);
            }
            // Synapse presence.py:2089: "We always care about our own
            // presence" — the requester sits in
            // `additional_users_interested_in` and is never filtered out of
            // their own sync; the share-a-room gate (presence.py:2110-2132)
            // applies to everyone else only.
            for (other, state) in &states {
                if other.as_str() != user_id
                    && !shitpost_data::repo::rooms::do_users_share_a_room(
                        &ctx.database,
                        user_id,
                        other.as_str(),
                    )
                    .await
                    .map_err(db)?
                {
                    continue;
                }
                entries.insert(other.clone(), state.clone());
            }
        }
        None => {
            // presence.py:2157-2164: `from_key is None` serves the CURRENT
            // state of everyone who shares a room with the requester;
            // sync.py:2158-2160 sets `include_offline = False`, so
            // presence.py:2181-2183 drops the offline ones
            // (`_filter_offline_presence_state`, presence.py:2247-2263).
            let members = shitpost_data::repo::rooms::get_users_who_share_room_with_user(
                &ctx.database,
                user_id,
            )
            .await
            .map_err(db)?;
            let mut parsed: Vec<ruma::OwnedUserId> = members
                .iter()
                .filter_map(|user| user.parse::<ruma::OwnedUserId>().ok())
                .collect();
            // presence.py:2089: "We always care about our own presence" —
            // `additional_users_interested_in.add(user_id)` is unconditional,
            // and presence.py:2162-2164 unions that set into the snapshot
            // (`users_interested_in.update(additional_users_interested_in)`).
            // `get_users_who_share_room_with_user` is an INNER JOIN over the
            // membership table (rooms.rs) and cannot return the requester when
            // they share no rooms at all, so self is added here at the call
            // site.
            if let Ok(me) = user_id.parse::<ruma::OwnedUserId>()
                && !parsed.contains(&me)
            {
                parsed.push(me);
            }
            let refs: Vec<&ruma::UserId> = parsed.iter().map(|user| user.as_ref()).collect();
            for (other, state) in
                shitpost_data::repo::ephemeral::get_presence_for_users(&ctx.database, &refs)
                    .await
                    .map_err(db)?
            {
                if state.state == "offline" {
                    continue;
                }
                entries.insert(other.to_string(), state);
            }
        }
    }

    // `_generate_sync_entry_for_presence` (sync.py:2179-2190): extend the
    // result with `get_states(users_in_newly_joined_rooms)` and with the users
    // who joined / were invited / knocked into the returned rooms
    // (`calculate_user_changes`, sync.py:3180-3213) — their CURRENT presence,
    // whether or not it moved in the window. `self` is discarded from this
    // extra set (and only from it). Both inputs are empty on an initial sync
    // (sync.py:2146-2149; `calculate_user_changes` is `if self.since_token`,
    // sync.py:3185), which is why the fanout is keyed on `since`.
    // `_generate_sync_entry_for_presence` (sync.py:2179-2186) accumulates in a
    // fixed order: `extra_users_ids = set(newly_joined_or_invited_users)` —
    // the `calculate_user_changes` fold — FIRST, and only THEN
    // `extra_users_ids.update(store.get_users_in_room(room_id))` for each
    // newly joined room. The fold's discard rule therefore lives entirely
    // inside `newly_joined_or_invited_users` and can never evict a current
    // member that the later union brings in.
    let mut extra: BTreeSet<String> = BTreeSet::new();
    if let Some(since) = since {
        // `calculate_user_changes` (sync.py:3180-3213) folds the membership
        // events in order — state delta first, then timeline
        // (sync.py:3186-3191). A `join` / `invite` / `knock` adds the user; a
        // LATER non-join membership (leave / ban) DISCARDS them again ("If the
        // user joined and left in the same batch, they count as a newly-left
        // user, not a newly-joined user", sync.py:3205-3212), so a
        // join-then-kick in one window drops them from this set — and only
        // from this set.
        let mut newly_joined_or_invited: BTreeSet<String> = BTreeSet::new();
        for entry in rooms.join.values() {
            for (state_key, membership) in joined_room_member_changes(entry) {
                if matches!(membership.as_str(), "join" | "invite" | "knock") {
                    newly_joined_or_invited.insert(state_key);
                } else {
                    newly_joined_or_invited.remove(&state_key);
                }
            }
        }
        extra.extend(newly_joined_or_invited);
        // sync.py:2181-2183: AFTER the fold,
        // `extra_users_ids.update(store.get_users_in_room(room_id))` for every
        // newly joined room — a plain union, so it is immune to the fold's
        // discard.
        for room_id in newly_joined_rooms(ctx, user_id, &since.room_key).await? {
            for member in shitpost_data::repo::rooms::get_users_in_room(&ctx.database, &room_id)
                .await
                .map_err(db)?
            {
                extra.insert(member);
            }
        }
    }
    extra.remove(user_id);
    if !extra.is_empty() {
        let parsed: Vec<ruma::OwnedUserId> = extra
            .iter()
            .filter_map(|user| user.parse::<ruma::OwnedUserId>().ok())
            .collect();
        let refs: Vec<&ruma::UserId> = parsed.iter().map(|user| user.as_ref()).collect();
        let mut found = BTreeSet::new();
        for (other, state) in
            shitpost_data::repo::ephemeral::get_presence_for_users(&ctx.database, &refs)
                .await
                .map_err(db)?
        {
            found.insert(other.to_string());
            // Sync.py:2188-2189 keeps one entry per user; the fanout is a
            // fresher read of the same rows, so it wins.
            entries.insert(other.to_string(), state);
        }
        // Synapse `PresenceHandler.get_states` (handlers/presence.py:300-311)
        // appends `UserPresenceState.default(user_id)` — offline, with
        // `last_active_ts = 0` — for every requested user with no row, and
        // sync.py:2184-2186 extends the result WITHOUT the offline filter.
        // A fanout member who has never had presence state therefore still
        // appears as offline.
        for other in &extra {
            if found.contains(other) {
                continue;
            }
            entries.insert(
                other.clone(),
                shitpost_core::types::UserPresenceState {
                    user_id: other.clone(),
                    state: "offline".to_owned(),
                    last_active_ts: 0,
                    last_user_sync_ts: 0,
                    status_msg: None,
                    currently_active: false,
                },
            );
        }
    }

    // sync.py:2188-2190: `filter_collection.filter_presence(presence)` —
    // api/filtering.py:244-247 + `Filter._check`'s `UserPresenceState` branch
    // (api/filtering.py:384-390). Synapse then runs `add_user_fields_to_presence`
    // (handlers/presence.py) so each payload carries the shared profile fields.
    let mut rendered = Vec::new();
    for (other, state) in entries
        .iter()
        .filter(|(other, _)| presence_matches(filter.presence_filter(), other))
    {
        let profile = shitpost_data::repo::accounts::get_profileinfo(&ctx.database, other).await?;
        let (last_active_ts, currently_active) = liveness(ctx, other, state).await;
        rendered.push(raw_of(&presence_edu(
            other,
            state,
            now_ms(),
            last_active_ts,
            currently_active,
            profile.display_name.as_deref(),
            profile.avatar_url.as_deref(),
        ))?);
    }
    out.events = rendered;
    Ok((out, max_token))
}

/// Synapse `FilterCollection.blocks_all_presence` (api/filtering.py:281-285):
/// `filters_all_types() or filters_all_senders()` — an empty `types` /
/// `senders` allowlist, or a `*` in `not_types` / `not_senders`
/// (api/filtering.py:362-366). sync.py:1767-1775 turns that into "no presence
/// block at all".
fn presence_blocks_all(filter: &ruma::api::client::filter::Filter) -> bool {
    let filters_all_types = filter
        .types
        .as_deref()
        .is_some_and(|types| types.is_empty())
        || filter.not_types.iter().any(|ty| ty == "*");
    let filters_all_senders = filter
        .senders
        .as_deref()
        .is_some_and(|senders| senders.is_empty())
        || filter
            .not_senders
            .iter()
            .any(|sender| sender.as_str() == "*");
    filters_all_types || filters_all_senders
}

/// Synapse `Filter._check` for a `UserPresenceState` (api/filtering.py:384-390)
/// through `_check_fields` (api/filtering.py:425-461): the `senders` matcher is
/// `user_id == v` and the `types` matcher is `EduTypes.PRESENCE == v` — exact
/// equality, no wildcard — so `not_senders` / `senders` key off the presence
/// user and `not_types` / `types` off the literal `"m.presence"`. The filter's
/// `limit` is NOT consulted: `presence_limit` (api/filtering.py:229) has no
/// callers and `Filter.filter` (api/filtering.py:509-516) only runs `_check`.
fn presence_matches(filter: &ruma::api::client::filter::Filter, user_id: &str) -> bool {
    if filter
        .not_senders
        .iter()
        .any(|sender| sender.as_str() == user_id)
    {
        return false;
    }
    if let Some(senders) = &filter.senders
        && !senders.iter().any(|sender| sender.as_str() == user_id)
    {
        return false;
    }
    if filter.not_types.iter().any(|ty| ty == "m.presence") {
        return false;
    }
    if let Some(types) = &filter.types
        && !types.iter().any(|ty| ty == "m.presence")
    {
        return false;
    }
    true
}

/// Synapse `_get_room_changes_for_incremental_sync` (handlers/sync.py:2426-2461):
/// `newly_joined_rooms` is the set of rooms we joined at some point in the
/// window — "even if we have since left" (sync.py:2428-2431) — so a
/// join-then-leave in one window counts too (appended at sync.py:2450-2461
/// whenever `has_join` and the membership at `since` was not `join`, whatever
/// our CURRENT membership is). For a room we are STILL joined to Synapse runs
/// a TWO-rule test over the window's whole membership-change list, not a
/// lookback at the predecessor of the latest event: rule 1 (sync.py:2435-2447)
/// — any non-`join` membership in the window means we left / were banned /
/// rejected and rejoined, so newly joined; rule 2 (sync.py:2449-2461) — the
/// membership AT `since` was not `join` (absent counts as not-`join`,
/// `not old_mem_ev or ... != JOIN` at sync.py:2457), so newly joined. A
/// `join -> join` profile change on its own is therefore NOT a new join when
/// we were already a member at `since`, but IS one when the window also holds
/// a leave-and-rejoin (rule 1) or when we were not a member at `since` at all
/// (rule 2). Both halves share one walk, `window_newly_joined`; for a room we
/// have since left / been banned from / been re-invited to / knocked at the
/// same question is `newly_joined_before_leave` — rule 2 with `has_join`
/// required. Both halves must land in ONE set: `_generate_sync_entry_for_presence`
/// unions `get_users_in_room` over the whole of it (sync.py:2180-2183) and the
/// archived `RoomSyncResultBuilder` reads the same flag (sync.py:2563).
async fn newly_joined_rooms(
    ctx: &Ctx,
    user_id: &str,
    since: &RoomStreamToken,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let joined = shitpost_data::repo::rooms::get_rooms_for_local_user_where_membership_is(
        &ctx.database,
        user_id,
        &[MembershipState::Join],
    )
    .await
    .map_err(db)?;
    for (room_id, stream, _topo) in joined {
        if stream <= since.stream {
            continue;
        }
        // Synapse's two-rule test (sync.py:2435-2461) over the window's WHOLE
        // membership-change list — shared with `newly_joined_before_leave` via
        // `window_newly_joined` — not a one-step lookback at the predecessor
        // of the latest event (which diverges whenever two membership changes
        // land in one window and the last is a join whose predecessor is also
        // a join).
        if window_newly_joined(ctx, user_id, &room_id, since.stream, stream, true).await? {
            out.push(room_id);
        }
    }
    // sync.py:2426-2428 + 2450-2461: a room we joined at some point in the
    // window is newly joined even when our CURRENT membership is no longer
    // `join`. `newly_joined_before_leave` answers exactly that by walking the
    // membership chain back to `since` (it is the helper `generate_rooms`
    // already consults for the archived entry's `newly_joined` flag);
    // unifying on it here keeps the presence fanout — which unions
    // `get_users_in_room` over this WHOLE set (sync.py:2180-2183) — and the
    // archived builder on one definition, instead of the fanout silently
    // sourcing the narrower join-only set.
    let departed = shitpost_data::repo::rooms::get_rooms_for_local_user_where_membership_is(
        &ctx.database,
        user_id,
        &[
            MembershipState::Leave,
            MembershipState::Ban,
            MembershipState::Invite,
            MembershipState::Knock,
        ],
    )
    .await
    .map_err(db)?;
    for (room_id, stream, _topo) in departed {
        if stream <= since.stream {
            continue;
        }
        if newly_joined_before_leave(ctx, user_id, &room_id, since.stream, stream).await? {
            out.push(room_id);
        }
    }
    Ok(out)
}

/// Synapse `_get_room_changes_for_incremental_sync`: did we join `room_id` at
/// some point in `(since_stream, leave_stream]`, for a room we have since left?
/// The comment at sync.py:2428-2431 is explicit — "We want to figure out if we
/// joined the room at some point since the last sync (even if we have since
/// left). This is to make sure we do send down the room, and with full state,
/// where necessary" — and the archived builder reads the same
/// `newly_joined_rooms` flag (sync.py:2563).
///
/// The `old_mem_ev.membership != JOIN` guard (sync.py:2446-2461) is mirrored
/// too: a membership already in force at `since` that was itself a join means
/// the window only saw a leave-and-rejoin (or a profile change plus a leave),
/// which Synapse does NOT treat as newly joined.
/// Synapse `_get_room_changes_for_incremental_sync`'s `newly_joined` decision
/// for one room (handlers/sync.py:2425-2461), evaluated over the user's whole
/// `m.room.member` chain in `(since_stream, latest_stream]` — one walk, shared
/// by the current-join and already-departed halves of `newly_joined_rooms`:
///
/// * `non_joins` / `has_join` (sync.py:2426-2427) over that window's
///   membership-change list — the latest event (the CURRENT membership at
///   `latest_stream`) is itself one of them, a `join` iff `currently_joined`.
/// * rule 1 (sync.py:2435-2447): `room_id in joined_room_ids and non_joins` —
///   "If there are non-join member events, but we are still in the room, then
///   the user must have left and joined" — newly joined.
/// * rule 2 (sync.py:2449-2461): `(room_id in joined_room_ids or has_join)`
///   and the membership AT `since_stream` was not `join` —
///   `not old_mem_ev or old_mem_ev.membership != JOIN` (sync.py:2457), so an
///   absent membership counts as not-`join` — newly joined.
///
/// The walk stops at the first membership event with `stream <= since_stream`
/// (that event is the membership in force at `since`; Synapse reads it via
/// `get_state_ids_at(room_id, since_token, ...)`, sync.py:2449-2455). Synapse
/// evaluates the whole membership-change list with no step cap; the
/// `stream >= before` guard only protects a malformed non-decreasing chain.
async fn window_newly_joined(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    since_stream: i64,
    latest_stream: i64,
    currently_joined: bool,
) -> Result<bool> {
    let mut has_join = currently_joined;
    let mut has_non_join = !currently_joined;
    let mut since_is_join = false;
    let mut before = latest_stream;
    loop {
        let Some(prev_id) = shitpost_data::repo::relations::get_prev_state_event_id(
            &ctx.database,
            room_id,
            "m.room.member",
            user_id,
            before,
        )
        .await
        .map_err(db)?
        else {
            // No earlier membership: nothing was in force at `since`
            // (`old_mem_ev` is None, sync.py:2453-2457).
            break;
        };
        let Ok((_, stream)) =
            shitpost_data::repo::events::get_event_ordering(&ctx.database, &prev_id, room_id).await
        else {
            break;
        };
        if stream >= before {
            break;
        }
        let is_join = membership_of_event(ctx, &prev_id).await?.as_deref() == Some("join");
        if stream <= since_stream {
            // The membership in force at `since` (sync.py:2449-2457).
            since_is_join = is_join;
            break;
        }
        if is_join {
            has_join = true;
        } else {
            has_non_join = true;
        }
        before = stream;
    }
    Ok((currently_joined && has_non_join) || ((currently_joined || has_join) && !since_is_join))
}

async fn newly_joined_before_leave(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    since_stream: i64,
    leave_stream: i64,
) -> Result<bool> {
    // A room we have since left / been banned from / been re-invited to /
    // knocked at: the latest event is the departure itself (a non-`join`), and
    // rule 1 (sync.py:2435-2447) cannot fire — `room_id in
    // sync_result_builder.joined_room_ids` is false — so this is exactly rule
    // 2 with `has_join` required (sync.py:2449-2461).
    window_newly_joined(ctx, user_id, room_id, since_stream, leave_stream, false).await
}

/// The `membership` of a stored event's content (`None` when the event or its
/// content is gone).
async fn membership_of_event(ctx: &Ctx, event_id: &str) -> Result<Option<String>> {
    let Some(json) = shitpost_data::repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let Ok(value) = serde_json::from_str::<Value>(&json) else {
        return Ok(None);
    };
    Ok(value
        .get("content")
        .and_then(|content| content.get("membership"))
        .and_then(|membership| membership.as_str())
        .map(str::to_owned))
}

/// The `(state_key, membership)` of every `m.room.member` event a joined-room
/// entry carries — its state delta and then its timeline, in Synapse
/// `calculate_user_changes`' iteration order (handlers/sync.py:3186-3191).
/// The caller folds these into `newly_joined_or_invited_or_knocked_users`
/// with `calculate_user_changes`' discard rule (sync.py:3192-3213): a `join`
/// / `invite` / `knock` adds the user, a later non-join membership removes
/// them again ("If the user joined and left in the same batch, they count as
/// a newly-left user, not a newly-joined user").
fn joined_room_member_changes(entry: &JoinedRoom) -> Vec<(String, String)> {
    fn from_raw(json: &str) -> Option<(String, String)> {
        let value: Value = serde_json::from_str(json).ok()?;
        if value.get("type").and_then(|v| v.as_str()) != Some("m.room.member") {
            return None;
        }
        Some((
            value.get("state_key")?.as_str()?.to_owned(),
            value
                .get("content")?
                .get("membership")?
                .as_str()?
                .to_owned(),
        ))
    }
    let mut out = Vec::new();
    let state_events = match &entry.state {
        State::Before(events) | State::After(events) => Some(events),
        _ => None,
    };
    if let Some(events) = state_events {
        for raw in &events.events {
            out.extend(from_raw(raw.json().get()));
        }
    }
    for raw in &entry.timeline.events {
        out.extend(from_raw(raw.json().get()));
    }
    out
}

/// The ms clock `format_user_presence_state` subtracts from.
fn now_ms() -> i64 {
    shitpost_data::repo::auth::now_ms()
}

/// Synapse `handlers/presence.py:format_user_presence_state` inside the
/// `encode_presence` EDU wrapper (`type`/`sender`, `include_user_id=False`):
/// `last_active_ago` is the age in ms, `status_msg` only when set, and
/// `currently_active` only for `online`. `displayname` / `avatar_url` come
/// from `add_user_fields_to_presence` (handlers/presence.py, called from
/// `_generate_sync_entry_for_presence`) and are only emitted when the profile
/// has them.
fn presence_edu(
    user_id: &str,
    state: &shitpost_core::types::UserPresenceState,
    now: i64,
    last_active_ts: i64,
    currently_active: bool,
    display_name: Option<&str>,
    avatar_url: Option<&str>,
) -> Value {
    let mut content = json!({ "presence": state.state });
    if last_active_ts > 0 {
        content["last_active_ago"] = json!(now.saturating_sub(last_active_ts));
    }
    if let Some(status_msg) = &state.status_msg {
        content["status_msg"] = json!(status_msg);
    }
    if state.state == "online" {
        content["currently_active"] = json!(currently_active);
    }
    if let Some(display_name) = display_name {
        content["displayname"] = json!(display_name);
    }
    if let Some(avatar_url) = avatar_url {
        content["avatar_url"] = json!(avatar_url);
    }
    json!({
        "type": "m.presence",
        "sender": user_id,
        "content": content,
    })
}

/// Synapse `_generate_sync_entry_for_to_device`.
async fn generate_to_device(
    ctx: &Ctx,
    user_id: &str,
    device_id: Option<&str>,
    since: Option<&StreamToken>,
    now: &StreamToken,
) -> Result<ToDevice> {
    let mut out = ToDevice::new();
    let Some(device_id) = device_id else {
        return Ok(out);
    };
    let user: OwnedUserId = user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("user_id {user_id}: {error}")))?;
    let device: OwnedDeviceId = device_id.into();
    let from = since.map(|s| s.to_device_key).unwrap_or(0);
    let (messages, _last) = shitpost_data::repo::to_device::get_messages_for_device(
        &ctx.database,
        &user,
        &device,
        from,
        now.to_device_key,
        100,
    )
    .await
    .map_err(db)?;
    out.events = messages
        .into_iter()
        .map(|m| raw_of(&Value::Object(m)))
        .collect::<Result<Vec<_>>>()?;
    Ok(out)
}

/// Synapse's `/sync` to-device ack: drop rows the client has already consumed.
async fn ack_to_device(ctx: &Ctx, user_id: &str, device_id: &str, up_to: i64) -> Result<()> {
    let user: OwnedUserId = user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("user_id {user_id}: {error}")))?;
    let device: OwnedDeviceId = device_id.into();
    let txn = ctx.database.begin().await.map_err(db)?;
    shitpost_data::repo::to_device::delete_messages_for_device(&txn, &user, &device, up_to)
        .await
        .map_err(db)?;
    txn.commit().await.map_err(db)?;
    Ok(())
}

/// Synapse `_generate_sync_entry_for_device_list`.
async fn generate_device_lists(
    ctx: &Ctx,
    user_id: &str,
    since: Option<&StreamToken>,
) -> Result<ruma::api::client::sync::sync_events::DeviceLists> {
    let mut out = ruma::api::client::sync::sync_events::DeviceLists::new();
    let Some(since) = since else {
        return Ok(out);
    };
    if since.device_list_key.stream == 0 {
        return Ok(out);
    }
    // Synapse `get_user_ids_changed` splits the stream window into users we
    // still share a room with (`changed`) and users who stopped sharing one
    // (`left`); a changed user we no longer share a room with belongs in
    // `left`, not `changed` (handlers/sync.py:2210-2226).
    let shared: std::collections::HashSet<String> =
        shitpost_data::repo::rooms::get_users_who_share_room_with_user(&ctx.database, user_id)
            .await
            .map_err(db)?
            .into_iter()
            .collect();
    let changed = shitpost_data::repo::devices::get_user_ids_changed_on_device_list_stream(
        &ctx.database,
        since.device_list_key.stream,
    )
    .await
    .map_err(db)?;
    out.changed = changed
        .into_iter()
        .filter(|other| other != user_id && shared.contains(other.as_str()))
        .map(|id| {
            id.parse()
                .map_err(|error| ApiError::internal_error(format!("user_id {id}: {error}")))
        })
        .collect::<Result<Vec<OwnedUserId>>>()?;
    let left = shitpost_data::repo::devices::get_users_left_shared_rooms(
        &ctx.database,
        user_id,
        since.device_list_key.stream,
    )
    .await
    .map_err(db)?;
    out.left = left
        .into_iter()
        .map(|id| {
            id.parse()
                .map_err(|error| ApiError::internal_error(format!("user_id {id}: {error}")))
        })
        .collect::<Result<Vec<OwnedUserId>>>()?;
    Ok(out)
}

/// Synapse's `device_one_time_keys_count`.
async fn one_time_key_counts(
    ctx: &Ctx,
    user_id: &str,
    device_id: Option<&str>,
) -> Result<BTreeMap<ruma::OneTimeKeyAlgorithm, ruma::UInt>> {
    let Some(device_id) = device_id else {
        return Ok(BTreeMap::new());
    };
    let counts =
        shitpost_data::repo::keys::count_e2e_one_time_keys(&ctx.database, user_id, device_id)
            .await
            .map_err(db)?;
    let mut out = BTreeMap::new();
    for (algorithm, count) in counts {
        if let Some(algorithm) = one_time_key_algorithm(&algorithm) {
            out.insert(
                algorithm,
                ruma::UInt::try_from(count.max(0) as u64)
                    .unwrap_or_else(|_| ruma::UInt::from(0u32)),
            );
        }
    }
    Ok(out)
}

/// Synapse's `device_unused_fallback_key_types`.
async fn unused_fallback_key_types(
    ctx: &Ctx,
    user_id: &str,
    device_id: Option<&str>,
) -> Result<Vec<ruma::OneTimeKeyAlgorithm>> {
    let Some(device_id) = device_id else {
        return Ok(Vec::new());
    };
    let types = shitpost_data::repo::keys::get_e2e_unused_fallback_key_types(
        &ctx.database,
        user_id,
        device_id,
    )
    .await
    .map_err(db)?;
    Ok(types
        .iter()
        .filter_map(|algorithm| one_time_key_algorithm(algorithm))
        .collect())
}

// ---------------------------------------------------------------------------
// serialization helpers
// ---------------------------------------------------------------------------

/// Serialize one timeline event in the client event format: `room_id` is
/// stripped (Synapse's `client_event=True`), `unsigned.age` is added, and the
/// filter's `event_fields` projection is applied.
pub(crate) async fn delayed_for(
    ctx: &Ctx,
    events: &[StoredEvent],
) -> Result<std::collections::HashMap<String, (String, String)>> {
    let ids: Vec<String> = events
        .iter()
        .map(|event| event.event.event_id().to_string())
        .collect();
    shitpost_data::repo::delayed_events::get_by_event_ids(&ctx.database, &ids)
        .await
        .map_err(db)
}

async fn to_sync_timeline_raw(
    ctx: &Ctx,
    event: &StoredEvent,
    user_id: &str,
    filter: &FilterCollection,
    delayed: &std::collections::HashMap<String, (String, String)>,
) -> Result<Raw<ruma::events::AnySyncTimelineEvent>> {
    let mut extras = UnsignedExtras::new();
    extras.insert(
        "age".to_owned(),
        json!(
            shitpost_data::repo::auth::now_ms()
                - event_auth::millis_as_i64(event.event.origin_server_ts())
        ),
    );
    let event_id = event.event.event_id().to_string();
    let is_delayed = delayed
        .get(&event_id)
        .is_some_and(|(owner, _)| owner == user_id);
    if let Some((_, delay_id)) = delayed.get(&event_id).filter(|_| is_delayed) {
        extras.insert("delay_id".to_owned(), json!(delay_id));
        extras.insert("org.matrix.msc4140.delay_id".to_owned(), json!(delay_id));
    }
    let mut json = if filter.event_format() == ruma::api::client::filter::EventFormat::Federation {
        federation_event_json(ctx, event, &extras).await?
    } else {
        let mut json = wire_stored(event, &extras)?;
        if let Some(object) = json.as_object_mut() {
            object.remove("room_id");
        }
        json
    };
    if is_delayed && let Some(unsigned) = json.get_mut("unsigned").and_then(Value::as_object_mut) {
        unsigned.remove("transaction_id");
    }
    filter.apply_event_fields(&mut json);
    raw_of(&json)
}

async fn to_sync_state_raw(
    ctx: &Ctx,
    event: &StoredEvent,
    filter: &FilterCollection,
) -> Result<Raw<ruma::events::AnySyncStateEvent>> {
    let extras = UnsignedExtras::new();
    let mut json = if filter.event_format() == ruma::api::client::filter::EventFormat::Federation {
        federation_event_json(ctx, event, &extras).await?
    } else {
        let mut json = wire_stored(event, &extras)?;
        if let Some(object) = json.as_object_mut() {
            object.remove("room_id");
        }
        json
    };
    filter.apply_event_fields(&mut json);
    raw_of(&json)
}

/// The stored raw PDU with the server-added `event_id` / `room_id`, for
/// `event_format=federation` (spec `event_format`: "the raw event as received
/// over federation"). `unsigned` carries the same server additions the client
/// format gets (`age`, `replaces_state`, delayed-event id).
async fn federation_event_json(
    ctx: &Ctx,
    event: &StoredEvent,
    extras: &UnsignedExtras,
) -> Result<Value> {
    let event_id = event.event.event_id().as_str();
    let body = shitpost_data::repo::events::get_event_json(&ctx.database, event_id)
        .await
        .map_err(db)?
        .ok_or_else(|| ApiError::internal_error(format!("event_json {event_id} is gone")))?;
    let mut json: Value =
        serde_json::from_str(&body).map_err(|error| ApiError::internal_error(error.to_string()))?;
    let object = json
        .as_object_mut()
        .ok_or_else(|| ApiError::internal_error("event_json is not an object"))?;
    object.insert("event_id".to_owned(), Value::String(event_id.to_owned()));
    object.insert("room_id".to_owned(), json!(event.event.room_id()));
    let mut all = extras.clone();
    if let Some(replaces_state) = &event.replaces_state {
        all.entry("replaces_state".to_owned())
            .or_insert_with(|| json!(replaces_state));
    }
    if !all.is_empty() {
        let unsigned = object
            .entry("unsigned")
            .or_insert_with(|| Value::Object(Default::default()));
        if let Some(unsigned) = unsigned.as_object_mut() {
            for (key, value) in all {
                unsigned.insert(key, value);
            }
        }
    }
    Ok(json)
}

fn raw_of<T>(value: &Value) -> Result<Raw<T>> {
    let raw = serde_json::value::to_raw_value(value)
        .map_err(|error| ApiError::internal_error(format!("event raw: {error}")))?;
    Ok(Raw::<serde_json::Value>::from_json(raw).cast_unchecked())
}

// ---------------------------------------------------------------------------
// the remaining operations
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/v3/rooms/{roomId}/typing/{userId}` — setTyping
///
/// Synapse: `rest/client/room.py:RoomTypingRestServlet` +
/// `handlers/typing.py:TypingWriterHandler`.
pub async fn set_typing(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    // The spec leaves `timeout` optional (default 30 s) while ruma's decoder
    // requires it whenever `typing` is true, and Synapse caps it at 120 s
    // (`MAX_TYPING_TIMEOUT_MS`). Normalise the body before the ruma decode.
    let (parts, body) = request.into_parts();
    let mut value: Value = serde_json::from_slice(&body)
        .map_err(|error| ApiError::bad_json(format!("typing: {error}")))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| ApiError::bad_json("typing: body must be an object"))?;
    let typing = object
        .get("typing")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let timeout = if typing {
        let requested = object.get("timeout").and_then(Value::as_u64);
        let timeout = shitpost_ephemeral::normalize_typing_timeout(requested);
        object.insert("timeout".to_owned(), json!(timeout.as_millis() as u64));
        Some(timeout)
    } else {
        None
    };
    let body = Bytes::from(
        serde_json::to_vec(&value)
            .map_err(|error| ApiError::bad_json(format!("typing: {error}")))?,
    );
    let parsed: create_typing_event::v3::Request = parse_request(
        HttpRequest::from_parts(parts, body),
        "/_matrix/client/v3/rooms/{roomId}/typing/{userId}",
    )?;
    if parsed.user_id.as_str() != user_id {
        return Err(ApiError::forbidden("Cannot set typing for another user"));
    }
    let room_id = parsed.room_id.as_str();
    if !shitpost_data::repo::rooms::check_local_user_in_room(&ctx.database, &user_id, room_id)
        .await
        .map_err(db)?
    {
        return Err(ApiError::forbidden(format!(
            "User {user_id} not in room {room_id}"
        )));
    }
    let serial = if let Some(timeout) = timeout {
        ctx.temp
            .set_typing(room_id, &user_id, timeout)
            .await
            .map_err(|error| ApiError::internal_error(format!("typing: {error}")))?
    } else {
        ctx.temp
            .clear_typing(room_id, &user_id)
            .await
            .map_err(|error| ApiError::internal_error(format!("typing: {error}")))?
    };
    // One hint per request, after the write landed: typing is part of the
    // /sync token, so a waiter may now have something new to show.
    ctx.notify.publish("typing");
    crate::appservice::ephemeral::notify_typing(ctx, room_id).await;
    send_typing_edu(ctx, room_id, &user_id, typing, serial).await;
    respond(create_typing_event::v3::Response::new())
}

/// Outbound `m.typing` EDU to every remote server with a member in the room
/// (Synapse `TypingWriterHandler._push_remote_typing`). No destination means
/// no row; the reactor-local write above already happened.
async fn send_typing_edu(ctx: &Ctx, room_id: &str, user_id: &str, typing: bool, serial: i64) {
    let destinations = match shitpost_data::repo::federation_outbox::remote_destinations_in_room(
        &ctx.database,
        room_id,
        ctx.config.server_name.as_str(),
    )
    .await
    {
        Ok(destinations) => destinations,
        Err(error) => {
            tracing::debug!(%error, "typing EDU destinations");
            return;
        }
    };
    if destinations.is_empty() {
        return;
    }
    let content = json!({
        "room_id": room_id,
        "user_id": user_id,
        "typing": typing,
        "user_ids": [user_id],
    });
    let id = format!("edu-typing-{room_id}-{user_id}-{serial}");
    let region = ctx
        .cluster
        .as_ref()
        .map(|cluster| cluster.self_region().to_owned())
        .unwrap_or_default();
    for destination in destinations {
        let result = shitpost_data::repo::federation_outbox::enqueue_edu(
            &ctx.database,
            &region,
            &destination,
            &id,
            "m.typing",
            &content,
        )
        .await;
        if let Err(error) = result {
            tracing::debug!(%error, %destination, "typing EDU enqueue");
        }
    }
}

/// `POST /_matrix/client/v3/rooms/{roomId}/receipt/{receiptType}/{eventId}` —
/// postReceipt
///
/// Synapse: `rest/client/receipts.py:ReceiptRestServlet` +
/// `handlers/receipts.py:ReceiptsHandler`.
pub async fn post_receipt(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    receipt_rate_limit(ctx, &user_id).await?;
    // Receipts require a JSON object body (Synapse
    // `parse_json_object_from_request`). `thread_id` must be a non-empty
    // string when present; ruma would report a non-string as `M_BAD_JSON`, so
    // the raw body is checked first for the spec's `M_INVALID_PARAM`.
    let body = request.body().as_ref();
    let value: Value = if body.iter().all(u8::is_ascii_whitespace) {
        // Synapse `parse_json_object_from_request`: no body at all is
        // `M_NOT_JSON`, not `M_BAD_JSON`.
        return Err(ApiError::new(
            http::StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::NotJson,
            "Content not JSON",
        ));
    } else {
        serde_json::from_slice(body)
            .map_err(|error| ApiError::bad_json(format!("Content not JSON: {error}")))?
    };
    if !value.is_object() {
        return Err(ApiError::bad_json("Content must be a JSON object."));
    }
    if let Some(thread_id) = value.get("thread_id") {
        match thread_id {
            Value::String(thread_id) if !thread_id.is_empty() => {}
            _ => {
                return Err(ApiError::invalid_param(
                    "thread_id field must be a non-empty string",
                ));
            }
        }
    }
    let parsed: create_receipt::v3::Request = parse_request(
        request,
        "/_matrix/client/v3/rooms/{roomId}/receipt/{receiptType}/{eventId}",
    )?;
    if !shitpost_data::repo::rooms::check_local_user_in_room(
        &ctx.database,
        &user_id,
        parsed.room_id.as_str(),
    )
    .await
    .map_err(db)?
    {
        return Err(ApiError::forbidden(format!(
            "User {user_id} not in room {}",
            parsed.room_id
        )));
    }
    let Some(receipt_type) = receipt_type_str(&parsed.receipt_type) else {
        return Err(ApiError::invalid_param("Unknown receipt type"));
    };
    let thread_id = receipt_thread_str(&parsed.thread);
    let (_membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        parsed.room_id.as_str(),
        &user_id,
        true,
    )
    .await?;
    let peeking = visibility::is_peeking(member_event_id.as_deref());
    // The receipted event must exist in this room and be visible to the user.
    receipt_event_in_room(
        ctx,
        &user_id,
        parsed.room_id.as_ref(),
        parsed.event_id.as_ref(),
        peeking,
    )
    .await?;
    // `m.fully_read` is room account data, not a receipt, and takes no
    // thread (`receipts.yaml`'s incompatible-receipt-type row).
    if receipt_type == "m.fully_read" {
        if thread_id.is_some() {
            return Err(ApiError::invalid_param(
                "thread_id is not supported for m.fully_read receipts",
            ));
        }
        let content = json!({ "event_id": parsed.event_id });
        let txn = ctx.database.begin().await.map_err(db)?;
        shitpost_data::repo::account_data::add_account_data_to_room_txn(
            &txn,
            &user_id,
            parsed.room_id.as_str(),
            "m.fully_read",
            &content,
        )
        .await
        .map_err(db)?;
        txn.commit().await.map_err(db)?;
        ctx.notify.publish("account_data");
        bump_presence_activity(ctx, &user_id).await?;
        return respond(create_receipt::v3::Response::new());
    }
    // A thread receipt must name the thread the event is actually in;
    // `main` must name a main-timeline event (Synapse `ReceiptsHandler`).
    // `get_thread_id` follows the event's relations up to the thread root, so
    // annotations and other related events resolve to their thread. A receipt
    // on the root itself is valid even though the root has no parent: its
    // thread id is the event id, while `get_thread_id(root)` says `main`.
    if let Some(thread_id) = &thread_id {
        let actual =
            shitpost_data::repo::relations::get_thread_id(&ctx.database, parsed.event_id.as_str())
                .await
                .map_err(db)?;
        let is_thread_root = thread_id == parsed.event_id.as_str() && actual == "main";
        if &actual != thread_id && !is_thread_root {
            let message = if thread_id == "main" {
                format!("event_id {} is not in the main timeline", parsed.event_id)
            } else {
                format!("event_id {} is not in thread {thread_id}", parsed.event_id)
            };
            return Err(ApiError::invalid_param(message));
        }
    }
    let receipt_ts = shitpost_data::repo::auth::now_ms();
    let position = shitpost_data::repo::ephemeral::insert_receipt(
        &ctx.database,
        &parsed.room_id,
        receipt_type,
        session.user_id.as_ref(),
        std::slice::from_ref(&parsed.event_id),
        thread_id.as_deref(),
        serde_json::json!({ "ts": receipt_ts }),
    )
    .await
    .map_err(db)?;
    ctx.notify.publish("receipts");
    if let Some(position) = position {
        crate::appservice::ephemeral::notify_receipt(ctx, position.stream_id).await;
        crate::federation::send_receipt_edu(
            ctx,
            parsed.room_id.as_str(),
            receipt_type,
            &user_id,
            parsed.event_id.as_str(),
            thread_id.as_deref(),
            receipt_ts,
            position.stream_id,
        )
        .await;
    }
    // Synapse `ReceiptsHandler.received_client_receipt` bumps presence activity
    // for any receipt, not just `m.fully_read`.
    bump_presence_activity(ctx, &user_id).await?;
    respond(create_receipt::v3::Response::new())
}

/// Synapse `rc_receipt` (`RequestRatelimiter` keyed on the requester):
/// `429 M_LIMIT_EXCEEDED` with the delay to honour. Without Redis the limit is
/// not enforced (the store is allowed to be absent).
async fn receipt_rate_limit(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(&format!("receipt:{user_id}"), RC_RECEIPT, 1, true)
        .await
        .map_err(|error| ApiError::internal_error(format!("receipt rate limit: {error}")))?;
    if !outcome.allowed {
        return Err(ApiError::limit_exceeded(
            outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
        ));
    }
    Ok(())
}

/// Map ruma's receipt-type enum to the wire name. The exact enum ruma binds
/// to the path parameter has moved between releases, so the mapping goes
/// through `Debug` rather than a fragile variant path. An unrecognised type
/// is `None` (the caller 400s).
fn receipt_type_str(receipt_type: &impl std::fmt::Debug) -> Option<&'static str> {
    // `StringEnum`'s `Debug` prints the wire value quoted (through `str`'s
    // `Debug`); older ruma releases printed the variant name.
    match format!("{receipt_type:?}").trim_matches('"') {
        "Read" | "m.read" => Some("m.read"),
        "ReadPrivate" | "m.read.private" => Some("m.read.private"),
        "FullyRead" | "m.fully_read" => Some("m.fully_read"),
        _ => None,
    }
}

fn receipt_thread_str(thread: &ReceiptThread) -> Option<String> {
    match thread {
        ReceiptThread::Unthreaded => None,
        ReceiptThread::Main => Some("main".to_owned()),
        ReceiptThread::Thread(id) => Some(id.to_string()),
        _ => None,
    }
}

/// Resolve the event a receipt or read marker names: it must exist, live in
/// `room_id` and be visible to `user_id` (Synapse resolves the event through
/// the event store before a receipt is accepted). A thread receipt still goes
/// through this same check; the caller matches the thread separately.
async fn receipt_event_in_room(
    ctx: &Ctx,
    user_id: &str,
    room_id: &ruma::RoomId,
    event_id: &ruma::EventId,
    peeking: bool,
) -> Result<()> {
    let event = shitpost_data::repo::events::get_event(&ctx.database, event_id.as_str())
        .await
        .map_err(db)?
        .filter(|event| event.event.room_id() == room_id)
        .ok_or_else(|| ApiError::not_found("Event not found"))?;
    let visible = visibility::filter_events_for_client(
        ctx,
        user_id,
        vec![event],
        peeking,
        &std::collections::HashSet::new(),
    )
    .await?;
    if visible.is_empty() {
        return Err(ApiError::not_found("Event not found"));
    }
    Ok(())
}

/// `POST /_matrix/client/v3/rooms/{roomId}/read_markers` — setReadMarker
///
/// Synapse: `rest/client/read_marker.py:RoomReadMarkerRestServlet` +
/// `handlers/read_marker.py:ReadMarkerHandler`.
pub async fn set_read_marker(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    // The body must be a JSON object with at least one of the three marker
    // keys; `{}` is a 400 rather than a silent no-op.
    let body = request.body().as_ref();
    let value: Value = if body.iter().all(u8::is_ascii_whitespace) {
        return Err(ApiError::new(
            http::StatusCode::BAD_REQUEST,
            ruma::api::error::ErrorKind::NotJson,
            "Content not JSON",
        ));
    } else {
        serde_json::from_slice(body)
            .map_err(|error| ApiError::bad_json(format!("Content not JSON: {error}")))?
    };
    if !value.is_object() {
        return Err(ApiError::bad_json("Content must be a JSON object."));
    }
    let parsed: set_read_marker::v3::Request =
        parse_request(request, "/_matrix/client/v3/rooms/{roomId}/read_markers")?;
    if parsed.fully_read.is_none()
        && parsed.read_receipt.is_none()
        && parsed.private_read_receipt.is_none()
    {
        return Err(ApiError::invalid_param(
            "Please provide one of m.fully_read, m.read or m.read.private",
        ));
    }
    if !shitpost_data::repo::rooms::check_local_user_in_room(
        &ctx.database,
        &user_id,
        parsed.room_id.as_str(),
    )
    .await
    .map_err(db)?
    {
        return Err(ApiError::forbidden(format!(
            "User {user_id} not in room {}",
            parsed.room_id
        )));
    }
    let (_membership, member_event_id) = event_auth::check_user_in_room_or_world_readable(
        ctx,
        parsed.room_id.as_str(),
        &user_id,
        true,
    )
    .await?;
    let peeking = visibility::is_peeking(member_event_id.as_deref());
    // Validate every named event before writing anything, so a bad id in the
    // middle of the body cannot leave a partially applied marker.
    for event_id in [
        parsed.fully_read.as_ref(),
        parsed.read_receipt.as_ref(),
        parsed.private_read_receipt.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        receipt_event_in_room(
            ctx,
            &user_id,
            parsed.room_id.as_ref(),
            event_id.as_ref(),
            peeking,
        )
        .await?;
    }
    // `m.fully_read` is account data; the read receipts are ephemeral.
    // The account-data stream write opens its own transaction here (the repo
    // allocates the stream id and advances `stream_positions` inside it) —
    // RESOLVED.md `multiwriter-gap-skip`.
    if let Some(fully_read) = &parsed.fully_read {
        let content = json!({ "event_id": fully_read });
        let txn = ctx.database.begin().await.map_err(db)?;
        shitpost_data::repo::account_data::add_account_data_to_room_txn(
            &txn,
            &user_id,
            parsed.room_id.as_str(),
            "m.fully_read",
            &content,
        )
        .await
        .map_err(db)?;
        txn.commit().await.map_err(db)?;
        ctx.notify.publish("account_data");
    }
    // Read markers are main-timeline receipts: the body has no thread, so the
    // receipts are written unthreaded (the thread ROOT is a main-timeline event
    // and passes the validation above like any other).
    for (receipt_type, event_id) in [
        ("m.read", parsed.read_receipt.as_ref()),
        ("m.read.private", parsed.private_read_receipt.as_ref()),
    ] {
        let Some(event_id) = event_id else { continue };
        let receipt_ts = shitpost_data::repo::auth::now_ms();
        let position = shitpost_data::repo::ephemeral::insert_receipt(
            &ctx.database,
            &parsed.room_id,
            receipt_type,
            session.user_id.as_ref(),
            std::slice::from_ref(event_id),
            None,
            serde_json::json!({ "ts": receipt_ts }),
        )
        .await
        .map_err(db)?;
        if let Some(position) = position {
            ctx.notify.publish("receipts");
            crate::appservice::ephemeral::notify_receipt(ctx, position.stream_id).await;
            crate::federation::send_receipt_edu(
                ctx,
                parsed.room_id.as_str(),
                receipt_type,
                &user_id,
                event_id.as_str(),
                None,
                receipt_ts,
                position.stream_id,
            )
            .await;
        }
    }
    respond(set_read_marker::v3::Response::new())
}

/// `PUT /_matrix/client/v3/sendToDevice/{eventType}/{txnId}` — sendToDevice
///
/// Synapse: `rest/client/sendtodevice.py:SendToDeviceRestServlet` (the PUT is
/// wrapped in `HttpTransactionCache.fetch_or_execute_request`) +
/// `handlers/devicemessage.py:DeviceMessageHandler.send_device_messages`.
///
/// The txnId is idempotent per `(requester_key, txn_id)` through the durable
/// `http_txn_id` cache (RESOLVED.md `sendtodevice-idempotency`): the local
/// inbox and remote outbox inserts and the cache row share one database
/// transaction, so a client retry
/// of the same txnId replays the stored `(200, {})` instead of inserting the
/// inbox/outbox rows again.
pub async fn send_to_device(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let path = request.uri().path().to_owned();
    let parsed: send_event_to_device::v3::Request = parse_request(
        request,
        "/_matrix/client/v3/sendToDevice/{eventType}/{txnId}",
    )?;

    let key = shitpost_core::types::TxnCacheKey {
        requester_key: crate::auth::txn::requester_key(
            session.user_id.as_str(),
            session.device_id.as_deref().map(|d| d.as_str()),
            session.is_guest,
            session.appservice_id.as_deref(),
        ),
        txn_id: parsed.txn_id.to_string(),
    };
    let sender = session.user_id.to_string();
    let event_type = parsed.event_type.to_string();
    let local_server_name = ctx.config.server_name.to_string();
    let region = ctx
        .cluster
        .as_ref()
        .map(|cluster| cluster.self_region().to_owned())
        .unwrap_or_default();

    // `messages` is `{user => {device => content}}`; `DeviceIdOrAllDevices` is
    // either a concrete device or the `*` wildcard Synapse expands. Building
    // the repo shape is a pure function of the request — it runs on the
    // cache-miss path only (Synapse's `_do`).
    let prepare = async move {
        let mut by_user: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, serde_json::Value>> =
            BTreeMap::new();
        for (target_user, by_device) in &parsed.messages {
            for (target_device, content) in by_device {
                let device = match target_device {
                    DeviceIdOrAllDevices::DeviceId(id) => id.clone(),
                    DeviceIdOrAllDevices::AllDevices => OwnedDeviceId::from("*"),
                };
                let value: serde_json::Value = serde_json::from_str(content.json().get())
                    .map_err(|error| ApiError::bad_json(format!("to-device content: {error}")))?;
                by_user
                    .entry(target_user.clone())
                    .or_default()
                    .insert(device, value);
            }
        }
        // Synapse resolves `*` and drops unknown/hidden devices in
        // `add_messages_from_client_to_device_inbox`; that cut wants the raw
        // content map, so widen back to the repo's shape here.
        let repo_shape: BTreeMap<
            OwnedUserId,
            BTreeMap<OwnedDeviceId, shitpost_core::types::JsonDict>,
        > = by_user
            .into_iter()
            .map(|(user, devices)| {
                let devices = devices
                    .into_iter()
                    .map(|(device, value)| {
                        let object = value.as_object().cloned().unwrap_or_default();
                        (device, object)
                    })
                    .collect();
                (user, devices)
            })
            .collect();
        Ok(repo_shape)
    };
    let (status, body) = crate::auth::txn::fetch_or_execute(
        ctx,
        &key,
        "PUT",
        &path,
        prepare,
        |db_txn, repo_shape| {
            Box::pin(async move {
                let mut local = BTreeMap::new();
                let mut remote: BTreeMap<
                    String,
                    BTreeMap<
                        OwnedUserId,
                        BTreeMap<OwnedDeviceId, shitpost_core::types::JsonDict>,
                    >,
                > = BTreeMap::new();
                for (user, devices) in repo_shape {
                    let destination = user.server_name().to_string();
                    if destination == local_server_name {
                        local.insert(user, devices);
                    } else {
                        remote.entry(destination).or_default().insert(user, devices);
                    }
                }

                if !local.is_empty() {
                    // One to-device stream id for the local batch, inside the
                    // same transaction as the HTTP idempotency cache row.
                    let stream_id = shitpost_data::repo::to_device::add_local_messages_from_client_to_device_inbox(
                        db_txn,
                        &local,
                        shitpost_data::repo::ephemeral::INSTANCE_NAME,
                    )
                    .await
                    .map_err(db)?;
                    shitpost_data::repo::devices::advance_device_federation_position(
                        db_txn,
                        stream_id,
                    )
                    .await
                    .map_err(db)?;
                }

                if !remote.is_empty() {
                    let message_id = crate::auth::login::random_token(db_txn, 32)
                        .await
                        .map_err(db)?;
                    let mut outbound = BTreeMap::new();
                    for (destination, users) in remote {
                        let messages = users
                            .into_iter()
                            .map(|(user, devices)| {
                                let devices = devices
                                    .into_iter()
                                    .map(|(device, content)| {
                                        (device.to_string(), Value::Object(content))
                                    })
                                    .collect();
                                (user.to_string(), Value::Object(devices))
                            })
                            .collect::<Map<String, Value>>();
                        let edu = json!({
                            "sender": sender,
                            "type": event_type,
                            "message_id": message_id,
                            "messages": messages,
                        });
                        outbound.insert(
                            destination,
                            edu.as_object().cloned().expect("to-device EDU is an object"),
                        );
                    }
                    let stream_id = shitpost_data::repo::devices::add_remote_messages_from_client_to_device_inbox(
                        db_txn,
                        &outbound,
                        shitpost_data::repo::ephemeral::INSTANCE_NAME,
                        shitpost_data::repo::auth::now_ms(),
                    )
                    .await
                    .map_err(db)?;
                    let id = format!("edu-direct-to-device-{stream_id}");
                    for (destination, edu) in &outbound {
                        shitpost_data::repo::federation_outbox::enqueue_edu(
                            db_txn,
                            &region,
                            destination,
                            &id,
                            "m.direct_to_device",
                            &Value::Object(edu.clone()),
                        )
                        .await
                        .map_err(db)?;
                    }
                }
                Ok((200, json!({})))
            })
        },
    )
    .await?;
    let _ = (status, body);
    respond(send_event_to_device::v3::Response::new())
}

/// `PUT /_matrix/client/v3/presence/{userId}/status` — setPresence
///
/// Synapse: `rest/client/presence.py:PresenceStatusRestServlet` +
/// `handlers/presence.py:PresenceHandler.set_state`.
pub async fn set_presence(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    // The raw body is needed for the unknown-key check and the `status_msg`
    // type/length validation; ruma would only report a generic decode error.
    let raw_body = request.body().clone();
    let parsed: SetPresenceRequest =
        parse_request(request, "/_matrix/client/v3/presence/{userId}/status")?;
    if parsed.user_id.as_str() != user_id {
        return Err(ApiError::forbidden("Cannot set presence for another user"));
    }
    let body: Value = serde_json::from_slice(&raw_body)
        .map_err(|error| ApiError::bad_json(format!("presence: {error}")))?;
    let object = body
        .as_object()
        .ok_or_else(|| ApiError::bad_json("presence: body must be an object"))?;
    for key in object.keys() {
        if !matches!(key.as_str(), "presence" | "status_msg") {
            return Err(ApiError::invalid_param(format!(
                "Unexpected presence key: {key}"
            )));
        }
    }
    // `Some(None)` clears (`null`), `Some(Some(...))` sets, and an absent key
    // keeps the stored message.
    let status_msg = match object.get("status_msg") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(message)) => {
            if message.chars().count() > MAX_STATUS_MSG_LENGTH {
                return Err(ApiError::invalid_param(format!(
                    "status_msg is longer than {MAX_STATUS_MSG_LENGTH} characters"
                )));
            }
            Some(Some(message.clone()))
        }
        Some(_) => {
            return Err(ApiError::invalid_param("status_msg must be a string"));
        }
    };
    // Presence off: the PUT is a local no-op (nothing is tracked or fanned out).
    if !ctx.config.presence.enabled {
        return respond(SetPresenceResponse::new());
    }
    presence_rate_limit(ctx, &user_id).await?;
    let state = match parsed.presence {
        PresenceState::Online => "online",
        PresenceState::Offline => "offline",
        PresenceState::Unavailable => "unavailable",
        _ => "online",
    };
    apply_presence(ctx, &user_id, state, status_msg).await?;
    // Presence is part of the /sync token, so a waiter may now have a change.
    ctx.notify.publish("presence");
    respond(SetPresenceResponse::new())
}

/// Synapse `rc_presence` (`request_ratelimiter` keyed on the requester):
/// `429 M_LIMIT_EXCEEDED` with the delay to honour.
async fn presence_rate_limit(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(
            &format!("presence:{user_id}"),
            shitpost_ephemeral::RateLimit {
                burst_count: 100,
                rate_hz: 0.1,
            },
            1,
            true,
        )
        .await
        .map_err(|error| ApiError::internal_error(format!("presence rate limit: {error}")))?;
    if !outcome.allowed {
        return Err(ApiError::limit_exceeded(
            outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
        ));
    }
    Ok(())
}

/// Write one presence transition: the durable `presence` row, the live Redis
/// TTL (status setPresence and the `/sync` `set_presence` half share this) and
/// the outbound `m.presence` EDU to the remote servers sharing a room with the
/// user.
///
/// `status_msg`: `None` keeps the stored message, `Some(None)` clears it and
/// `Some(Some(..))` sets it — Synapse's `set_state` only replaces the field
/// when it is supplied.
async fn apply_presence(
    ctx: &Ctx,
    user_id: &str,
    state: &str,
    status_msg: Option<Option<String>>,
) -> Result<()> {
    let user: OwnedUserId = user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("user_id {user_id}: {error}")))?;
    let status_msg = match status_msg {
        Some(message) => message,
        None => shitpost_data::repo::ephemeral::get_presence_for_user(&ctx.database, &user)
            .await
            .map_err(db)?
            .and_then(|current| current.status_msg),
    };
    let now = shitpost_data::repo::auth::now_ms();
    let update = shitpost_core::types::UserPresenceState {
        user_id: user_id.to_owned(),
        state: state.to_owned(),
        last_active_ts: now,
        last_user_sync_ts: now,
        status_msg: status_msg.clone(),
        currently_active: state == "online",
    };
    let (_, token) = shitpost_data::repo::ephemeral::update_presence(
        &ctx.database,
        std::slice::from_ref(&update),
    )
    .await
    .map_err(db)?;
    crate::appservice::ephemeral::notify_presence(
        ctx,
        std::slice::from_ref(&user_id.to_owned()),
        token,
    )
    .await;
    // The live TTL is Redis-only; without Redis the durable row above is the
    // whole effect (same as the other Temp-backed limits).
    if ctx.temp.is_available() {
        ctx.temp
            .set_presence_live(
                user_id,
                shitpost_ephemeral::PresenceLive {
                    last_active_ts: now as u64,
                    currently_active: state == "online",
                },
                Duration::from_secs(30 * 60),
            )
            .await
            .map_err(|error| ApiError::internal_error(format!("presence: {error}")))?;
    }
    if ctx.config.presence.enabled {
        send_presence_edu(ctx, user_id, state, status_msg.as_deref(), token).await;
    }
    Ok(())
}

/// Synapse `PresenceHandler.bump_presence_active_time`: mark the user
/// currently active with a fresh `last_active_ts`, preserving the stored
/// state (defaulting to `online` when they have no presence row). Used by
/// receipts, which count as activity.
async fn bump_presence_activity(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !ctx.config.presence.enabled {
        return Ok(());
    }
    let user: OwnedUserId = user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("user_id {user_id}: {error}")))?;
    let now = shitpost_data::repo::auth::now_ms();
    let current = shitpost_data::repo::ephemeral::get_presence_for_user(&ctx.database, &user)
        .await
        .map_err(db)?;
    let state = current
        .as_ref()
        .map(|presence| presence.state.clone())
        .unwrap_or_else(|| "online".to_owned());
    let update = shitpost_core::types::UserPresenceState {
        user_id: user_id.to_owned(),
        state,
        last_active_ts: now,
        last_user_sync_ts: now,
        status_msg: current.and_then(|presence| presence.status_msg),
        currently_active: true,
    };
    let (_, token) = shitpost_data::repo::ephemeral::update_presence(
        &ctx.database,
        std::slice::from_ref(&update),
    )
    .await
    .map_err(db)?;
    crate::appservice::ephemeral::notify_presence(
        ctx,
        std::slice::from_ref(&user_id.to_owned()),
        token,
    )
    .await;
    Ok(())
}

/// Outbound `m.presence` EDU to every remote server sharing a room with the
/// user (Synapse `PresenceHandler._push_to_remotes`). No destination means no
/// row.
async fn send_presence_edu(
    ctx: &Ctx,
    user_id: &str,
    state: &str,
    status_msg: Option<&str>,
    token: i64,
) {
    let destinations = match shitpost_data::repo::federation_outbox::remote_destinations_for_user(
        &ctx.database,
        user_id,
        ctx.config.server_name.as_str(),
    )
    .await
    {
        Ok(destinations) => destinations,
        Err(error) => {
            tracing::debug!(%error, "presence EDU destinations");
            return;
        }
    };
    if destinations.is_empty() {
        return;
    }
    let mut entry = json!({
        "user_id": user_id,
        "presence": state,
        "last_active_ago": 0,
        "currently_active": state == "online",
    });
    if let Some(status_msg) = status_msg {
        entry["status_msg"] = json!(status_msg);
    }
    let content = json!({ "push": [entry] });
    let id = format!("edu-presence-{user_id}-{token}");
    let region = ctx
        .cluster
        .as_ref()
        .map(|cluster| cluster.self_region().to_owned())
        .unwrap_or_default();
    for destination in destinations {
        let result = shitpost_data::repo::federation_outbox::enqueue_edu(
            &ctx.database,
            &region,
            &destination,
            &id,
            "m.presence",
            &content,
        )
        .await;
        if let Err(error) = result {
            tracing::debug!(%error, %destination, "presence EDU enqueue");
        }
    }
}

/// The live liveness record for `user_id`, when presence is enabled and the
/// temporary store still holds one. A missing record means the TTL lapsed:
/// the user is no longer active and only the durable timestamp remains.
async fn live_presence(ctx: &Ctx, user_id: &str) -> Option<shitpost_ephemeral::PresenceLive> {
    if !ctx.config.presence.enabled || !ctx.temp.is_available() {
        return None;
    }
    match ctx.temp.presence_live(user_id).await {
        Ok(live) => live,
        Err(error) => {
            tracing::debug!(%error, "presence live");
            None
        }
    }
}

/// Synapse `format_user_presence_state`'s `(last_active_ago, currently_active)`
/// half, decayed from the live TTL: an active bit only survives while the live
/// record does, and its timestamp is the freshest one.
async fn liveness(
    ctx: &Ctx,
    user_id: &str,
    state: &shitpost_core::types::UserPresenceState,
) -> (i64, bool) {
    // No temporary store: the durable fields are the only liveness source.
    if !ctx.temp.is_available() {
        return (
            state.last_active_ts,
            state.state == "online" && state.currently_active,
        );
    }
    match live_presence(ctx, user_id).await {
        Some(live) => (
            live.last_active_ts as i64,
            state.state == "online" && live.currently_active,
        ),
        None => (state.last_active_ts, false),
    }
}

/// `GET /_matrix/client/v3/presence/{userId}/status` — getPresence
///
/// Synapse: `rest/client/presence.py:PresenceStatusRestServlet` (GET half).
pub async fn get_presence(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    let parsed: GetPresenceRequest =
        parse_request(request, "/_matrix/client/v3/presence/{userId}/status")?;
    if parsed.user_id.as_str() != user_id
        && !shitpost_data::repo::rooms::do_users_share_a_room(
            &ctx.database,
            &user_id,
            parsed.user_id.as_str(),
        )
        .await
        .map_err(db)?
    {
        return Err(ApiError::forbidden("Presence is not visible to this user"));
    }
    let mut response = GetPresenceResponse::new(PresenceState::Offline);
    response.currently_active = Some(false);
    response.last_active_ago = Some(Duration::ZERO);
    // Presence off: every user reads back offline, with no liveness or message.
    if !ctx.config.presence.enabled {
        return respond(response);
    }
    // A user with no stored presence is not a 404: Synapse serves the default
    // (offline) state, and the requester's own row may simply never have been
    // written.
    let Some(state) =
        shitpost_data::repo::ephemeral::get_presence_for_user(&ctx.database, &parsed.user_id)
            .await
            .map_err(db)?
    else {
        return respond(response);
    };
    response.presence = match state.state.as_str() {
        "online" => PresenceState::Online,
        "unavailable" => PresenceState::Unavailable,
        _ => PresenceState::Offline,
    };
    let (last_active_ts, currently_active) = liveness(ctx, parsed.user_id.as_str(), &state).await;
    response.currently_active = Some(currently_active);
    response.last_active_ago = Some(Duration::from_millis(
        (shitpost_data::repo::auth::now_ms() - last_active_ts).max(0) as u64,
    ));
    response.status_msg = state.status_msg;
    respond(response)
}

/// `GET /_matrix/client/v3/notifications` — getNotifications
///
/// Synapse: `rest/client/notifications.py:NotificationsRestServlet` +
/// `handlers/push/notifications.py:PusherPool` read side.
pub async fn get_notifications(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    let parsed: get_notifications::v3::Request =
        parse_request(request, "/_matrix/client/v3/notifications")?;
    let only = parsed.only.as_deref();
    let limit = parsed.limit.map_or(50, u64::from).min(500);
    let before = match parsed.from.as_deref() {
        Some(before) => Some(before.parse::<i64>().map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                ErrorKind::Unknown,
                "Query parameter \"from\" contains unrecognised token",
            )
        })?),
        None => None,
    };
    let rows = crate::push::fanin::for_user(
        ctx,
        &user_id,
        before,
        limit as i64,
        only == Some("highlight"),
        0,
    )
    .await?;

    // Synapse `get_notifications`: the per-room latest `m.read` /
    // `m.read.private` receipt decides the `read` flag. An event at or below
    // the receipt's stream ordering is read.
    let receipts = shitpost_data::repo::ephemeral::get_receipts_for_user_with_orderings(
        &ctx.database,
        session.user_id.as_ref(),
        &["m.read", "m.read.private"],
    )
    .await
    .map_err(db)?;
    let mut notifications = Vec::with_capacity(rows.len());
    // Synapse `rest/client/notifications.py:131`: `next_token` is the
    // `stream_ordering` of the last push action on the page, so the client can
    // ask for the next page with `from=`.
    let mut next_token: Option<String> = None;
    for row in rows {
        next_token = Some(row.action.stream_ordering.to_string());
        let mut sync_json = row.event;
        if let Some(object) = sync_json.as_object_mut() {
            object.remove("room_id");
        }
        let event: Raw<ruma::events::AnySyncTimelineEvent> = raw_of(&sync_json)?;
        let read = receipts.get(&row.action.room_id).is_some_and(|receipt| {
            (receipt.topological_ordering, receipt.stream_ordering)
                >= (row.action.topological_ordering, row.action.stream_ordering)
        });
        let profile_tag = row.action.profile_tag.clone();
        let mut notification = get_notifications::v3::Notification::new(
            row.action
                .actions
                .into_iter()
                .map(|action| serde_json::from_value(action).unwrap_or(ruma::push::Action::Notify))
                .collect(),
            event,
            read,
            row.action
                .room_id
                .parse()
                .map_err(|error| ApiError::internal_error(format!("room_id: {error}")))?,
            ruma::MilliSecondsSinceUnixEpoch::from_system_time(
                std::time::UNIX_EPOCH
                    + std::time::Duration::from_millis(
                        row.action.received_ts.unwrap_or(0).max(0) as u64
                    ),
            )
            .unwrap_or_else(|| {
                ruma::MilliSecondsSinceUnixEpoch::from_system_time(std::time::UNIX_EPOCH).unwrap()
            }),
        );
        notification.profile_tag = profile_tag;
        notifications.push(notification);
    }
    let mut response = get_notifications::v3::Response::new(notifications);
    response.next_token = next_token;
    respond(response)
}

/// `POST /_matrix/client/v3/user/{userId}/filter` — defineFilter
///
/// Synapse: `rest/client/filter.py:FilterCreateServlet` +
/// `handlers/filtering.py:Filtering.add_user_filter`.
pub async fn define_filter(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    // The request body IS the filter object (ruma `#[ruma_api(body)]`, spec
    // filter.yaml). Synapse stores `parse_json_object_from_request` verbatim
    // (rest/client/filter.py:103-105), so the MSC2326 labels ruma's
    // `FilterDefinition` drops are kept; a re-serialization of `parsed.filter`
    // would lose them at write time.
    let raw_body = request.body().clone();
    let parsed: CreateFilterRequest =
        parse_request(request, "/_matrix/client/v3/user/{userId}/filter")?;
    if parsed.user_id.as_str() != user_id {
        return Err(ApiError::forbidden(
            "Cannot define a filter for another user",
        ));
    }
    let _ = &parsed.filter; // ruma's decode is the validity check
    let mut filter_json: Value = serde_json::from_slice(&raw_body)
        .map_err(|error| ApiError::invalid_param(format!("filter: {error}")))?;
    // Synapse `check_valid_filter` (api/filtering.py:175-186) over the MSC2326
    // labels entries ruma's decode drops.
    filter::validate_sections_labels(&filter_json)?;
    // Synapse `filter_timeline_limit`: clamp the stored `room.timeline.limit`
    // (the read path clamps again, so an old row stays bounded too).
    if let Some(limit) = filter_json
        .pointer_mut("/room/timeline/limit")
        .and_then(|limit| limit.as_u64())
    {
        *filter_json
            .pointer_mut("/room/timeline/limit")
            .expect("just located") = json!(limit.min(ctx.config.filter_timeline_limit as u64));
    }
    let filter_id =
        shitpost_data::repo::account_data::add_user_filter(&ctx.database, &user_id, &filter_json)
            .await
            .map_err(db)?;
    respond(CreateFilterResponse::new(filter_id.to_string()))
}

/// `GET /_matrix/client/v3/user/{userId}/filter/{filterId}` — getFilter
///
/// Synapse: `rest/client/filter.py:FilterGetServlet` +
/// `handlers/filtering.py:Filtering.get_user_filter`.
pub async fn get_filter(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    let user_id = session.user_id.to_string();
    let parsed: GetFilterRequest = parse_request(
        request,
        "/_matrix/client/v3/user/{userId}/filter/{filterId}",
    )?;
    if parsed.user_id.as_str() != user_id {
        return Err(ApiError::forbidden("Cannot read a filter for another user"));
    }
    let filter_id: i64 = parsed
        .filter_id
        .parse()
        .map_err(|_| ApiError::not_found("No such filter"))?;
    let stored =
        shitpost_data::repo::account_data::get_user_filter(&ctx.database, &user_id, filter_id)
            .await
            .map_err(db)?
            .ok_or_else(|| ApiError::not_found("No such filter"))?;
    // Synapse returns `filter_collection.get_filter_json()` verbatim
    // (rest/client/filter.py:73): the stored JSON keeps the MSC2326 labels a
    // `FilterDefinition` round-trip would drop, so echo the raw body.
    old_sync::json_response(&stored)
}

type CreateFilterResponse = ruma::api::client::filter::create_filter::v3::Response;

/// The repo stores algorithm names as plain strings; ruma's enum has no
/// `FromStr`, so the two names the schema uses are matched explicitly.
fn one_time_key_algorithm(name: &str) -> Option<ruma::OneTimeKeyAlgorithm> {
    match name {
        "signed_curve25519" => Some(ruma::OneTimeKeyAlgorithm::SignedCurve25519),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// the deprecated v1 operations, delegated to [`old_sync`]
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v3/events` — getEvents
///
/// Synapse: `rest/client/events.py:EventStreamRestServlet` +
/// `handlers/events.py:EventStreamHandler.get_stream`.
pub async fn get_events(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    old_sync::get_events(ctx, request).await
}

/// `GET /_matrix/client/v3/events` — peekEvents (merged with getEvents).
pub async fn peek_events(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    old_sync::peek_events(ctx, request).await
}

/// `GET /_matrix/client/v3/events/{eventId}` — getOneEvent
pub async fn get_one_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    old_sync::get_one_event(ctx, request).await
}

/// `GET /_matrix/client/v3/initialSync` — initialSync
pub async fn initial_sync(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    old_sync::initial_sync(ctx, request).await
}

#[cfg(test)]
mod tests {
    //! Handler-level tests against SQLite in-memory: the same cut the
    //! `room_events` tests use. Typing/presence liveness lives in Redis and is
    //! exercised through the pure decision helpers in `shitpost-ephemeral`
    //! (see `typing.rs`); a `Temp` that is not configured is skipped by the
    //! handlers, which is what these tests rely on.

    use super::*;
    use ruma::api::client::filter::FilterDefinition;
    use shitpost_data::sea_orm::{
        ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait,
    };

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/1800_sticky.sql"),
            include_str!("../../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../../shitpost-data/src/migrations/1100_keys.sql"),
            include_str!("../../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../../shitpost-data/src/migrations/0800_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/0900_account_data.sql"),
            include_str!("../../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../../shitpost-data/src/migrations/1010_device_federation.sql"),
            include_str!("../../../shitpost-data/src/migrations/2200_federation_outbox.sql"),
            include_str!("../../../shitpost-data/src/migrations/1200_media.sql"),
            include_str!("../../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../../shitpost-data/src/migrations/3350_profile_updates.sql"),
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
        // The seeds write `events.stream_ordering` directly; the events
        // sequence has to know about them or `current_stream_token` reads 0
        // and every `to` bound clips the page to nothing.
        db.execute_unprepared(
            "INSERT INTO stream_sequences (stream_name, last_id)              VALUES ('events_stream_seq', 1000)",
        )
        .await
        .expect("events sequence");
        db
    }

    async fn test_ctx(db: DatabaseConnection) -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: shitpost_core::config::MediaConfig {
                max_upload_size: 50 * 1024 * 1024,
                ..Default::default()
            },
            registration: shitpost_core::config::RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(shitpost_core::config::TurnConfig::default()),
            threepid: shitpost_core::config::ThreepidConfig::default(),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: std::time::Duration::from_secs(2 * 60),
                presence_timeout: std::time::Duration::from_secs(60),
            },
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: shitpost_core::config::IdpConfig::default(),

            ..Default::default()
        };
        Ctx::new(config, db).await.unwrap()
    }

    async fn seed_user(db: &DatabaseConnection, user_id: &str, token: &str, device: &str) {
        shitpost_data::repo::accounts::register_user(
            db, user_id, None, false, false, None, None, false,
        )
        .await
        .expect("register");
        shitpost_data::repo::auth::add_access_token_to_user(
            db,
            user_id,
            token,
            Some(device),
            None,
            None,
            None,
        )
        .await
        .expect("token");
        let user: OwnedUserId = user_id.parse().unwrap();
        let device: ruma::OwnedDeviceId = device.into();
        shitpost_data::repo::devices::store_device(db, &user, &device, Some("test"))
            .await
            .expect("device");
    }

    async fn seed_room(db: &DatabaseConnection, room_id: &str, creator: &str) {
        shitpost_data::repo::rooms::store_room(db, room_id, creator, false, "10")
            .await
            .expect("room");
    }

    async fn seed_membership(
        db: &DatabaseConnection,
        room_id: &str,
        user_id: &str,
        event_id: &str,
        membership: &str,
        stream: i64,
    ) {
        let txn = db.begin().await.unwrap();
        shitpost_data::repo::rooms::upsert_local_current_membership(
            &txn,
            room_id,
            user_id,
            event_id,
            membership,
            Some(stream),
        )
        .await
        .expect("membership");
        txn.commit().await.unwrap();
    }

    fn request(
        method: http::Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> HttpRequest<Bytes> {
        let mut builder = http::Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(body) = body {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
            builder.body(Bytes::from(body.to_string())).unwrap()
        } else {
            builder.body(Bytes::new()).unwrap()
        }
    }

    async fn body_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// A `device_inbox` row count — the durable effect `sendToDevice` must not
    /// duplicate on a txnId replay.
    async fn inbox_row_count(db: &DatabaseConnection) -> i64 {
        let rows = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) FROM device_inbox".to_owned(),
            ))
            .await
            .unwrap();
        rows[0].try_get_by_index::<i64>(0).unwrap()
    }

    /// Synapse `sendtodevice.py`: the same `(user, device, txnId)` must insert
    /// the inbox rows once and replay the cached `(200, {})` afterwards
    /// (RESOLVED.md `sendtodevice-idempotency`).
    #[tokio::test]
    async fn send_to_device_replays_a_txn_id_without_reinserting() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;

        let body = json!({
            "messages": {
                "@bob:example.org": {
                    "BOBDEV": { "type": "m.secret.send", "session_id": "s1", "secret": "x" }
                }
            }
        });
        let first = send_to_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/sendToDevice/m.room.encrypted/txn1",
                Some("alice-token"),
                Some(body.clone()),
            ),
        )
        .await
        .expect("first send");
        assert_eq!(first.status(), http::StatusCode::OK);
        assert_eq!(inbox_row_count(&db).await, 1);

        // A client retry of the same txnId: the cached response is replayed and
        // the inbox is NOT written again.
        let second = send_to_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/sendToDevice/m.room.encrypted/txn1",
                Some("alice-token"),
                Some(body.clone()),
            ),
        )
        .await
        .expect("replay");
        assert_eq!(second.status(), http::StatusCode::OK);
        assert_eq!(
            inbox_row_count(&db).await,
            1,
            "a replayed txnId must not insert device_inbox rows again"
        );

        // A different txnId is a new message.
        let third = send_to_device(
            &ctx,
            request(
                http::Method::PUT,
                "/_matrix/client/v3/sendToDevice/m.room.encrypted/txn2",
                Some("alice-token"),
                Some(body),
            ),
        )
        .await
        .expect("second txn");
        assert_eq!(third.status(), http::StatusCode::OK);
        assert_eq!(inbox_row_count(&db).await, 2);
    }

    #[tokio::test]
    async fn send_to_device_queues_remote_users_in_both_durable_outboxes() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let body = json!({
            "messages": {
                "@bob:remote.example": {
                    "BOBDEV": { "session_id": "s1", "ciphertext": "x" }
                }
            }
        });
        let make_request = || {
            request(
                http::Method::PUT,
                "/_matrix/client/v3/sendToDevice/m.room.encrypted/remote-txn",
                Some("alice-token"),
                Some(body.clone()),
            )
        };

        send_to_device(&ctx, make_request()).await.unwrap();
        // The HTTP transaction replay must not allocate another outbox row.
        send_to_device(&ctx, make_request()).await.unwrap();
        assert_eq!(inbox_row_count(&db).await, 0);

        let row = db
            .query_one_raw(shitpost_data::repo::sql_stmt(
                db.get_database_backend(),
                "SELECT stream_id, messages_json FROM device_federation_outbox \
                 WHERE destination = 'remote.example'",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        let stream_id = row.try_get_by_index::<i64>(0).unwrap();
        let edu: Value = serde_json::from_str(&row.try_get_by_index::<String>(1).unwrap()).unwrap();
        assert_eq!(edu["sender"], "@alice:example.org");
        assert_eq!(edu["type"], "m.room.encrypted");
        assert_eq!(edu["message_id"].as_str().unwrap().len(), 32);
        assert_eq!(
            edu["messages"]["@bob:remote.example"]["BOBDEV"],
            json!({"session_id": "s1", "ciphertext": "x"})
        );
        assert_eq!(
            shitpost_data::repo::devices::get_device_federation_position(&db)
                .await
                .unwrap(),
            stream_id
        );

        let row = db
            .query_one_raw(shitpost_data::repo::sql_stmt(
                db.get_database_backend(),
                "SELECT edu_type, payload_json, COUNT(*) FROM federation_outbox \
                 WHERE destination = 'remote.example'",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.try_get_by_index::<String>(0).unwrap(),
            "m.direct_to_device"
        );
        let queued: Value =
            serde_json::from_str(&row.try_get_by_index::<String>(1).unwrap()).unwrap();
        assert_eq!(queued, edu);
        assert_eq!(row.try_get_by_index::<i64>(2).unwrap(), 1);
    }

    /// Synapse `rest/client/notifications.py:131`: `next_token` is the
    /// `stream_ordering` of the last push action on the page.
    #[tokio::test]
    async fn get_notifications_carries_a_next_token() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        for (n, stream) in [(1, 10), (2, 11), (3, 12)] {
            let event_id = format!("$m{n}");
            db.execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
                 origin_server_ts, sender, stream_ordering, state_key) \
                 VALUES ({n}, '{event_id}', 'm.room.message', '!room:example.org', 0, {n}, 1000, \
                 '@alice:example.org', {stream}, NULL)"
            ))
            .await
            .unwrap();
            let json_text = json!({
                "event_id": event_id,
                "room_id": "!room:example.org",
                "sender": "@alice:example.org",
                "type": "m.room.message",
                "origin_server_ts": 1000,
                "content": { "msgtype": "m.text", "body": format!("m{n}") },
            })
            .to_string()
            .replace('\'', "''");
            db.execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
                 VALUES ('{event_id}', '!room:example.org', '{{}}', '{json_text}')"
            ))
            .await
            .unwrap();
            db.execute_unprepared(&format!(
                "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
                 stream_ordering, topological_ordering, notif, highlight, unread, thread_id, profile_tag) \
                 VALUES ('!room:example.org', '{event_id}', '@alice:example.org', \
                 '[\"notify\"]', {stream}, {n}, 1, 0, 1, 'main', 'tag{n}')"
            ))
            .await
            .unwrap();
        }

        // A public read receipt at $m2 (stream 11): $m2 and the older $m1
        // are read, $m3 is not.
        db.execute_unprepared(
            "INSERT INTO receipts_linearized (stream_id, room_id, receipt_type, user_id, \
             event_id, event_stream_ordering, thread_id, data, instance_name) \
             VALUES (1, '!room:example.org', 'm.read', '@alice:example.org', '$m2', 11, \
             '', '{}', 'master')",
        )
        .await
        .unwrap();

        let response = get_notifications(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/notifications",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("notifications");
        let body = body_json(response).await;
        let notifications = body["notifications"].as_array().unwrap();
        assert_eq!(notifications.len(), 3);
        // Rows come back newest-first; Synapse's next_token is the last row's
        // stream_ordering (the oldest on the page), so `from=` pages forward.
        assert_eq!(body["next_token"], json!("10"));
        let read: Vec<bool> = notifications
            .iter()
            .map(|notification| notification["read"].as_bool().unwrap())
            .collect();
        assert_eq!(read, vec![false, true, true]);
        let tags: Vec<&str> = notifications
            .iter()
            .map(|notification| notification["profile_tag"].as_str().unwrap())
            .collect();
        assert_eq!(tags, vec!["tag3", "tag2", "tag1"]);
    }

    #[tokio::test]
    async fn get_notifications_rejects_a_non_numeric_from_token() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let error = get_notifications(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/notifications?from=nope",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN");
    }

    /// Synapse `_generate_room_entry`: `highlight_count` is part of
    /// `unread_notifications`, and the per-thread map rides along when the
    /// filter asks for it (MSC3773).
    #[tokio::test]
    async fn joined_room_carries_highlight_and_thread_counts() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // One highlight in the main timeline, one notification in a thread.
        db.execute_unprepared(
            "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
             stream_ordering, topological_ordering, notif, highlight, unread, thread_id) \
             VALUES ('!room:example.org', '$hl', '@alice:example.org', '[\"notify\",\"highlight\"]', \
             5, 5, 1, 1, 1, 'main')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
             stream_ordering, topological_ordering, notif, highlight, unread, thread_id) \
             VALUES ('!room:example.org', '$th', '@alice:example.org', '[\"notify\"]', \
             6, 6, 1, 0, 1, '$root')",
        )
        .await
        .unwrap();

        let now = current_stream_token(&ctx).await.unwrap();
        let (entry, _) = generate_joined_room(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            false,
            false,
            false,
        )
        .await
        .expect("joined room");
        assert_eq!(
            entry.unread_notifications.highlight_count,
            Some(ruma::UInt::from(1u32)),
            "highlight_count must be emitted"
        );
        // Synapse handlers/sync.py:2969-2975 (ELSE branch): with the MSC3773
        // flag OFF, every thread's counts are summed into the main block —
        // 1 main-timeline notify + 1 thread notify = 2.
        assert_eq!(
            entry.unread_notifications.notification_count,
            Some(ruma::UInt::from(2u32))
        );
        // No `unread_thread_notifications` unless the filter asks.
        assert!(entry.unread_thread_notifications.is_empty());

        // With the filter flag on, the per-thread map is emitted under the
        // stable key.
        let mut definition = FilterDefinition::default();
        definition.room.timeline.unread_thread_notifications = true;
        let (entry, _) = generate_joined_room(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(definition),
            None,
            &now,
            false,
            false,
            false,
            false,
        )
        .await
        .expect("joined room");
        assert_eq!(entry.unread_thread_notifications.len(), 1);
        let thread = entry
            .unread_thread_notifications
            .get(&ruma::OwnedEventId::try_from("$root").unwrap())
            .expect("per-thread counts for $root");
        assert_eq!(thread.notification_count, Some(ruma::UInt::from(1u32)));
        // Synapse handlers/sync.py:2958-2967 (IF branch): with the flag ON the
        // main block is the main timeline alone (1), not the sum (2).
        assert_eq!(
            entry.unread_notifications.notification_count,
            Some(ruma::UInt::from(1u32))
        );
        assert_eq!(
            entry.unread_notifications.highlight_count,
            Some(ruma::UInt::from(1u32))
        );
    }

    /// MSC3773 response spelling: a client that asked through the unstable
    /// filter field gets the per-thread map under BOTH keys; a stable-filter
    /// client gets only the stable one.
    #[tokio::test]
    async fn unread_thread_notifications_emit_both_spellings_for_unstable_filters() {
        const STABLE: &str = "%7B%22room%22%3A%7B%22timeline%22%3A%7B%22unread_thread_notifications%22%3Atrue%7D%7D%7D";
        const UNSTABLE: &str = "%7B%22room%22%3A%7B%22timeline%22%3A%7B%22org.matrix.msc3773.unread_thread_notifications%22%3Atrue%7D%7D%7D";
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES (2, '$msg', 'm.room.message', '!room:example.org', 0, 2, 1000, \
             '@alice:example.org', 2, NULL)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('$msg', '!room:example.org', '{}', \
             '{\"event_id\":\"$msg\",\"room_id\":\"!room:example.org\",\"sender\":\"@alice:example.org\",\"type\":\"m.room.message\",\"origin_server_ts\":1000,\"content\":{\"msgtype\":\"m.text\",\"body\":\"hi\"}}')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
             stream_ordering, topological_ordering, notif, highlight, unread, thread_id) \
             VALUES ('!room:example.org', '$msg', '@alice:example.org', '[\"notify\"]', \
             2, 2, 0, 0, 1, '$root')",
        )
        .await
        .unwrap();

        let sync_with = |filter: &'static str| {
            let ctx = &ctx;
            async move {
                let response = sync(
                    ctx,
                    request(
                        http::Method::GET,
                        &format!("/_matrix/client/v3/sync?timeout=0&filter={filter}"),
                        Some("alice-token"),
                        None,
                    ),
                )
                .await
                .expect("sync");
                body_json(response).await
            }
        };

        let stable = sync_with(STABLE).await;
        let entry = &stable["rooms"]["join"]["!room:example.org"];
        assert!(
            entry.get("unread_thread_notifications").is_some(),
            "the stable spelling is always used: {entry}"
        );
        assert!(
            entry
                .get("org.matrix.msc3773.unread_thread_notifications")
                .is_none(),
            "the unstable twin is only for unstable filters: {entry}"
        );

        let unstable = sync_with(UNSTABLE).await;
        let entry = &unstable["rooms"]["join"]["!room:example.org"];
        assert_eq!(
            entry["unread_thread_notifications"],
            entry["org.matrix.msc3773.unread_thread_notifications"],
            "an unstable filter gets both spellings with the same map: {entry}"
        );
    }

    /// MSC2654: the room-level `org.matrix.msc2654.unread_count` is emitted
    /// exactly while the switch is on (0 included), never otherwise.
    #[tokio::test]
    async fn msc2654_unread_count_follows_the_switch() {
        let db = test_db().await;
        let mut ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        seed_event_row(
            &db,
            "$msg",
            "m.room.message",
            None,
            2,
            json!({"msgtype": "m.text", "body": "hi"}),
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
             stream_ordering, topological_ordering, notif, highlight, unread, thread_id) \
             VALUES ('!room:example.org', '$msg', '@alice:example.org', '[\"notify\"]', \
             2, 2, 1, 0, 1, '$root')",
        )
        .await
        .unwrap();
        let uri = "/_matrix/client/v3/sync?timeout=0";

        async fn sync_body(ctx: &Ctx, uri: &str) -> Value {
            let response = sync(
                ctx,
                request(http::Method::GET, uri, Some("alice-token"), None),
            )
            .await
            .expect("sync");
            body_json(response).await
        }

        ctx.config.msc2654_enabled = false;
        let body = sync_body(&ctx, uri).await;
        let entry = &body["rooms"]["join"]["!room:example.org"];
        assert!(
            entry.get("org.matrix.msc2654.unread_count").is_none(),
            "the key is omitted while the switch is off: {entry}"
        );
        // The stable counts are always there, switch or not.
        assert_eq!(
            entry["unread_notifications"]["notification_count"],
            json!(1)
        );

        ctx.config.msc2654_enabled = true;
        let body = sync_body(&ctx, uri).await;
        let entry = &body["rooms"]["join"]["!room:example.org"];
        assert_eq!(
            entry["org.matrix.msc2654.unread_count"],
            json!(1),
            "the room-level unread count is the summed count: {entry}"
        );
    }

    /// With `msc3773_enabled=false` the unstable twin is not emitted even when
    /// the client used the unstable filter spelling; the stable map still is.
    #[tokio::test]
    async fn unread_thread_notifications_twin_follows_the_switch() {
        const UNSTABLE: &str = "%7B%22room%22%3A%7B%22timeline%22%3A%7B%22org.matrix.msc3773.unread_thread_notifications%22%3Atrue%7D%7D%7D";
        let db = test_db().await;
        let mut ctx = test_ctx(db.clone()).await;
        ctx.config.msc3773_enabled = false;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        seed_event_row(
            &db,
            "$msg",
            "m.room.message",
            None,
            2,
            json!({"msgtype": "m.text", "body": "hi"}),
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
             stream_ordering, topological_ordering, notif, highlight, unread, thread_id) \
             VALUES ('!room:example.org', '$msg', '@alice:example.org', '[\"notify\"]', \
             2, 2, 0, 0, 1, '$root')",
        )
        .await
        .unwrap();

        let response = sync(
            &ctx,
            request(
                http::Method::GET,
                &format!("/_matrix/client/v3/sync?timeout=0&filter={UNSTABLE}"),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("sync");
        let body = body_json(response).await;
        let entry = &body["rooms"]["join"]["!room:example.org"];
        assert!(
            entry.get("unread_thread_notifications").is_some(),
            "the stable map is still emitted: {entry}"
        );
        assert!(
            entry
                .get("org.matrix.msc3773.unread_thread_notifications")
                .is_none(),
            "no unstable twin while the switch is off: {entry}"
        );
    }

    /// `full_state=true` must answer at once, ignoring the long-poll timeout:
    /// the snapshot is non-empty even with a `since` at the current frontier.
    #[tokio::test]
    async fn full_state_sync_ignores_the_timeout() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // `set_presence=offline` keeps presence from moving the frontier, so
        // only the wait under test can hold the response back.
        let initial = sync(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/sync?timeout=0&set_presence=offline",
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("initial sync");
        let since = body_json(initial).await["next_batch"]
            .as_str()
            .unwrap()
            .to_owned();

        let started = std::time::Instant::now();
        let response = sync(
            &ctx,
            request(
                http::Method::GET,
                &format!(
                    "/_matrix/client/v3/sync?timeout=60000&full_state=true&since={since}\
                     &set_presence=offline"
                ),
                Some("alice-token"),
                None,
            ),
        )
        .await
        .expect("full state sync");
        let elapsed = started.elapsed();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(
            elapsed < Duration::from_secs(2),
            "full_state answered after {elapsed:?} of a 60s timeout"
        );
        let body = body_json(response).await;
        assert!(
            body["rooms"]["join"]["!room:example.org"].is_object(),
            "the full state ships the joined room: {body}"
        );
    }

    /// Synapse `compute_state_delta` (handlers/sync.py:1039-1378): with
    /// `use_state_after` the delta window runs to the end of the batch, so
    /// state changes made by the returned timeline events land in
    /// `state_after`.
    #[tokio::test]
    async fn use_state_after_extends_the_delta_to_the_batch_end() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // A state change at stream 20 — past a timeline window that stops at 10.
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES (1, '$name', 'm.room.name', '!room:example.org', 0, 1, 1000, \
             '@alice:example.org', 20, '')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('$name', '!room:example.org', '{}', \
             '{\"event_id\":\"$name\",\"room_id\":\"!room:example.org\",\"sender\":\"@alice:example.org\",\"type\":\"m.room.name\",\"state_key\":\"\",\"origin_server_ts\":1000,\"content\":{\"name\":\"hi\"}}')",
        )
        .await
        .unwrap();
        // The state-delta row the window reads (Synapse `current_state_delta_stream`).
        db.execute_unprepared(
            "INSERT INTO current_state_delta_stream (stream_id, room_id, type, state_key, \
             event_id, prev_event_id, instance_name) \
             VALUES (20, '!room:example.org', 'm.room.name', '', '$name', NULL, 'master')",
        )
        .await
        .unwrap();

        let timeline_start = RoomStreamToken::live(10);
        let batch_end = RoomStreamToken::live(30);
        let before = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &[],
            false,
            &timeline_start,
            &batch_end,
            false,
            false,
        )
        .await
        .expect("delta");
        // `use_state_after == false` covers (since, timeline_start] — the name
        // change at stream 20 is past it, so a full-state read still shows the
        // *current* state... which does include it. What must differ is the
        // delta window: with `since` at stream 5, `state_after` must include
        // `$name` while the plain `state` must not.
        let since = StreamToken {
            room_key: RoomStreamToken::live(5),
            ..Default::default()
        };
        let plain = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &[],
            false,
            &timeline_start,
            &batch_end,
            false,
            false,
        )
        .await
        .expect("plain delta");
        let after = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &[],
            false,
            &timeline_start,
            &batch_end,
            false,
            true,
        )
        .await
        .expect("state_after delta");
        let names = |state: &State| -> usize {
            match state {
                State::Before(events) | State::After(events) => events.events.len(),
                _ => 0,
            }
        };
        assert_eq!(
            names(&plain),
            0,
            "the plain state window stops at the timeline start"
        );
        assert_eq!(
            names(&after),
            1,
            "state_after covers the whole batch, including the timeline's own state changes"
        );
        assert!(matches!(after, State::After(_)));
        let _ = before;
    }

    /// A state group is the state BEFORE its event. `state_after` must overlay
    /// the unrejected state event at the batch end rather than returning only
    /// the group's pre-event ids.
    #[tokio::test]
    async fn full_state_after_includes_the_state_event_at_batch_end() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_event_row(
            &db,
            "$name",
            "m.room.name",
            Some(""),
            10,
            json!({"name": "at batch end"}),
        )
        .await;
        // The snapshot deliberately has no name: only the state-AFTER read
        // overlays `$name` onto its pre-event state group.
        seed_state_group(&db, "$name", state_of(&[])).await;

        let state = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &[],
            false,
            &RoomStreamToken::live(10),
            &RoomStreamToken::live(10),
            true,
            true,
        )
        .await
        .expect("state_after");
        assert!(matches!(state, State::After(_)));
        assert_eq!(state_ids(&state), vec!["$name".to_owned()]);
    }

    /// Synapse `_compute_state_delta_for_full_sync` (sync.py:1303-1331) takes
    /// state at `end_token`, rolling current state back when rows landed after
    /// the token. A full `use_state_after` sync must therefore ignore a state
    /// event past the batch end.
    #[tokio::test]
    async fn full_state_after_stops_at_the_batch_end() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_event_row(
            &db,
            "$join",
            "m.room.member",
            Some("@alice:example.org"),
            1,
            json!({"membership": "join"}),
        )
        .await;
        // This name lands AFTER the batch token at 10.
        seed_event_row(
            &db,
            "$later",
            "m.room.name",
            Some(""),
            20,
            json!({"name": "later"}),
        )
        .await;

        let state = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &[],
            false,
            &RoomStreamToken::live(10),
            &RoomStreamToken::live(10),
            true,
            true,
        )
        .await
        .expect("state_after");
        let State::After(events) = state else {
            panic!("state_after requested");
        };
        let ids: Vec<String> = events
            .events
            .iter()
            .map(|raw| {
                serde_json::from_str::<Value>(raw.json().get()).unwrap()["event_id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert!(
            !ids.contains(&"$later".to_owned()),
            "a state event after the batch token must be rolled back; got {ids:?}"
        );
    }

    /// Synapse handlers/sync.py:1455-1468 (`use_state_after`) and
    /// `_calculate_state` (3120-3127): the state delta folds to ONE event per
    /// `(event_type, state_key)` — the last row in stream order — so a key
    /// that changes A -> B -> C inside one window reports only C.
    #[tokio::test]
    async fn state_delta_folds_to_one_event_per_state_key() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // m.room.topic changes A -> B -> C: three rows, same (type, state_key).
        for (id, stream, name) in [("$a", 20, "A"), ("$b", 21, "B"), ("$c", 22, "C")] {
            db.execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, origin_server_ts, sender, stream_ordering, state_key) VALUES ({stream}, '{id}', 'm.room.topic', '!room:example.org', 0, 1, 1000, '@alice:example.org', {stream}, '')"
            ))
            .await
            .unwrap();
            let json = format!(
                "{{\"event_id\":\"{id}\",\"room_id\":\"!room:example.org\",\"sender\":\"@alice:example.org\",\"type\":\"m.room.topic\",\"state_key\":\"\",\"origin_server_ts\":1000,\"content\":{{\"topic\":\"{name}\"}}}}"
            );
            db.execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json) VALUES ('{id}', '!room:example.org', '{{}}', '{json}')"
            ))
            .await
            .unwrap();
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_delta_stream (stream_id, room_id, type, state_key, event_id, prev_event_id, instance_name) VALUES ({stream}, '!room:example.org', 'm.room.topic', '', '{id}', NULL, 'master')"
            ))
            .await
            .unwrap();
        }

        let since = StreamToken {
            room_key: RoomStreamToken::live(5),
            ..Default::default()
        };
        let after = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &[],
            false,
            &RoomStreamToken::live(10),
            &RoomStreamToken::live(30),
            false,
            true,
        )
        .await
        .expect("state_after delta");
        let State::After(events) = &after else {
            panic!("state_after block");
        };
        let ids: Vec<String> = events
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        assert_eq!(
            ids,
            vec!["$c".to_owned()],
            "only the last stream-ordered row per (type, state_key) is reported"
        );
    }
    /// One persisted event row (`events` + `event_json`) — the fixture the
    /// state-delta tests build their DAGs from.
    async fn seed_event_row(
        db: &DatabaseConnection,
        id: &str,
        ty: &str,
        state_key: Option<&str>,
        stream: i64,
        content: Value,
    ) {
        let key_sql = match state_key {
            Some(key) => format!("'{key}'"),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES ({stream}, '{id}', '{ty}', '!room:example.org', 0, 1, 1000, \
             '@alice:example.org', {stream}, {key_sql})"
        ))
        .await
        .unwrap();
        let mut json = json!({
            "event_id": id,
            "room_id": "!room:example.org",
            "sender": "@alice:example.org",
            "type": ty,
            "origin_server_ts": 1000,
            "content": content,
        });
        if let Some(key) = state_key {
            json["state_key"] = json!(key);
        }
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('{id}', '!room:example.org', '{{}}', '{}')",
            json.to_string().replace('\'', "''")
        ))
        .await
        .unwrap();
    }

    /// A full-snapshot state group for `id` (Synapse `store_state_group`).
    async fn seed_state_group(
        db: &DatabaseConnection,
        id: &str,
        full: shitpost_core::types::StateMap<ruma::OwnedEventId>,
    ) {
        let txn = db.begin().await.unwrap();
        shitpost_data::repo::state::store_state_group(
            &txn,
            id,
            "!room:example.org",
            None,
            None,
            Some(full),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
    }

    fn topic_state(id: &str) -> shitpost_core::types::StateMap<ruma::OwnedEventId> {
        let mut out = shitpost_core::types::StateMap::new();
        out.insert(
            ("m.room.topic".to_owned(), String::new()),
            id.parse().expect("event id"),
        );
        out
    }

    fn timeline_raw(
        id: &str,
        ty: &str,
        state_key: Option<&str>,
    ) -> Raw<ruma::events::AnySyncTimelineEvent> {
        let mut value = json!({
            "event_id": id,
            "room_id": "!room:example.org",
            "sender": "@alice:example.org",
            "type": ty,
            "origin_server_ts": 1000,
            "content": {},
        });
        if let Some(key) = state_key {
            value["state_key"] = json!(key);
        }
        raw_of(&value).expect("timeline raw")
    }

    fn state_ids(state: &State) -> Vec<String> {
        let events = match state {
            State::Before(events) | State::After(events) => events,
            _ => panic!("state block"),
        };
        events
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect()
    }

    /// Synapse `_compute_state_delta_for_full_sync` +
    /// `_calculate_state` (handlers/sync.py:1355-1382, 3120-3126): the full
    /// sync `state` block is `(timeline_end | timeline_start) -
    /// timeline_contains` — the pre-window value of every key the timeline
    /// itself changes. Returning raw current state duplicates each still-current
    /// timeline state event into `state`.
    #[tokio::test]
    async fn full_sync_state_subtracts_the_timeline_state() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;

        // topic $old (5) -> $new (15); $msg (12) sits between them.
        seed_event_row(
            &db,
            "$old",
            "m.room.topic",
            Some(""),
            5,
            json!({"topic": "old"}),
        )
        .await;
        seed_event_row(
            &db,
            "$msg",
            "m.room.message",
            None,
            12,
            json!({"msgtype": "m.text", "body": "hi"}),
        )
        .await;
        seed_event_row(
            &db,
            "$new",
            "m.room.topic",
            Some(""),
            15,
            json!({"topic": "new"}),
        )
        .await;
        seed_state_group(&db, "$old", topic_state("$old")).await;
        seed_state_group(&db, "$msg", topic_state("$old")).await;
        seed_state_group(&db, "$new", topic_state("$new")).await;
        db.execute_unprepared(
            "INSERT INTO current_state_delta_stream (stream_id, room_id, type, state_key, \
             event_id, prev_event_id, instance_name) VALUES \
             (5, '!room:example.org', 'm.room.topic', '', '$old', NULL, 'master'), \
             (15, '!room:example.org', 'm.room.topic', '', '$new', '$old', 'master')",
        )
        .await
        .unwrap();
        // Current state is the post-window topic — what a raw current-state read
        // returns, `$new` and all.
        db.execute_unprepared(
            "INSERT INTO current_state_events (event_id, room_id, type, state_key, \
             event_stream_ordering) \
             VALUES ('$new', '!room:example.org', 'm.room.topic', '', 15)",
        )
        .await
        .unwrap();

        let timeline = vec![
            timeline_raw("$msg", "m.room.message", None),
            timeline_raw("$new", "m.room.topic", Some("")),
        ];
        let state = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &timeline,
            true,
            &RoomStreamToken::live(11),
            &RoomStreamToken::live(30),
            false,
            false,
        )
        .await
        .expect("state delta");
        assert_eq!(
            state_ids(&state),
            vec!["$old".to_owned()],
            "the timeline's own topic change is subtracted and the pre-window topic \
             is what `state` carries (sync.py:3120-3126)"
        );
    }

    /// Synapse `filter_room_state` is the ONLY gate on the `state` block
    /// (handlers/sync.py:1230-1236): no history-visibility / membership check
    /// — `filter_and_transform_events_for_client` runs on the TIMELINE alone.
    /// A room with `m.room.history_visibility = joined` must still yield its
    /// pre-join state (create / name / ...) after a join so the client can
    /// render the room; the same over-filtered block also fed
    /// `joined_room_has_updates`, which then omitted the room outright.
    #[tokio::test]
    async fn joined_history_visibility_room_still_yields_pre_join_state() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            10,
        )
        .await;

        // Pre-join room state: create (1), history_visibility=joined (2),
        // name (3). Alice's join lands at stream 10, after all of it.
        seed_event_row(
            &db,
            "$create",
            "m.room.create",
            Some(""),
            1,
            json!({"creator": "@alice:example.org", "room_version": "10"}),
        )
        .await;
        seed_event_row(
            &db,
            "$hv",
            "m.room.history_visibility",
            Some(""),
            2,
            json!({"history_visibility": "joined"}),
        )
        .await;
        seed_event_row(
            &db,
            "$name",
            "m.room.name",
            Some(""),
            3,
            json!({"name": "hi"}),
        )
        .await;
        seed_event_row(
            &db,
            "$join",
            "m.room.member",
            Some("@alice:example.org"),
            10,
            json!({"membership": "join"}),
        )
        .await;

        // State groups: `joined` is in force at `$name`, and Alice is not a
        // member there — `check_membership` would drop it. Synapse does not
        // run that check over the state block at all.
        let ev = |s: &str| s.parse::<ruma::OwnedEventId>().expect("event id");
        let group = |pairs: &[(&str, &str, &str)]| {
            let mut out: shitpost_core::types::StateMap<ruma::OwnedEventId> =
                shitpost_core::types::StateMap::new();
            for (ty, key, id) in pairs {
                out.insert(((*ty).to_owned(), (*key).to_owned()), ev(id));
            }
            out
        };
        seed_state_group(&db, "$create", group(&[("m.room.create", "", "$create")])).await;
        seed_state_group(
            &db,
            "$hv",
            group(&[
                ("m.room.create", "", "$create"),
                ("m.room.history_visibility", "", "$hv"),
            ]),
        )
        .await;
        seed_state_group(
            &db,
            "$name",
            group(&[
                ("m.room.create", "", "$create"),
                ("m.room.history_visibility", "", "$hv"),
                ("m.room.name", "", "$name"),
            ]),
        )
        .await;
        seed_state_group(
            &db,
            "$join",
            group(&[
                ("m.room.create", "", "$create"),
                ("m.room.history_visibility", "", "$hv"),
                ("m.room.name", "", "$name"),
                ("m.room.member", "@alice:example.org", "$join"),
            ]),
        )
        .await;

        // Initial /sync right after the join: the timeline holds the join,
        // and `state` is everything else in force at the batch end minus the
        // timeline's own events (sync.py:3120-3126).
        let timeline = vec![timeline_raw(
            "$join",
            "m.room.member",
            Some("@alice:example.org"),
        )];
        let state = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &timeline,
            false,
            &RoomStreamToken::live(5),
            &RoomStreamToken::live(30),
            false,
            false,
        )
        .await
        .expect("state delta");
        let mut ids = state_ids(&state);
        ids.sort();
        assert_eq!(
            ids,
            vec!["$create".to_owned(), "$hv".to_owned(), "$name".to_owned()],
            "the pre-join state block must survive the join: Synapse filters the \
             state block with filter_room_state only (sync.py:1230-1236), never the \
             history-visibility gate"
        );
    }

    /// Synapse `_compute_state_delta_for_incremental_sync` +
    /// `_calculate_state` (handlers/sync.py:1483-1575, 3120-3126): the plain
    /// incremental `state` is `(timeline_end | timeline_start) - previous -
    /// timeline_contains`, so a state change made after the first timeline
    /// event and kept OUT of the timeline (filtered away here) still lands in
    /// `state` — the `(since, timeline_start]` delta fold misses it entirely.
    #[tokio::test]
    async fn incremental_state_covers_changes_past_the_timeline_start() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;

        // topic $old (2) -> $topic (16), with a message on either side.
        seed_event_row(
            &db,
            "$old",
            "m.room.topic",
            Some(""),
            2,
            json!({"topic": "old"}),
        )
        .await;
        seed_event_row(
            &db,
            "$msg1",
            "m.room.message",
            None,
            12,
            json!({"msgtype": "m.text", "body": "one"}),
        )
        .await;
        seed_event_row(
            &db,
            "$topic",
            "m.room.topic",
            Some(""),
            16,
            json!({"topic": "new"}),
        )
        .await;
        seed_event_row(
            &db,
            "$msg2",
            "m.room.message",
            None,
            20,
            json!({"msgtype": "m.text", "body": "two"}),
        )
        .await;
        seed_state_group(&db, "$old", topic_state("$old")).await;
        seed_state_group(&db, "$msg1", topic_state("$old")).await;
        seed_state_group(&db, "$topic", topic_state("$topic")).await;
        seed_state_group(&db, "$msg2", topic_state("$topic")).await;
        for (id, prev) in [("$msg1", "$old"), ("$topic", "$msg1"), ("$msg2", "$topic")] {
            db.execute_unprepared(&format!(
                "INSERT INTO event_edges (event_id, prev_event_id, room_id, is_state) \
                 VALUES ('{id}', '{prev}', '!room:example.org', 0)"
            ))
            .await
            .unwrap();
        }
        db.execute_unprepared(
            "INSERT INTO current_state_delta_stream (stream_id, room_id, type, state_key, \
             event_id, prev_event_id, instance_name) VALUES \
             (2, '!room:example.org', 'm.room.topic', '', '$old', NULL, 'master'), \
             (16, '!room:example.org', 'm.room.topic', '', '$topic', '$old', 'master')",
        )
        .await
        .unwrap();

        let since = StreamToken {
            room_key: RoomStreamToken::live(5),
            ..Default::default()
        };
        // The topic change is filtered out of the timeline (a `types:
        // ["m.room.message"]` filter), so it may only appear in `state`.
        let filtered = vec![
            timeline_raw("$msg1", "m.room.message", None),
            timeline_raw("$msg2", "m.room.message", None),
        ];
        let state = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &filtered,
            true,
            &RoomStreamToken::live(11),
            &RoomStreamToken::live(30),
            false,
            false,
        )
        .await
        .expect("state delta");
        assert_eq!(
            state_ids(&state),
            vec!["$topic".to_owned()],
            "a mid-window state change kept out of the timeline belongs in `state` \
             (sync.py:3120-3126); the (since, timeline_start] fold never sees it"
        );

        // The same window with a linear unlimited batch is EMPTY outright
        // (sync.py:1487-1513) — nothing new beyond what the timeline carries.
        let full = vec![
            timeline_raw("$msg1", "m.room.message", None),
            timeline_raw("$topic", "m.room.topic", Some("")),
            timeline_raw("$msg2", "m.room.message", None),
        ];
        let empty = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &full,
            false,
            &RoomStreamToken::live(11),
            &RoomStreamToken::live(30),
            false,
            false,
        )
        .await
        .expect("linear delta");
        assert_eq!(
            state_ids(&empty),
            Vec::<String>::new(),
            "a linear unlimited batch has an empty state delta (sync.py:1495-1513)"
        );
    }

    /// Synapse `PresenceEventSource.get_new_events` (handlers/presence.py:2089
    /// "We always care about our own presence") and
    /// `_generate_sync_entry_for_presence` (handlers/sync.py:2179-2190): the
    /// requester's own updates are never dropped, and the fanout is extended
    /// with the CURRENT presence of everyone in a newly joined room.
    #[tokio::test]
    async fn presence_keeps_self_and_fans_out_newly_joined_rooms() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bob",
            "join",
            1,
        )
        .await;
        // Alice joins at stream 2 — inside the (since, now] room window.
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$alice",
            "join",
            2,
        )
        .await;

        let ts = shitpost_data::repo::auth::now_ms();
        let bob = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 60_000,
            last_user_sync_ts: ts - 60_000,
            status_msg: None,
            currently_active: true,
        };
        // Bob's presence moved BEFORE the window; only Alice's moves inside it.
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&bob))
            .await
            .unwrap();
        let after_bob = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        let alice = shitpost_core::types::UserPresenceState {
            user_id: "@alice:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 1_000,
            last_user_sync_ts: ts - 1_000,
            status_msg: Some("here".to_owned()),
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&alice))
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();

        let since = StreamToken {
            presence_key: after_bob,
            room_key: RoomStreamToken::live(0),
            ..Default::default()
        };
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("presence");
        let senders: Vec<String> = presence
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                value["sender"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_eq!(
            senders,
            vec![
                "@alice:example.org".to_owned(),
                "@bob:example.org".to_owned()
            ],
            "the requester's own update is kept (presence.py:2089) and the newly \
             joined room's members are fanned out (sync.py:2179-2186)"
        );
        let alice_edu: Value = serde_json::from_str(presence.events[0].json().get()).unwrap();
        assert_eq!(alice_edu["content"]["status_msg"], json!("here"));
    }

    /// Synapse `newly_joined_rooms` (handlers/sync.py:2426-2461) includes a room
    /// we joined at some point in the window "even if we have since left"
    /// (sync.py:2428-2431) — appended at sync.py:2450-2461 whenever `has_join`
    /// and the membership at `since` was not `join`, whatever our CURRENT
    /// membership is — and `_generate_sync_entry_for_presence` unions
    /// `get_users_in_room` over that WHOLE set (sync.py:2180-2183). A
    /// join-then-leave in one window must therefore still force-send the
    /// presence of the room's remaining members: Alice since=s50 joins !room at
    /// s80 (Bob is a current member) and leaves again at s100, Bob's presence
    /// did NOT move in the window, and Bob still rides the fanout. The previous
    /// `newly_joined_rooms` only walked CURRENT join memberships, so !room was
    /// absent and `presence.events` carried nobody but Alice.
    #[tokio::test]
    async fn presence_fans_out_newly_joined_room_members_after_join_then_leave() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        // Bob is a current member from before the window.
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bob",
            "join",
            1,
        )
        .await;
        // Alice joins at s80 and leaves again at s100 — one window. The
        // membership chain has to exist as event rows for
        // `newly_joined_before_leave` to walk (sync.py:2426-2461).
        seed_event_row(
            &db,
            "$join",
            "m.room.member",
            Some("@alice:example.org"),
            80,
            json!({"membership": "join"}),
        )
        .await;
        seed_event_row(
            &db,
            "$leave",
            "m.room.member",
            Some("@alice:example.org"),
            100,
            json!({"membership": "leave"}),
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$leave",
            "leave",
            100,
        )
        .await;

        let ts = shitpost_data::repo::auth::now_ms();
        let bob = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 60_000,
            last_user_sync_ts: ts - 60_000,
            status_msg: None,
            currently_active: true,
        };
        // Bob's presence moved BEFORE the window; only Alice's moves inside it.
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&bob))
            .await
            .unwrap();
        let after_bob = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        let alice = shitpost_core::types::UserPresenceState {
            user_id: "@alice:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 1_000,
            last_user_sync_ts: ts - 1_000,
            status_msg: None,
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&alice))
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();

        let since = StreamToken {
            presence_key: after_bob,
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("presence");
        let senders: Vec<String> = presence
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                value["sender"].as_str().unwrap().to_owned()
            })
            .collect();
        assert!(
            senders.contains(&"@bob:example.org".to_owned()),
            "a join-then-leave in one window is NEWLY JOINED for the presence \
             fanout too (sync.py:2426-2431, 2450-2461): get_users_in_room is \
             unioned over the whole newly_joined_rooms set (sync.py:2180-2183), \
             so Bob's presence is force-sent even though he is only reachable \
             through a room Alice has already left; got {senders:?}"
        );
    }

    /// Synapse `PresenceHandler.get_states` appends
    /// `UserPresenceState.default(user_id)` — offline — for every requested
    /// user with no `presence_stream` row (handlers/presence.py:300-311), and
    /// the sync fanout at sync.py:2184-2186 extends the result WITHOUT the
    /// offline filter. A newly joined room member who has never published
    /// presence must therefore still appear, as offline.
    #[tokio::test]
    async fn presence_fanout_defaults_missing_rows_to_offline() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$alice",
            "join",
            1,
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bob",
            "join",
            2,
        )
        .await;

        let since = StreamToken {
            room_key: RoomStreamToken::live(0),
            ..Default::default()
        };
        let now = StreamToken {
            room_key: RoomStreamToken::live(30),
            ..Default::default()
        };
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("presence");
        let bob = presence
            .events
            .iter()
            .map(|raw| serde_json::from_str::<Value>(raw.json().get()).unwrap())
            .find(|value| value["sender"] == json!("@bob:example.org"))
            .expect("fanout member with no presence row is still emitted");
        assert_eq!(bob["content"]["presence"], json!("offline"));
        assert!(bob["content"].get("currently_active").is_none());
    }

    /// Both arms of `_get_room_changes_for_incremental_sync`'s two-rule test
    /// (sync.py:2425-2461): rule 1 fires on a leave-and-rejoin even when the
    /// membership at `since` was already a join; rule 2 MUST NOT fire for a
    /// join-only profile change when the membership at `since` is a join.
    #[tokio::test]
    async fn window_newly_joined_covers_rule_one_and_rejects_join_only_rule_two() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_event_row(
            &db,
            "$since",
            "m.room.member",
            Some("@alice:example.org"),
            10,
            json!({"membership": "join"}),
        )
        .await;
        seed_event_row(
            &db,
            "$leave",
            "m.room.member",
            Some("@alice:example.org"),
            20,
            json!({"membership": "leave"}),
        )
        .await;
        seed_event_row(
            &db,
            "$rejoin",
            "m.room.member",
            Some("@alice:example.org"),
            30,
            json!({"membership": "join"}),
        )
        .await;
        assert!(
            window_newly_joined(
                &ctx,
                "@alice:example.org",
                "!room:example.org",
                10,
                30,
                true
            )
            .await
            .unwrap(),
            "a non-join in the window while still joined is rule 1 \
             (sync.py:2435-2447)"
        );

        // The same shape without the leave: a join-only profile change at 30
        // over an existing join at 10 is not a new join (rule 2's
        // membership-at-since check).
        db.execute_unprepared("DELETE FROM events WHERE event_id = '$leave'")
            .await
            .unwrap();
        assert!(
            !window_newly_joined(
                &ctx,
                "@alice:example.org",
                "!room:example.org",
                10,
                30,
                true
            )
            .await
            .unwrap(),
            "join at since + join-only change is not newly joined \
             (sync.py:2449-2461)"
        );
    }

    /// Synapse `_get_room_changes_for_incremental_sync` decides `newly_joined`
    /// with a TWO-rule test over the window's whole membership-change list
    /// (handlers/sync.py:2425-2461), not by inspecting the predecessor of the
    /// latest event. Symptom: Alice is not a member of !room at since=s50; she
    /// joins at s60 and a profile change (`m.room.member` membership=`join`)
    /// fires at s70, both inside one window. Synapse:
    /// `membership_change_events = [join@60, join@70]`, `non_joins` empty so
    /// rule 1 (sync.py:2435-2447) does not fire, and rule 2 (sync.py:2449-2461)
    /// reads the membership AT since — absent, hence not JOIN — so !room IS
    /// newly joined and its members are fanned out for presence
    /// (sync.py:2180-2183). The naive predecessor check looked at join@70's
    /// predecessor join@60 (itself a join) and wrongly concluded NOT newly
    /// joined, so Bob's presence never rode the fanout.
    #[tokio::test]
    async fn presence_fans_out_newly_joined_members_after_join_then_profile_change() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        // Bob is a current member from before the window.
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bob",
            "join",
            1,
        )
        .await;
        // Alice is NOT a member at since=s50: her first membership in the
        // window is a join at s60 ...
        seed_event_row(
            &db,
            "$join60",
            "m.room.member",
            Some("@alice:example.org"),
            60,
            json!({"membership": "join"}),
        )
        .await;
        // ... and a profile change (membership=join again) lands at s70, so
        // the LATEST membership change's predecessor is itself a join.
        seed_event_row(
            &db,
            "$join70",
            "m.room.member",
            Some("@alice:example.org"),
            70,
            json!({"membership": "join"}),
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join70",
            "join",
            70,
        )
        .await;

        let ts = shitpost_data::repo::auth::now_ms();
        let bob = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 60_000,
            last_user_sync_ts: ts - 60_000,
            status_msg: None,
            currently_active: true,
        };
        // Bob's presence moved BEFORE the window; only Alice's moves inside it.
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&bob))
            .await
            .unwrap();
        let after_bob = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        let alice = shitpost_core::types::UserPresenceState {
            user_id: "@alice:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 1_000,
            last_user_sync_ts: ts - 1_000,
            status_msg: None,
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&alice))
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();

        let since = StreamToken {
            presence_key: after_bob,
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("presence");
        let senders: Vec<String> = presence
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                value["sender"].as_str().unwrap().to_owned()
            })
            .collect();
        assert!(
            senders.contains(&"@bob:example.org".to_owned()),
            "join@60 + profile-change join@70 in one window is NEWLY JOINED \
             (sync.py:2425-2461: non_joins is empty so rule 1 does not fire, \
             but rule 2 reads the membership AT since — absent — and appends, \
             sync.py:2457-2461): get_users_in_room is unioned over the whole \
             newly_joined_rooms set (sync.py:2180-2183), so Bob's presence is \
             force-sent; got {senders:?}"
        );
    }

    /// A presence write after the sync-wide token was sampled culls the user's
    /// earlier row. The presence read must extend through its own current token
    /// so that row is not omitted, and next_batch must carry the same frontier.
    #[tokio::test]
    async fn presence_window_and_next_batch_use_actual_current_token() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$alice",
            "join",
            1,
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bob",
            "join",
            2,
        )
        .await;

        let ts = shitpost_data::repo::auth::now_ms();
        let before = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 2_000,
            last_user_sync_ts: ts - 2_000,
            status_msg: Some("before".to_owned()),
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&before))
            .await
            .unwrap();

        // The other stream slots stay fixed: only presence commits after this
        // snapshot, replacing Bob's row at the old in-window position.
        let now = current_stream_token(&ctx).await.unwrap();
        let mut since = now.clone();
        since.presence_key = 0;
        let after = shitpost_core::types::UserPresenceState {
            status_msg: Some("after".to_owned()),
            last_active_ts: ts - 1_000,
            last_user_sync_ts: ts - 1_000,
            ..before
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&after))
            .await
            .unwrap();
        let current = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        assert!(current > now.presence_key);

        let (response, _) = generate_sync_result(
            &ctx,
            "@alice:example.org",
            None,
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            false,
        )
        .await
        .expect("sync result");
        let instances = stream_instances(&ctx).await.unwrap();
        let next = StreamToken::decode(&response.next_batch, &instances).unwrap();
        assert_eq!(next.presence_key, current);

        let bob = response
            .presence
            .events
            .iter()
            .map(|raw| serde_json::from_str::<Value>(raw.json().get()).unwrap())
            .find(|value| value["sender"] == json!("@bob:example.org"))
            .expect("the row written after the sync-wide snapshot is emitted");
        assert_eq!(bob["content"]["status_msg"], json!("after"));
    }

    /// Synapse `PresenceEventSource.get_new_events` +
    /// `format_user_presence_state`: only presence that moved in
    /// `(since, now]` is fanned out, and `last_active_ago` is an age.
    #[tokio::test]
    async fn presence_fans_out_only_the_windowed_changes_as_an_age() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$join2",
            "join",
            2,
        )
        .await;

        let ts = shitpost_data::repo::auth::now_ms();
        // Two presence writes: one before the window, one inside it.
        let old = shitpost_core::types::UserPresenceState {
            user_id: "@old:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 60_000,
            last_user_sync_ts: ts - 60_000,
            status_msg: None,
            currently_active: true,
        };
        let bob = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 5_000,
            last_user_sync_ts: ts - 5_000,
            status_msg: Some("hi".to_owned()),
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&old))
            .await
            .unwrap();
        let after_old = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&bob))
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();

        let since = StreamToken {
            presence_key: after_old,
            ..Default::default()
        };
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("presence");
        let events = &presence.events;
        assert_eq!(events.len(), 1, "only the change inside the window");
        let raw: Value = serde_json::from_str(events[0].json().get()).unwrap();
        assert_eq!(raw["sender"], json!("@bob:example.org"));
        assert_eq!(raw["content"]["presence"], json!("online"));
        assert_eq!(raw["content"]["status_msg"], json!("hi"));
        assert_eq!(raw["content"]["currently_active"], json!(true));
        let age = raw["content"]["last_active_ago"].as_i64().unwrap();
        assert!(
            (4_000..=6_000).contains(&age),
            "last_active_ago is an age in ms, not the absolute timestamp (got {age})"
        );
    }

    /// Synapse `_generate_sync_entry_for_presence` (handlers/sync.py:2158-2170)
    /// sets `presence_key = None; include_offline = False` whenever NOT
    /// (`since_token and not full_state`) — so an initial /sync (and any
    /// `full_state` sync) carries the CURRENT presence of every user who
    /// shares a room (`get_new_events`' `from_key is None` branch,
    /// handlers/presence.py:2157-2164), with offline users dropped
    /// (presence.py:2181-2183) — never `presence.events=[]`.
    #[tokio::test]
    async fn presence_initial_sync_carries_shared_room_snapshot() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_user(&db, "@dave:example.org", "dave-token", "DAVEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        for (user, event, stream) in [
            ("@alice:example.org", "$alice", 1i64),
            ("@bob:example.org", "$bob", 2),
            ("@dave:example.org", "$dave", 3),
        ] {
            seed_membership(&db, "!room:example.org", user, event, "join", stream).await;
        }
        let ts = shitpost_data::repo::auth::now_ms();
        let bob = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 5_000,
            last_user_sync_ts: ts - 5_000,
            status_msg: None,
            currently_active: true,
        };
        let dave = shitpost_core::types::UserPresenceState {
            user_id: "@dave:example.org".to_owned(),
            state: "offline".to_owned(),
            last_active_ts: ts - 9_000,
            last_user_sync_ts: ts - 9_000,
            status_msg: None,
            currently_active: false,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, &[bob, dave])
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let senders_of = |presence: &Presence| -> Vec<String> {
            presence
                .events
                .iter()
                .map(|raw| {
                    let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                    value["sender"].as_str().unwrap().to_owned()
                })
                .collect()
        };

        // Initial sync: no `since`.
        let (initial, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("initial presence");
        assert_eq!(
            senders_of(&initial),
            vec!["@bob:example.org".to_owned()],
            "initial /sync carries the shared-room members' CURRENT presence with \
             offline filtered out (sync.py:2158-2170, presence.py:2157-2164, 2181-2183)"
        );

        // `full_state` with a `since` takes the same snapshot branch
        // (sync.py:2159: `if since_token and not full_state`).
        let since = StreamToken {
            presence_key: 0,
            room_key: RoomStreamToken::live(10),
            ..Default::default()
        };
        let (full, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            true,
            &Rooms::new(),
        )
        .await
        .expect("full_state presence");
        assert_eq!(
            senders_of(&full),
            vec!["@bob:example.org".to_owned()],
            "full_state too serves the snapshot, offline still filtered (sync.py:2158-2170)"
        );
    }

    /// Synapse gates presence on `include_presence_data = presence_enabled and
    /// not filter_collection.blocks_all_presence()` (handlers/sync.py:1767-1775,
    /// api/filtering.py:281-285) and applies `filter_collection.filter_presence`
    /// (sync.py:2188-2190, api/filtering.py:244-247 + `Filter._check`'s
    /// `UserPresenceState` branch api/filtering.py:384-390): `not_senders`
    /// drops that user's EDU and an empty `types` allowlist drops the block.
    #[tokio::test]
    async fn presence_filter_not_senders_and_blocks_all() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$alice",
            "join",
            1,
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bob",
            "join",
            2,
        )
        .await;
        let ts = shitpost_data::repo::auth::now_ms();
        let alice = shitpost_core::types::UserPresenceState {
            user_id: "@alice:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 1_000,
            last_user_sync_ts: ts - 1_000,
            status_msg: None,
            currently_active: true,
        };
        let bob = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 2_000,
            last_user_sync_ts: ts - 2_000,
            status_msg: None,
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, &[alice, bob])
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        let since = StreamToken {
            presence_key: 0,
            ..Default::default()
        };
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let filter_for = |raw: Value| -> FilterCollection {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };
        let senders_of = |presence: &Presence| -> Vec<String> {
            presence
                .events
                .iter()
                .map(|raw| {
                    let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                    value["sender"].as_str().unwrap().to_owned()
                })
                .collect()
        };

        let (not_bob, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "presence": { "not_senders": ["@bob:example.org"] } })),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("filtered presence");
        assert_eq!(
            senders_of(&not_bob),
            vec!["@alice:example.org".to_owned()],
            "presence.not_senders drops that user's EDU (sync.py:2188-2190, \
             api/filtering.py:384-390)"
        );

        let (blocked, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "presence": { "types": [] } })),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("blocked presence");
        assert!(
            blocked.events.is_empty(),
            "presence.types == [] drops the whole block — but NOTE both \
             `presence_blocks_all` (sync.py:1767-1775, api/filtering.py:281-285) \
             AND the per-EDU empty-allowlist rule in `presence_matches` \
             (api/filtering.py:385-388) do that on their own, so this case \
             alone cannot detect a revert of the short-circuit; the \
             `not_types: [\"*\"]` case below is the one that discriminates"
        );

        // The one reachable spelling where ONLY the `presence_blocks_all`
        // short-circuit drops the block: `filters_all_types` is true for
        // `"*" in not_types` (api/filtering.py:362-363), but the per-EDU
        // matcher compares the literal `EduTypes.PRESENCE == v`
        // (api/filtering.py:385-388) — no wildcard — so `"*"` is not
        // `"m.presence"` and `presence_matches` would KEEP both EDUs.
        // Revert the short-circuit at the top of `generate_presence` and this
        // assertion fails; the `types: []` case above stays green.
        let (star_blocked, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "presence": { "not_types": ["*"] } })),
            Some(&since),
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("star-blocked presence");
        assert!(
            star_blocked.events.is_empty(),
            "presence.not_types == [\"*\"] is blocks_all_presence \
             (`\"*\" in not_types`, api/filtering.py:281-285, 362-363) and \
             drops the whole block even though presence_matches' literal \
             `m.presence` comparison (api/filtering.py:385-388) would keep \
             every EDU — this is the case the short-circuit exists for; got \
             {} events",
            star_blocked.events.len()
        );
    }

    /// presence.py:2089: "We always care about our own presence" —
    /// `additional_users_interested_in.add(user_id)` is unconditional, and the
    /// snapshot branch (`from_key is None`, presence.py:2157-2164) unions that
    /// set into the share-a-room result
    /// (`users_interested_in.update(additional_users_interested_in)`,
    /// presence.py:2162-2164). `get_users_who_share_room_with_user` is an
    /// INNER JOIN over the membership table and cannot return the requester
    /// when they share no rooms, so a zero-room Alice must still see her own
    /// presence on an initial sync.
    #[tokio::test]
    async fn snapshot_presence_includes_self_when_in_no_rooms() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let ts = shitpost_data::repo::auth::now_ms();
        let alice = shitpost_core::types::UserPresenceState {
            user_id: "@alice:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 5_000,
            last_user_sync_ts: ts - 5_000,
            status_msg: Some("here".to_owned()),
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&alice))
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        // `since = None`: the snapshot (`from_key is None`) branch.
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("presence");
        let senders: Vec<String> = presence
            .events
            .iter()
            .map(|raw| {
                serde_json::from_str::<Value>(raw.json().get())
                    .ok()
                    .and_then(|value| {
                        value
                            .get("sender")
                            .and_then(|sender| sender.as_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(
            senders,
            vec!["@alice:example.org".to_owned()],
            "the requester's own presence is always in the snapshot              (presence.py:2089, 2162-2164); got {:?}",
            presence
                .events
                .iter()
                .map(|raw| raw.json().get().to_owned())
                .collect::<Vec<_>>()
        );
    }

    /// Synapse's fanout accumulation (sync.py:2179-2186) is fold-then-union:
    /// `extra_users_ids = set(newly_joined_or_invited_users)` comes from
    /// `calculate_user_changes` FIRST — the fold at sync.py:3180-3213 discards
    /// a join superseded by a later non-join in the same batch ("If the user
    /// joined and left in the same batch, they count as a newly-left user, not
    /// a newly-joined user", sync.py:3205-3212) — and only THEN
    /// `update`s with `store.get_users_in_room` of the newly joined rooms
    /// (sync.py:2181-2183). So Bob's join-then-kick in !other drops him from
    /// `newly_joined_or_invited_users` but cannot evict him from the later
    /// union over !keep, where he is a current member; Carol — join-then-kick
    /// only, member of nothing newly joined — stays dropped. The previous
    /// revision of this test folded AFTER the union and asserted the drop for
    /// the join-then-kick side of the batch; that pinned the inverted order.
    #[tokio::test]
    async fn presence_fanout_keeps_newly_joined_member_over_join_then_kick_elsewhere() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_user(&db, "@carol:example.org", "carol-token", "CAROLDEV").await;
        // !keep: alice joins inside the window (stream 1 > live(0)), so it is a
        // newly joined room and Bob is one of its current members.
        seed_room(&db, "!keep:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!keep:example.org",
            "@alice:example.org",
            "$alice-keep",
            "join",
            1,
        )
        .await;
        seed_membership(
            &db,
            "!keep:example.org",
            "@bob:example.org",
            "$bob-keep",
            "join",
            2,
        )
        .await;
        // !other: alice joined before the window (stream 0 <= live(0)), so it
        // is NOT newly joined; its timeline carries Bob's and Carol's
        // join-then-kick.
        seed_room(&db, "!other:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!other:example.org",
            "@alice:example.org",
            "$alice-other",
            "join",
            0,
        )
        .await;
        // Bob's and Carol's presence is already settled — only the fanout can
        // surface it.
        let ts = shitpost_data::repo::auth::now_ms();
        let settled = |user_id: &str| shitpost_core::types::UserPresenceState {
            user_id: user_id.to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 5_000,
            last_user_sync_ts: ts - 5_000,
            status_msg: Some("here".to_owned()),
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(
            &db,
            &[settled("@bob:example.org"), settled("@carol:example.org")],
        )
        .await
        .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();

        let member_raw = |room_id: &str,
                          id: &str,
                          state_key: &str,
                          membership: &str|
         -> Raw<ruma::events::AnySyncTimelineEvent> {
            raw_of(&json!({
                "event_id": id,
                "room_id": room_id,
                "sender": "@alice:example.org",
                "type": "m.room.member",
                "state_key": state_key,
                "origin_server_ts": 1000,
                "content": { "membership": membership },
            }))
            .expect("member raw")
        };
        let mut other = JoinedRoom::default();
        other.timeline.events = vec![
            member_raw(
                "!other:example.org",
                "$bob-join",
                "@bob:example.org",
                "join",
            ),
            member_raw(
                "!other:example.org",
                "$bob-kick",
                "@bob:example.org",
                "leave",
            ),
            member_raw(
                "!other:example.org",
                "$carol-join",
                "@carol:example.org",
                "join",
            ),
            member_raw(
                "!other:example.org",
                "$carol-kick",
                "@carol:example.org",
                "leave",
            ),
        ];
        let mut rooms = Rooms::new();
        rooms.join.insert(
            "!keep:example.org".try_into().expect("room id"),
            JoinedRoom::default(),
        );
        rooms
            .join
            .insert("!other:example.org".try_into().expect("room id"), other);

        let since = StreamToken {
            presence_key: now_token,
            room_key: RoomStreamToken::live(0),
            ..Default::default()
        };
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            &rooms,
        )
        .await
        .expect("presence");
        let senders: Vec<String> = presence
            .events
            .iter()
            .map(|raw| {
                serde_json::from_str::<Value>(raw.json().get())
                    .ok()
                    .and_then(|value| {
                        value
                            .get("sender")
                            .and_then(|sender| sender.as_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(
            senders,
            vec!["@bob:example.org".to_owned()],
            "Bob is a current member of newly joined !keep, so sync.py:2181-2183's              post-fold union re-adds him despite the join-then-kick in !other; Carol              is only join-then-kicked, so calculate_user_changes' discard              (sync.py:3205-3212) keeps her out; got {:?}",
            presence
                .events
                .iter()
                .map(|raw| raw.json().get().to_owned())
                .collect::<Vec<_>>()
        );
    }

    /// Synapse `Filter.check_fields`' `labels` / `not_labels` matchers over
    /// `event_labels`.
    #[tokio::test]
    async fn labels_filter_keeps_and_drops_by_event_labels() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        let event = |id: &str, stream: i64| -> StoredEvent {
            let json = json!({
                "event_id": id,
                "room_id": "!room:example.org",
                "sender": "@alice:example.org",
                "type": "m.room.message",
                "origin_server_ts": 1000,
                "content": { "msgtype": "m.text", "body": id },
            });
            StoredEvent {
                event: std::sync::Arc::new(serde_json::from_value(json).expect("timeline event")),
                stream_ordering: stream,
                topological_ordering: stream,
                replaces_state: None,
            }
        };
        db.execute_unprepared(
            "INSERT INTO event_labels (event_id, label, room_id, topological_ordering) \
             VALUES ('$a', 'pin', '!room:example.org', 1)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_labels (event_id, label, room_id, topological_ordering) \
             VALUES ('$b', 'spam', '!room:example.org', 2)",
        )
        .await
        .unwrap();

        let events = vec![event("$a", 1), event("$b", 2), event("$c", 3)];

        let collection = FilterCollection::new(FilterDefinition::default());
        assert_eq!(
            apply_section_filter(
                &ctx,
                &collection,
                filter::FilterSection::Timeline,
                events.clone()
            )
            .await
            .unwrap()
            .len(),
            3,
            "no labels filter restricts nothing"
        );

        // A `labels` allowlist keeps only matching events. Synapse reads it
        // from the timeline section of the filter definition
        // (api/filtering.py:205, 349).
        let raw = json!({ "room": { "timeline": { "org.matrix.labels": ["pin"] } } });
        let collection = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let kept = apply_section_filter(
            &ctx,
            &collection,
            filter::FilterSection::Timeline,
            events.clone(),
        )
        .await
        .unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].event.event_id().as_str(), "$a");

        // `not_labels` drops matching events.
        let raw = json!({ "room": { "timeline": { "org.matrix.not_labels": ["spam"] } } });
        let collection = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let kept = apply_section_filter(
            &ctx,
            &collection,
            filter::FilterSection::Timeline,
            events.clone(),
        )
        .await
        .unwrap();
        let ids: Vec<&str> = kept.iter().map(|e| e.event.event_id().as_str()).collect();
        assert_eq!(ids, vec!["$a", "$c"]);
    }

    /// MSC3440 `related_by_senders` / `related_by_rel_types` on the timeline
    /// section keep only events that have a matching relation.
    #[tokio::test]
    async fn related_by_filter_keeps_only_events_with_matching_relations() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        let event = |id: &str, stream: i64| -> StoredEvent {
            let json = json!({
                "event_id": id,
                "room_id": "!room:example.org",
                "sender": "@alice:example.org",
                "type": "m.room.message",
                "origin_server_ts": 1000,
                "content": { "msgtype": "m.text", "body": id },
            });
            StoredEvent {
                event: std::sync::Arc::new(serde_json::from_value(json).expect("timeline event")),
                stream_ordering: stream,
                topological_ordering: stream,
                replaces_state: None,
            }
        };
        // Relation children must exist as events for `events_have_relations`'
        // join.
        for (id, sender, stream) in [
            ("$rel-b", "@bob:example.org", 4),
            ("$rel-c", "@alice:example.org", 5),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, \
                 depth, origin_server_ts, sender, stream_ordering, state_key) VALUES \
                 ({stream}, '{id}', 'm.room.message', '!room:example.org', 0, 1, 1000, \
                 '{sender}', {stream}, NULL)"
            ))
            .await
            .unwrap();
        }
        db.execute_unprepared(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
             VALUES ('$rel-b', '$b', 'm.thread')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
             VALUES ('$rel-c', '$c', 'm.annotation')",
        )
        .await
        .unwrap();

        let events = vec![event("$a", 1), event("$b", 2), event("$c", 3)];

        let raw = json!({ "room": { "timeline": { "related_by_senders": ["@bob:example.org"] } } });
        let collection = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let kept = apply_section_filter(
            &ctx,
            &collection,
            filter::FilterSection::Timeline,
            events.clone(),
        )
        .await
        .unwrap();
        let ids: Vec<&str> = kept.iter().map(|e| e.event.event_id().as_str()).collect();
        assert_eq!(ids, vec!["$b"]);

        let raw = json!({ "room": { "timeline": { "related_by_rel_types": ["m.annotation"] } } });
        let collection = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let kept = apply_section_filter(&ctx, &collection, filter::FilterSection::Timeline, events)
            .await
            .unwrap();
        let ids: Vec<&str> = kept.iter().map(|e| e.event.event_id().as_str()).collect();
        assert_eq!(ids, vec!["$c"]);
    }

    /// Synapse `FilterCollection.__init__` (api/filtering.py:205-212) builds
    /// one `Filter` per room section, and `filter_room_state`
    /// (handlers/sync.py:1230) applies the `room.state` section's own
    /// `org.matrix.labels` — a `{"room":{"state":{"org.matrix.labels":...}}}`
    /// rule must narrow the state delta, not be silently ignored.
    #[tokio::test]
    async fn state_section_labels_filter_narrows_the_state_delta() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // Two state changes in the delta window (distinct (type, state_key) so
        // the fold to one event per key keeps both), one labelled `pin`, one
        // `spam`.
        for (id, stream, ev_type, label, field) in [
            ("$topic-pin", 20, "m.room.topic", "pin", "topic"),
            ("$name-spam", 21, "m.room.name", "spam", "name"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, origin_server_ts, sender, stream_ordering, state_key) VALUES ({stream}, '{id}', '{ev_type}', '!room:example.org', 0, 1, 1000, '@alice:example.org', {stream}, '')"
            ))
            .await
            .unwrap();
            let json = format!(
                "{{\"event_id\":\"{id}\",\"room_id\":\"!room:example.org\",\"sender\":\"@alice:example.org\",\"type\":\"{ev_type}\",\"state_key\":\"\",\"origin_server_ts\":1000,\"content\":{{\"{field}\":\"t\",\"org.matrix.labels\":[\"{label}\"]}}}}"
            );
            db.execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json) VALUES ('{id}', '!room:example.org', '{{}}', '{json}')"
            ))
            .await
            .unwrap();
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_delta_stream (stream_id, room_id, type, state_key, event_id, prev_event_id, instance_name) VALUES ({stream}, '!room:example.org', '{ev_type}', '', '{id}', NULL, 'master')"
            ))
            .await
            .unwrap();
            db.execute_unprepared(&format!(
                "INSERT INTO event_labels (event_id, label, room_id, topological_ordering) VALUES ('{id}', '{label}', '!room:example.org', {stream})"
            ))
            .await
            .unwrap();
        }

        let since = StreamToken {
            room_key: RoomStreamToken::live(5),
            ..Default::default()
        };
        // Synapse reads the state labels off `room.state` — its own section
        // (api/filtering.py:208, 349).
        let raw = json!({ "room": { "state": { "org.matrix.labels": ["pin"] } } });
        let filter = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let after = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            Some(&since),
            &[],
            false,
            &RoomStreamToken::live(10),
            &RoomStreamToken::live(30),
            false,
            true,
        )
        .await
        .expect("state_after delta");
        let State::After(events) = &after else {
            panic!("state_after block");
        };
        let ids: Vec<String> = events
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        assert_eq!(
            ids,
            vec!["$topic-pin".to_owned()],
            "the room.state labels rule narrows the state delta to its labelled events"
        );
    }

    /// Synapse `_check_fields` (api/filtering.py:453-456): an explicit empty
    /// `org.matrix.labels` allowlist matches NOTHING (`not any([])` is False)
    /// — it is not "no restriction".
    #[tokio::test]
    async fn empty_labels_allowlist_rejects_every_event() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        let event = |id: &str, stream: i64| -> StoredEvent {
            let json = json!({
                "event_id": id,
                "room_id": "!room:example.org",
                "sender": "@alice:example.org",
                "type": "m.room.message",
                "origin_server_ts": 1000,
                "content": { "msgtype": "m.text", "body": id },
            });
            StoredEvent {
                event: std::sync::Arc::new(serde_json::from_value(json).expect("timeline event")),
                stream_ordering: stream,
                topological_ordering: stream,
                replaces_state: None,
            }
        };
        db.execute_unprepared(
            "INSERT INTO event_labels (event_id, label, room_id, topological_ordering)              VALUES ('$a', 'pin', '!room:example.org', 1)",
        )
        .await
        .unwrap();
        let events = vec![event("$a", 1), event("$b", 2)];

        let raw = json!({ "room": { "timeline": { "org.matrix.labels": [] } } });
        let collection = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let kept = apply_section_filter(&ctx, &collection, filter::FilterSection::Timeline, events)
            .await
            .unwrap();
        assert!(
            kept.is_empty(),
            "an explicit empty allowlist rejects every event, it is not 'no restriction'"
        );

        // The rule itself is the `_check_fields` pair (api/filtering.py:446-456).
        let rule = collection.label_rule(filter::FilterSection::Timeline);
        assert!(!rule.matches(&["pin".to_owned()]));
        assert!(!rule.matches(&[]));
    }

    #[tokio::test]
    async fn get_filter_is_404_for_an_unknown_filter() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        for filter_id in ["12345", "not-a-number"] {
            let error = get_filter(
                &ctx,
                request(
                    http::Method::GET,
                    &format!("/_matrix/client/v3/user/@alice:example.org/filter/{filter_id}"),
                    Some("alice-token"),
                    None,
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        }
    }

    /// Synapse `check_valid_filter` (api/filtering.py:175-186) runs on
    /// `defineFilter` too, so a malformed `org.matrix.labels` value is a 400
    /// `M_INVALID_PARAM` at write time.
    #[tokio::test]
    async fn define_filter_rejects_malformed_labels() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;

        for body in [
            json!({ "room": { "timeline": { "org.matrix.labels": [1, 2] } } }),
            json!({ "room": { "state": { "org.matrix.not_labels": "spam" } } }),
        ] {
            let error = define_filter(
                &ctx,
                request(
                    http::Method::POST,
                    "/_matrix/client/v3/user/@alice:example.org/filter",
                    Some("alice-token"),
                    Some(body),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
            let response = error.0.clone().try_into_http_response::<Vec<u8>>().unwrap();
            let value: Value = serde_json::from_slice(response.body()).unwrap();
            assert_eq!(value["errcode"], json!("M_INVALID_PARAM"));
        }
    }

    /// Synapse `rest/client/filter.py:103-105` stores the request body
    /// verbatim and `Filtering.get_filter` (api/filtering.py:155-159) feeds
    /// that stored JSON to `FilterCollection` — so the MSC2326 labels ruma's
    /// `FilterDefinition` drops must survive `defineFilter` -> `/sync?filter=<id>`.
    #[tokio::test]
    async fn a_saved_filter_keeps_its_labels_for_sync() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;

        let body = json!({
            "room": {
                "timeline": {
                    "org.matrix.labels": ["pin"],
                    "org.matrix.not_labels": ["spam"],
                }
            }
        });
        let response = define_filter(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/user/@alice:example.org/filter",
                Some("alice-token"),
                Some(body),
            ),
        )
        .await
        .expect("define filter");
        let created = body_json(response).await;
        let filter_id = created["filter_id"].as_str().expect("filter_id").to_owned();

        let collection =
            FilterCollection::resolve(&ctx, "@alice:example.org", Some(filter_id.as_str()))
                .await
                .expect("resolve saved filter");
        assert_eq!(
            collection.labels(),
            Some(["pin".to_owned()].as_slice()),
            "labels must survive the defineFilter round trip"
        );
        assert_eq!(collection.not_labels(), ["spam".to_owned()]);
    }

    /// Regression: Synapse handlers/sync.py:805-815 reverses the pagination
    /// bounds ("The bounds are reversed so we can paginate backwards (from
    /// newer to older events) starting at to_bound"). `load_filtered_recents`
    /// takes `(from_key = since, to_key = now)` but must hand the helper
    /// `(from = now, to = since)`. Passing them un-reversed trips
    /// `paginate_room_events_by_stream_ordering`'s Backward early-bail
    /// (`from <= to`) and every /sync timeline comes back empty.
    #[tokio::test]
    async fn a_sync_timeline_is_not_empty_when_the_window_has_events() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // One message at stream 10, inside the (since=5, now=30) window.
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES (1, '$msg', 'm.room.message', '!room:example.org', 0, 1, 1000, \
             '@alice:example.org', 10, '')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('$msg', '!room:example.org', '{}', \
             '{\"event_id\":\"$msg\",\"room_id\":\"!room:example.org\",\"sender\":\"@alice:example.org\",\"type\":\"m.room.message\",\"origin_server_ts\":1000,\"content\":{\"msgtype\":\"m.text\",\"body\":\"hello\"}}')",
        )
        .await
        .unwrap();

        let since = RoomStreamToken::live(5);
        let now = RoomStreamToken::live(30);
        let (timeline, chunk_start) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(since.clone()),
            now.clone(),
            false,
        )
        .await
        .expect("timeline");

        assert_eq!(
            timeline.events.len(),
            1,
            "a message inside the (since, now] window must come back; an empty \
             timeline means the pagination bounds were not reversed"
        );
        // The chunk start is just before the oldest (only) event, so
        // `compute_state_delta` measures against the right lower bound.
        assert_eq!(chunk_start, RoomStreamToken::live(9));
        // And it must not fall back to `now`, which would make the state
        // window (since, now] and duplicate the timeline's own state events.
        assert_ne!(chunk_start, now);

        // Initial sync: `since` is None, so there is no lower bound and the
        // window runs from `now` all the way back.
        let (initial, _) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            now,
            false,
        )
        .await
        .expect("initial timeline");
        assert_eq!(
            initial.events.len(),
            1,
            "initial /sync must not be empty either (no lower bound)"
        );
    }

    /// `event_format=federation` must serve the raw stored PDU — federation
    /// fields (`auth_events`, `prev_events`, `hashes`, `depth`, `room_id`)
    /// included — while the default client format strips them.
    #[tokio::test]
    async fn federation_event_format_serves_the_raw_pdu() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        seed_event_row(
            &db,
            "$msg",
            "m.room.message",
            None,
            10,
            json!({ "msgtype": "m.text", "body": "hello" }),
        )
        .await;
        db.execute_unprepared(
            "UPDATE event_json SET json = \
             '{\"event_id\":\"$msg\",\"room_id\":\"!room:example.org\",\
             \"sender\":\"@alice:example.org\",\"type\":\"m.room.message\",\
             \"origin_server_ts\":1000,\"content\":{\"msgtype\":\"m.text\",\
             \"body\":\"hello\"},\"depth\":2,\"prev_events\":[\"$join\"],\
             \"auth_events\":[\"$join\"],\"hashes\":{\"sha256\":\"abc\"},\
             \"signatures\":{}}' WHERE event_id = '$msg'",
        )
        .await
        .unwrap();

        let raw = json!({ "event_format": "federation" });
        let filter = FilterCollection::from_raw(
            serde_json::from_value::<FilterDefinition>(raw.clone()).unwrap(),
            &raw,
        );
        let (federation, _) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            Some(RoomStreamToken::live(5)),
            RoomStreamToken::live(30),
            false,
        )
        .await
        .expect("federation timeline");
        let event: Value = serde_json::from_str(federation.events[0].json().get()).unwrap();
        assert_eq!(event["event_id"], json!("$msg"));
        assert_eq!(event["room_id"], json!("!room:example.org"));
        assert_eq!(event["auth_events"], json!(["$join"]));
        assert_eq!(event["hashes"]["sha256"], json!("abc"));

        let (client, _) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(RoomStreamToken::live(5)),
            RoomStreamToken::live(30),
            false,
        )
        .await
        .expect("client timeline");
        let event: Value = serde_json::from_str(client.events[0].json().get()).unwrap();
        assert_eq!(event["event_id"], json!("$msg"));
        assert!(event.get("room_id").is_none());
        assert!(event.get("auth_events").is_none());
    }

    /// A window with nothing in it stays empty and the chunk start falls back
    /// to the *older* bound (the since token), not to `now`.
    #[tokio::test]
    async fn an_empty_sync_window_keeps_the_since_token_as_its_chunk_start() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;

        let since = RoomStreamToken::live(5);
        let now = RoomStreamToken::live(30);
        let (timeline, chunk_start) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(since.clone()),
            now,
            false,
        )
        .await
        .expect("timeline");
        assert!(timeline.events.is_empty());
        assert_eq!(
            chunk_start, since,
            "an empty window reports the since token as its start"
        );
    }

    /// Synapse `JoinedSyncResult.__bool__` (handlers/sync.py:158-167) decides
    /// whether a joined room is emitted at all: `timeline or state or
    /// ephemeral or account_data or sticky` — "nb the notification count does
    /// not, er, count: if there's nothing else in the result, we don't need to
    /// send it". The room is appended only inside `if room_sync or
    /// always_include` (sync.py:2951), and the `unread_notifications` block is
    /// written with explicit zeroes only after that gate (sync.py:2978-2979).
    /// Gating emission on ruma `JoinedRoom::is_empty()` is wrong twice over:
    /// it ANDs in `unread_notifications.is_empty()` (never empty once the
    /// counts are written explicitly) and `Timeline::is_empty` treats a set
    /// `prev_batch` as non-empty — so every joined room was emitted forever.
    #[tokio::test]
    async fn quiet_joined_rooms_are_not_emitted_on_every_sync() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        for room_id in [
            "!quiet:example.org",
            "!push:example.org",
            "!busy:example.org",
        ] {
            seed_room(&db, room_id, "@alice:example.org").await;
            seed_membership(&db, room_id, "@alice:example.org", "$join", "join", 1).await;
        }
        // An `unread_notifications`-only "change": push actions with no
        // timeline event to carry them. Synapse does not send the room for
        // this alone (sync.py:158-167).
        db.execute_unprepared(
            "INSERT INTO event_push_actions (room_id, event_id, user_id, actions, \
             stream_ordering, topological_ordering, notif, highlight, unread, thread_id) \
             VALUES ('!push:example.org', '$n', '@alice:example.org', '[\"notify\"]', \
             5, 5, 1, 0, 1, 'main')",
        )
        .await
        .unwrap();
        // A real timeline event: the room MUST be emitted.
        db.execute_unprepared(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES (1, '$msg', 'm.room.message', '!busy:example.org', 0, 1, 1000, \
             '@alice:example.org', 10, '')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('$msg', '!busy:example.org', '{}', \
             '{\"event_id\":\"$msg\",\"room_id\":\"!busy:example.org\",\"sender\":\"@alice:example.org\",\"type\":\"m.room.message\",\"origin_server_ts\":1000,\"content\":{\"msgtype\":\"m.text\",\"body\":\"hello\"}}')",
        )
        .await
        .unwrap();

        let now = current_stream_token(&ctx).await.unwrap();
        // `since` at the default (all-zero) token: the window still covers
        // every event above, so an omitted `!quiet`/`!push` means "no
        // updates", not "window clipped".
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&StreamToken::default()),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let quiet: OwnedRoomId = "!quiet:example.org".parse().unwrap();
        let push: OwnedRoomId = "!push:example.org".parse().unwrap();
        let busy: OwnedRoomId = "!busy:example.org".parse().unwrap();
        assert!(
            !rooms.join.contains_key(&quiet),
            "a quiet joined room must not be emitted on every /sync"
        );
        assert!(
            !rooms.join.contains_key(&push),
            "an unread_notifications-only change must not emit the room"
        );
        assert!(
            rooms.join.contains_key(&busy),
            "a room with a timeline event must be emitted"
        );

        // The explicit zeroes are still written for a room entry that is
        // built, so a client that clears its badge on an explicit 0 sees the
        // clear once the room IS sent (handlers/sync.py:2978-2979).
        let (entry, _) = generate_joined_room(
            &ctx,
            "@alice:example.org",
            "!quiet:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&StreamToken::default()),
            &now,
            false,
            false,
            false,
            false,
        )
        .await
        .expect("joined room");
        assert_eq!(
            entry.unread_notifications.notification_count,
            Some(ruma::UInt::from(0u32))
        );
        assert_eq!(
            entry.unread_notifications.highlight_count,
            Some(ruma::UInt::from(0u32))
        );
    }

    /// BUG (streamtoken): `push_rules_key` was read from a `stream_sequences`
    /// row named after the `push_rules_stream` TABLE, which no writer ever
    /// allocates from — `get_max_allocated` returns 0 for a missing row, so
    /// the key stayed 0 forever while real ids burned. Push-rule writes
    /// allocate from `PUSH_RULES_STREAM_SEQUENCE`
    /// (`push_rules_stream_sequence`, Synapse `push_rule.py:168`; the token
    /// is fed at `streams/events.py:80` via `get_max_push_rules_stream_id`).
    /// The key must advance when that stream moves.
    #[tokio::test]
    async fn push_rules_key_follows_the_push_rules_stream_sequence() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        let before = current_stream_token(&ctx).await.unwrap();
        assert_eq!(before.push_rules_key, 0, "empty stream starts at 0");

        // The shape of a push-rule write: an id allocated from
        // PUSH_RULES_STREAM_SEQUENCE (crates/shitpost-data/src/repo/push.rs
        // `allocate_push_rules_stream_ids`, the production callers in
        // handlers/push/mod.rs).
        let txn = db.begin().await.unwrap();
        let ids = shitpost_data::repo::push::allocate_push_rules_stream_ids(&txn, 1)
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let after = current_stream_token(&ctx).await.unwrap();
        assert!(
            after.push_rules_key >= ids[0],
            "push_rules_key {} must advance to the allocated id {} — a 0 here \
             means the read is not looking at the push_rules_stream_sequence \
             allocator row",
            after.push_rules_key,
            ids[0]
        );
    }

    /// BUG (streamtoken): `quarantined_media_key` was read from a
    /// `stream_sequences` row named `"quarantined_media_stream"` — neither
    /// `QUARANTINED_MEDIA_SEQUENCE` (`quarantined_media_id_seq`, Synapse
    /// `room.py:193`) nor the `QUARANTINED_MEDIA_STREAM_NAME` watermark — so
    /// no writer could ever move it. The token is fed at
    /// `streams/events.py:88` (`get_quarantined_media_stream_token`,
    /// `room.py:1332-1335`). The key must advance when that stream moves.
    #[tokio::test]
    async fn quarantined_media_key_follows_the_quarantine_sequence() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        let before = current_stream_token(&ctx).await.unwrap();
        assert_eq!(
            before.quarantined_media_key.stream, 0,
            "empty stream starts at 0"
        );

        // The shape of a quarantine write (media.rs `insert_quarantine_changes`):
        // an id allocated from QUARANTINED_MEDIA_SEQUENCE plus a persisted
        // `quarantined_media_changes` row carrying it.
        let txn = db.begin().await.unwrap();
        let ids = shitpost_data::repo::streams::stream_id_alloc::allocate_stream_ids(
            &txn,
            shitpost_data::repo::media::QUARANTINED_MEDIA_SEQUENCE,
            1,
        )
        .await
        .unwrap();
        txn.execute_unprepared(&format!(
            "INSERT INTO quarantined_media_changes \
             (stream_id, instance_name, origin, media_id, quarantined) \
             VALUES ({}, 'master', NULL, 'testmedia', 1)",
            ids[0]
        ))
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let after = current_stream_token(&ctx).await.unwrap();
        assert!(
            after.quarantined_media_key.stream >= ids[0],
            "quarantined_media_key {} must advance to the allocated id {} — a \
             0 here means the read is not looking at the quarantined_media_id_seq \
             allocator (or the quarantined_media_changes rows)",
            after.quarantined_media_key.stream,
            ids[0]
        );
    }

    /// A full-snapshot state group built from `(type, state_key, event_id)`
    /// triples.
    fn state_of(
        entries: &[(&str, &str, &str)],
    ) -> shitpost_core::types::StateMap<ruma::OwnedEventId> {
        let mut out = shitpost_core::types::StateMap::new();
        for (ty, key, id) in entries {
            out.insert(
                ((*ty).to_owned(), (*key).to_owned()),
                (*id).parse().expect("event id"),
            );
        }
        out
    }

    /// Synapse keys the state delta on the ROOM-level token, not the
    /// request's: `_get_room_changes_for_incremental_sync` sets
    /// `since_token=None if newly_joined else since_token` (sync.py:2603-2614)
    /// and `_generate_room_entry` forces
    /// `full_state = room_builder.full_state or newly_joined or
    /// sync_result_builder.full_state` (sync.py:2759-2762), so
    /// `compute_state_delta` takes the `_compute_state_delta_for_full_sync`
    /// branch with `previous_timeline_end={}` (sync.py:1236-1241, 1355-1382).
    /// A just-joined room ships its FULL pre-join state block — the client has
    /// no earlier state to overlay. Keying `empty_linear` and `previous_state`
    /// on the request-level `since` zeroes the block twice over: the join's
    /// single prev is exactly the last event <= since (the linear-unlimited
    /// shortcut, sync.py:1495-1513), and even without it
    /// `previous_state = state_ids_at(since)` already holds the whole room.
    #[tokio::test]
    async fn a_newly_joined_room_ships_the_full_pre_join_state() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@bob:example.org").await;

        // The room's pre-join life: bob joins at s1, name at s10, topic at s20,
        // a message at s40 — every one of them at or before Alice's since=s50.
        seed_event_row(
            &db,
            "$bobjoin",
            "m.room.member",
            Some("@bob:example.org"),
            1,
            json!({"membership": "join"}),
        )
        .await;
        seed_event_row(
            &db,
            "$name",
            "m.room.name",
            Some(""),
            10,
            json!({"name": "big"}),
        )
        .await;
        seed_event_row(
            &db,
            "$topic",
            "m.room.topic",
            Some(""),
            20,
            json!({"topic": "big"}),
        )
        .await;
        seed_event_row(
            &db,
            "$msg",
            "m.room.message",
            None,
            40,
            json!({"msgtype": "m.text", "body": "hi"}),
        )
        .await;
        // Nine more pre-join messages at s41..=s49 so the newly-joined page
        // (sync.py:778-781, unbounded below) truncates at the default
        // `timeline_limit` of 10 and the pre-join state block survives at the
        // timeline's start rather than riding the timeline itself.
        for stream in 41..=49 {
            seed_event_row(
                &db,
                &format!("$f{stream}"),
                "m.room.message",
                None,
                stream,
                json!({ "msgtype": "m.text", "body": format!("f{stream}") }),
            )
            .await;
        }
        // Alice joins at s100 — the only event in the (s50, now] window. Its
        // single prev is `$msg`, the last event at or before s50, so the
        // batch is a linear unlimited chain.
        seed_event_row(
            &db,
            "$join",
            "m.room.member",
            Some("@alice:example.org"),
            100,
            json!({"membership": "join"}),
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO event_edges (event_id, prev_event_id, room_id, is_state) \
             VALUES ('$join', '$msg', '!room:example.org', 1)",
        )
        .await
        .unwrap();

        seed_state_group(
            &db,
            "$bobjoin",
            state_of(&[("m.room.member", "@bob:example.org", "$bobjoin")]),
        )
        .await;
        seed_state_group(
            &db,
            "$name",
            state_of(&[
                ("m.room.member", "@bob:example.org", "$bobjoin"),
                ("m.room.name", "", "$name"),
            ]),
        )
        .await;
        seed_state_group(
            &db,
            "$topic",
            state_of(&[
                ("m.room.member", "@bob:example.org", "$bobjoin"),
                ("m.room.name", "", "$name"),
                ("m.room.topic", "", "$topic"),
            ]),
        )
        .await;
        seed_state_group(
            &db,
            "$msg",
            state_of(&[
                ("m.room.member", "@bob:example.org", "$bobjoin"),
                ("m.room.name", "", "$name"),
                ("m.room.topic", "", "$topic"),
            ]),
        )
        .await;
        for stream in 41..=49 {
            seed_state_group(
                &db,
                &format!("$f{stream}"),
                state_of(&[
                    ("m.room.member", "@bob:example.org", "$bobjoin"),
                    ("m.room.name", "", "$name"),
                    ("m.room.topic", "", "$topic"),
                ]),
            )
            .await;
        }
        seed_state_group(
            &db,
            "$join",
            state_of(&[
                ("m.room.member", "@bob:example.org", "$bobjoin"),
                ("m.room.name", "", "$name"),
                ("m.room.topic", "", "$topic"),
                ("m.room.member", "@alice:example.org", "$join"),
            ]),
        )
        .await;

        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bobjoin",
            "join",
            1,
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            100,
        )
        .await;

        let since = StreamToken {
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = current_stream_token(&ctx).await.unwrap();
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let room: OwnedRoomId = "!room:example.org".parse().unwrap();
        let entry = rooms
            .join
            .get(&room)
            .expect("the just-joined room must be emitted");
        let mut ids = state_ids(&entry.state);
        ids.sort();
        assert_eq!(
            ids,
            vec![
                "$bobjoin".to_owned(),
                "$name".to_owned(),
                "$topic".to_owned()
            ],
            "a just-joined room must ship the whole pre-join state block \
             (sync.py:2603-2614, 2759-2762, 1355-1382) so the client can render \
             the room; the request-level since must not be used for THIS room"
        );
        let timeline_ids: Vec<String> = entry
            .timeline
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        // Synapse `_load_filtered_recents` pages back UNBOUNDED BELOW for a
        // newly joined room (sync.py:778-781) and keeps the newest
        // `timeline_limit` events ending at the join (sync.py:872-881), so
        // the client sees pre-join context and knows to paginate.
        let mut expected: Vec<String> = (41..=49).map(|s| format!("$f{s}")).collect();
        expected.push("$join".to_owned());
        assert_eq!(
            timeline_ids, expected,
            "the just-joined page is the newest `timeline_limit` events ending \
             at the join — 9 pre-join messages plus the join — not the join \
             alone (sync.py:778-781, 805-815)"
        );
        assert!(
            entry.timeline.limited,
            "a just-joined room is limited so the client paginates the gap \
             (sync.py:888-891 `limited or newly_joined_room`)"
        );
    }

    /// Synapse `_load_filtered_recents` learns the room is newly joined and
    /// (1) pages back UNBOUNDED BELOW — `since_key = None` when
    /// `newly_joined_room` (sync.py:778-781), walking back for an initial-ish
    /// page (sync.py:805-815) — and (2) forces `limited` twice:
    /// sync.py:686-690 `potential_recents is None or newly_joined_room or
    /// timeline_limit < len(potential_recents)` and sync.py:888-891
    /// `limited = limited or newly_joined_room or gap_token is not None` with
    /// the comment "to force client to paginate the gap".
    ///
    /// Symptom: Alice's last token is s50, she joins at s100 into a room whose
    /// 20 messages sit at s30..=s49. Synapse returns the newest 10 events
    /// ending at her join (9 pre-join messages plus the join) with
    /// `limited=true` and a `prev_batch` before the oldest, so the client sees
    /// context and knows to paginate. Ours used to return just the join, not
    /// limited.
    #[tokio::test]
    async fn newly_joined_room_pages_back_unbounded_and_forces_limited() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        for stream in 30..=49 {
            seed_event_row(
                &db,
                &format!("$m{stream}"),
                "m.room.message",
                None,
                stream,
                json!({ "msgtype": "m.text", "body": format!("m{stream}") }),
            )
            .await;
        }
        seed_event_row(
            &db,
            "$join",
            "m.room.member",
            Some("@alice:example.org"),
            100,
            json!({"membership": "join"}),
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            100,
        )
        .await;

        let since = StreamToken {
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = current_stream_token(&ctx).await.unwrap();
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");
        let room: OwnedRoomId = "!room:example.org".parse().unwrap();
        let entry = rooms
            .join
            .get(&room)
            .expect("the just-joined room must be emitted");
        let timeline_ids: Vec<String> = entry
            .timeline
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        let mut expected: Vec<String> = (41..=49).map(|s| format!("$m{s}")).collect();
        expected.push("$join".to_owned());
        assert_eq!(
            timeline_ids, expected,
            "the just-joined page backfills UNBOUNDED BELOW and keeps the \
             newest timeline_limit events ending at the join (sync.py:778-781, \
             805-815) — 9 pre-join messages plus the join, not the join alone"
        );
        assert!(
            entry.timeline.limited,
            "a just-joined room is limited so the client paginates the gap \
             (sync.py:686-690, 888-891)"
        );
        assert!(
            entry.timeline.prev_batch.is_some(),
            "the client needs a prev_batch before the oldest returned event"
        );

        // The `limited` force also survives a page that FITS the limit: the
        // retry loop overwrites `limited` with the raw batch's flag, and
        // sync.py:888-891 ORs `newly_joined_room` back in.
        let raw = json!({ "room": { "timeline": { "limit": 30 } } });
        let definition: FilterDefinition =
            serde_json::from_value(raw.clone()).expect("filter definition");
        let filter = FilterCollection::from_raw(definition, &raw);
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter,
            Some(&since),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");
        let entry = rooms
            .join
            .get(&room)
            .expect("the just-joined room must be emitted");
        assert_eq!(
            entry.timeline.events.len(),
            21,
            "the widened limit fits the whole room"
        );
        assert!(
            entry.timeline.limited,
            "even a full page is limited for a NEWLY JOINED room \
             (sync.py:888-891 `limited or newly_joined_room`)"
        );
    }

    /// Synapse computes `newly_joined` for rooms we joined at some point since
    /// the last sync EVEN IF we have since left ("We want to figure out if we
    /// joined the room at some point since the last sync (even if we have
    /// since left). This is to make sure we do send down the room, and with
    /// full state, where necessary", sync.py:2428-2431), and the archived
    /// `RoomSyncResultBuilder` reads the SAME flag (sync.py:2563) so
    /// `_generate_room_entry` forces
    /// `full_state = room_builder.full_state or newly_joined or sync_result_builder.full_state`
    /// (sync.py:2759-2762). A join-then-leave in one window must therefore
    /// ship the room-level FULL state on the leave entry — the client never
    /// saw the room before — not a delta keyed at the request's since.
    ///
    /// WHAT THIS GUARDS (both halves, deliberately):
    /// 1. `newly_joined_rooms` itself must contain the join-then-leave room —
    ///    the departed loop (sync.py:2450-2461) that the presence fanout
    ///    unions `get_users_in_room` over (sync.py:2180-2183). Revert that
    ///    loop and the set assertion below fails.
    /// 2. The leave entry must carry the full pre-join state. NOTE this
    ///    half alone is NOT fix-dependent on the departed loop: the leave
    ///    loop in `generate_rooms` recomputes the flag with its own
    ///    `newly_joined_before_leave` compensation (sync.py:2428-2431), so
    ///    the end-to-end state assertion survives a revert of EITHER path
    ///    and only fails when both are gone. That is why the set assertion
    ///    is here — without it this test is vacuous for the departed-loop
    ///    fix it was written to regress.
    #[tokio::test]
    async fn join_then_leave_in_one_window_forces_full_state_on_the_leave() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;

        // Pre-join room state at s1..=s3, then 20 messages at s30..=s49 so the
        // page truncates and the pre-join state lands in `state`, not in the
        // timeline. Alice joins at s60 and leaves at s100 — one window.
        seed_event_row(
            &db,
            "$create",
            "m.room.create",
            Some(""),
            1,
            json!({"creator": "@alice:example.org", "room_version": "10"}),
        )
        .await;
        seed_event_row(
            &db,
            "$name",
            "m.room.name",
            Some(""),
            2,
            json!({"name": "big"}),
        )
        .await;
        seed_event_row(
            &db,
            "$topic",
            "m.room.topic",
            Some(""),
            3,
            json!({"topic": "big"}),
        )
        .await;
        for stream in 30..=49 {
            seed_event_row(
                &db,
                &format!("$m{stream}"),
                "m.room.message",
                None,
                stream,
                json!({ "msgtype": "m.text", "body": format!("m{stream}") }),
            )
            .await;
        }
        seed_event_row(
            &db,
            "$join",
            "m.room.member",
            Some("@alice:example.org"),
            60,
            json!({"membership": "join"}),
        )
        .await;
        seed_event_row(
            &db,
            "$leave",
            "m.room.member",
            Some("@alice:example.org"),
            100,
            json!({"membership": "leave"}),
        )
        .await;

        let pre_join = || {
            state_of(&[
                ("m.room.create", "", "$create"),
                ("m.room.name", "", "$name"),
                ("m.room.topic", "", "$topic"),
            ])
        };
        seed_state_group(
            &db,
            "$create",
            state_of(&[("m.room.create", "", "$create")]),
        )
        .await;
        seed_state_group(
            &db,
            "$name",
            state_of(&[
                ("m.room.create", "", "$create"),
                ("m.room.name", "", "$name"),
            ]),
        )
        .await;
        seed_state_group(
            &db,
            "$topic",
            state_of(&[
                ("m.room.create", "", "$create"),
                ("m.room.name", "", "$name"),
                ("m.room.topic", "", "$topic"),
            ]),
        )
        .await;
        for stream in 30..=49 {
            seed_state_group(&db, &format!("$m{stream}"), pre_join()).await;
        }
        let mut at_join = pre_join();
        at_join.insert(
            ("m.room.member".to_owned(), "@alice:example.org".to_owned()),
            "$join".parse().expect("event id"),
        );
        seed_state_group(&db, "$join", at_join).await;
        let mut at_leave = pre_join();
        at_leave.insert(
            ("m.room.member".to_owned(), "@alice:example.org".to_owned()),
            "$leave".parse().expect("event id"),
        );
        seed_state_group(&db, "$leave", at_leave).await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$leave",
            "leave",
            100,
        )
        .await;

        let since = StreamToken {
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = current_stream_token(&ctx).await.unwrap();
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let room: OwnedRoomId = "!room:example.org".parse().unwrap();
        let newly_joined =
            newly_joined_rooms(&ctx, "@alice:example.org", &RoomStreamToken::live(50))
                .await
                .expect("newly_joined_rooms");
        assert!(
            newly_joined.iter().any(|r| r == "!room:example.org"),
            "a join-then-leave in one window is NEWLY JOINED for the presence \
             fanout too — `newly_joined_rooms` must carry it (sync.py:2428-2431, \
             2450-2461) so `_generate_sync_entry_for_presence` unions \
             `get_users_in_room` over it (sync.py:2180-2183); got {newly_joined:?}"
        );
        let entry = rooms
            .leave
            .get(&room)
            .expect("the join-then-leave room must be emitted");
        let mut ids = state_ids(&entry.state);
        ids.sort();
        assert_eq!(
            ids,
            vec![
                "$create".to_owned(),
                "$name".to_owned(),
                "$topic".to_owned()
            ],
            "a join-then-leave in one window is NEWLY JOINED for the archived \
             entry (sync.py:2428-2431, 2563) and gets the forced room-level \
             full_state (sync.py:2759-2762): the whole pre-join state block, \
             not a delta keyed at the request's since"
        );
    }

    /// Synapse `ArchivedSyncResult.__bool__` (handlers/sync.py:170-180) is
    /// `bool(self.timeline or self.state or self.account_data)` where
    /// `TimelineBatch.__bool__` (sync.py:133-137) is `bool(self.events)` —
    /// `limited` / `prev_batch` alone do not count. ruma's
    /// `LeftRoom::is_empty` instead treats a set `prev_batch` as non-empty,
    /// so gating on it emits EVERY left room on EVERY /sync with an empty
    /// page and a dangling `prev_batch`.
    ///
    /// TWO rooms, one per guard, because a single quiet old room is caught by
    /// EITHER guard and therefore discriminates NEITHER in isolation:
    /// - `!room` left at s10 (before the since token at s50) and then moved
    ///   room account data at s60. Only the leave-before-since bail
    ///   (sync.py:2532-2536) drops it — revert that `continue` alone and the
    ///   account-data block emits the room.
    /// - `!quiet` left at s60 (inside the window) with a content-empty entry
    ///   (the `m.room.message` timeline allowlist drops the leave event,
    ///   Synapse's empty-linear state shortcut at sync.py:1487-1511 keeps the
    ///   state delta empty, no room account data). Only
    ///   `left_room_has_updates` drops it — revert that gate to ruma
    ///   `LeftRoom::is_empty` alone and the dangling `prev_batch` emits it.
    #[tokio::test]
    async fn quiet_left_room_is_not_emitted_on_every_sync() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_room(&db, "!quiet:example.org", "@alice:example.org").await;
        seed_event_row(
            &db,
            "$create",
            "m.room.create",
            Some(""),
            1,
            json!({"creator": "@alice:example.org", "room_version": "10"}),
        )
        .await;
        // Alice left at s10 — long BEFORE the since token at s50.
        seed_event_row(
            &db,
            "$leave",
            "m.room.member",
            Some("@alice:example.org"),
            10,
            json!({"membership": "leave"}),
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$leave",
            "leave",
            10,
        )
        .await;
        // ...but room account data moved at s60, INSIDE the window: without
        // the leave-before-since bail the archived entry would carry it and
        // `ArchivedSyncResult.__bool__` would be true (sync.py:170-180).
        db.execute_unprepared(
            "INSERT INTO room_account_data (user_id, room_id, account_data_type, stream_id, \
             content, instance_name) \
             VALUES ('@alice:example.org', '!room:example.org', 'm.fully_read', 60, \
             '{\"event_id\":\"$create\"}', 'master')",
        )
        .await
        .unwrap();
        // The quiet room: left INSIDE the window, so the bail never fires,
        // and its archived entry is content-empty — the timeline allowlist
        // drops the leave event and the empty-linear shortcut keeps the state
        // delta empty (sync.py:1487-1511: an empty unlimited batch returns
        // `{}` state), so only `left_room_has_updates` stands between the
        // entry and ruma's `prev_batch`-non-empty `is_empty`.
        seed_event_row_in(
            &db,
            "!quiet:example.org",
            "@alice:example.org",
            "$qleave",
            "m.room.member",
            Some("@alice:example.org"),
            60,
            json!({"membership": "leave"}),
        )
        .await;
        seed_membership(
            &db,
            "!quiet:example.org",
            "@alice:example.org",
            "$qleave",
            "leave",
            60,
        )
        .await;

        let raw = json!({ "room": { "timeline": { "types": ["m.room.message"] } } });
        let definition: FilterDefinition =
            serde_json::from_value(raw.clone()).expect("filter definition");
        let filter = FilterCollection::from_raw(definition, &raw);
        let since = StreamToken {
            room_key: RoomStreamToken::live(50),
            account_data_key: 50,
            ..Default::default()
        };
        let now = StreamToken {
            room_key: RoomStreamToken::live(100),
            account_data_key: 100,
            ..Default::default()
        };
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter,
            Some(&since),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        assert!(
            rooms.leave.is_empty(),
            "both left rooms must be dropped, each by its own guard: the \
             pre-since leave by the sync.py:2532-2536 bail (its s60 account \
             data must not resurface it) and the in-window quiet leave by \
             `ArchivedSyncResult.__bool__` (sync.py:170-180) — ruma \
             `LeftRoom::is_empty` would emit the latter on its `prev_batch` \
             alone; got {:?}",
            rooms.leave.keys().collect::<Vec<_>>()
        );
    }

    /// Synapse clips BOTH the timeline and the state delta at the departure:
    /// `leave_token = leave_position.to_room_stream_token()` is passed as
    /// `upto_token=leave_token, end_token=leave_token` (sync.py:2542-2567
    /// incremental, 2700-2712 initial). A room renamed AFTER the user left
    /// must not leak that rename — or any post-leave message — into
    /// `rooms.leave`.
    #[tokio::test]
    async fn left_room_state_and_timeline_stop_at_the_departure() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;

        // Alice is kicked at stream 100.
        seed_event_row(
            &db,
            "$nameold",
            "m.room.name",
            Some(""),
            10,
            json!({"name": "old"}),
        )
        .await;
        seed_event_row(
            &db,
            "$leave",
            "m.room.member",
            Some("@alice:example.org"),
            100,
            json!({"membership": "leave"}),
        )
        .await;
        seed_state_group(
            &db,
            "$nameold",
            state_of(&[("m.room.name", "", "$nameold")]),
        )
        .await;
        seed_state_group(
            &db,
            "$leave",
            state_of(&[
                ("m.room.name", "", "$nameold"),
                ("m.room.member", "@alice:example.org", "$leave"),
            ]),
        )
        .await;

        // AFTER the departure: a rename at stream 120, then 30 messages.
        seed_event_row(
            &db,
            "$namenew",
            "m.room.name",
            Some(""),
            120,
            json!({"name": "new"}),
        )
        .await;
        seed_state_group(
            &db,
            "$namenew",
            state_of(&[
                ("m.room.name", "", "$namenew"),
                ("m.room.member", "@alice:example.org", "$leave"),
            ]),
        )
        .await;
        for i in 1..=30i64 {
            let id = format!("$msg{i}");
            seed_event_row(
                &db,
                &id,
                "m.room.message",
                None,
                120 + i,
                json!({"msgtype": "m.text", "body": "after the leave"}),
            )
            .await;
            seed_state_group(
                &db,
                &id,
                state_of(&[
                    ("m.room.name", "", "$namenew"),
                    ("m.room.member", "@alice:example.org", "$leave"),
                ]),
            )
            .await;
        }

        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$leave",
            "leave",
            100,
        )
        .await;

        let since = StreamToken {
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = current_stream_token(&ctx).await.unwrap();
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let room: OwnedRoomId = "!room:example.org".parse().unwrap();
        let entry = rooms.leave.get(&room).expect("the leave must be emitted");
        let state_ids_in_leave = state_ids(&entry.state);
        assert!(
            !state_ids_in_leave.contains(&"$namenew".to_owned()),
            "the rename at stream 120 is AFTER the departure at stream 100 and \
             must not leak into rooms.leave state (sync.py:2542-2567, 2700-2712: \
             end_token=leave_token); got {state_ids_in_leave:?}"
        );
        let timeline_ids: Vec<String> = entry
            .timeline
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        for id in &timeline_ids {
            assert!(
                !id.starts_with("$msg"),
                "post-leave messages must not leak into the leave timeline \
                 (upto_token=leave_token, sync.py:2566); got {timeline_ids:?}"
            );
        }
        assert!(
            timeline_ids.contains(&"$leave".to_owned()),
            "the timeline must stop AT the departure — the leave event itself \
             belongs to it; got {timeline_ids:?}"
        );
    }

    /// [`seed_event_row`] for an arbitrary room and sender — the initial-sync
    /// leave gate has to tell a kick (sender != the user) from a voluntary
    /// leave (sync.py:2688-2696), which needs a departure event whose sender
    /// is someone else.
    #[allow(clippy::too_many_arguments)]
    async fn seed_event_row_in(
        db: &DatabaseConnection,
        room_id: &str,
        sender: &str,
        id: &str,
        ty: &str,
        state_key: Option<&str>,
        stream: i64,
        content: Value,
    ) {
        let key_sql = match state_key {
            Some(key) => format!("'{key}'"),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES ({stream}, '{id}', '{ty}', '{room_id}', 0, 1, 1000, \
             '{sender}', {stream}, {key_sql})"
        ))
        .await
        .unwrap();
        let mut json = json!({
            "event_id": id,
            "room_id": room_id,
            "sender": sender,
            "type": ty,
            "origin_server_ts": 1000,
            "content": content,
        });
        if let Some(key) = state_key {
            json["state_key"] = json!(key);
        }
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('{id}', '{room_id}', '{{}}', '{}')",
            json.to_string().replace('\'', "''")
        ))
        .await
        .unwrap();
    }

    /// One departed-room fixture: a create, a message and Alice's departure
    /// (`ban` / a kick's `leave` / a voluntary `leave`) at `base + {1, 5, 10}`,
    /// with a full state snapshot on the departure event. `base` keeps the
    /// globally-unique `events.stream_ordering` disjoint across rooms.
    async fn seed_departure(
        db: &DatabaseConnection,
        room_id: &str,
        prefix: &str,
        sender: &str,
        membership: &str,
        base: i64,
    ) {
        let create = format!("${prefix}.create");
        let msg = format!("${prefix}.msg");
        let leave = format!("${prefix}.leave");
        seed_event_row_in(
            db,
            room_id,
            sender,
            &create,
            "m.room.create",
            Some(""),
            base + 1,
            json!({"creator": sender, "room_version": "10"}),
        )
        .await;
        seed_event_row_in(
            db,
            room_id,
            sender,
            &msg,
            "m.room.message",
            None,
            base + 5,
            json!({"msgtype": "m.text", "body": "hi"}),
        )
        .await;
        seed_event_row_in(
            db,
            room_id,
            sender,
            &leave,
            "m.room.member",
            Some("@alice:example.org"),
            base + 10,
            json!({"membership": membership}),
        )
        .await;
        // The lookup is `event_to_state_groups` by event id, so the shared
        // `seed_state_group` helper (whose room literal is fixed) is fine.
        seed_state_group(
            db,
            &leave,
            state_of(&[
                ("m.room.create", "", create.as_str()),
                ("m.room.member", "@alice:example.org", leave.as_str()),
            ]),
        )
        .await;
        seed_membership(
            db,
            room_id,
            "@alice:example.org",
            &leave,
            membership,
            base + 10,
        )
        .await;
    }

    /// Synapse `_get_room_changes_for_incremental_sync` bails on a leave that
    /// predates the since token — "If the leave event happened before the
    /// since token then we bail" (sync.py:2532-2536,
    /// `not leave_position.persisted_after(since_token.room_key)`, i.e.
    /// `leave_position.stream <= since.room_key.stream`). The room is not
    /// built at all, so `full_state=true` and a room account-data / tag move
    /// inside the window must NOT resurface it: Synapse only builds archived
    /// entries for rooms with a membership CHANGE in the window
    /// (sync.py:2413-2461, `get_membership_changes_for_user` at 1923-1926).
    #[tokio::test]
    async fn old_left_room_bails_on_the_since_token_even_with_full_state() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_event_row(
            &db,
            "$create",
            "m.room.create",
            Some(""),
            1,
            json!({"creator": "@alice:example.org", "room_version": "10"}),
        )
        .await;
        // Alice left at s30 — BEFORE the since token at s50. The room carries
        // state, so a `full_state` request would otherwise force a non-empty
        // `state` block and trip `ArchivedSyncResult.__bool__`.
        seed_event_row(
            &db,
            "$leave",
            "m.room.member",
            Some("@alice:example.org"),
            30,
            json!({"membership": "leave"}),
        )
        .await;
        seed_state_group(
            &db,
            "$leave",
            state_of(&[
                ("m.room.create", "", "$create"),
                ("m.room.member", "@alice:example.org", "$leave"),
            ]),
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$leave",
            "leave",
            30,
        )
        .await;

        let since = StreamToken {
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = current_stream_token(&ctx).await.unwrap();
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            Some(&since),
            &now,
            false,
            true,
            false,
        )
        .await
        .expect("rooms");

        assert!(
            rooms.leave.is_empty(),
            "the leave landed at stream 30, before the since token at 50: \
             sync.py:2532-2536 bails before the archived entry is built, so \
             `full_state=true` must not resurface the room (ours emitted it \
             on the forced state block alone); got {:?}",
            rooms.leave.keys().collect::<Vec<_>>()
        );
    }

    /// Synapse `_get_room_changes_for_initial_sync` (sync.py:2688-2703):
    /// "Always send down rooms we were banned from or kicked from." The
    /// `include_leave` gate (`if not sync_config.filter_collection.include_leave:
    /// if event.membership == Membership.LEAVE: if user_id == event.sender:
    /// continue`, sync.py:2695-2697) applies ONLY to a voluntary leave — and
    /// sync.py:2695 is its only xref, so the incremental path never reads it.
    /// The archived builder on this path carries `full_state=True`
    /// (sync.py:2700-2703).
    #[tokio::test]
    async fn initial_sync_ships_bans_and_kicks_under_the_default_filter() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!ban:example.org", "@bob:example.org").await;
        seed_room(&db, "!kick:example.org", "@bob:example.org").await;
        seed_room(&db, "!voluntary:example.org", "@alice:example.org").await;
        // Bob bans Alice, Bob kicks Alice, Alice leaves on her own — all
        // BEFORE her first /sync.
        seed_departure(&db, "!ban:example.org", "ban", "@bob:example.org", "ban", 0).await;
        seed_departure(
            &db,
            "!kick:example.org",
            "kick",
            "@bob:example.org",
            "leave",
            100,
        )
        .await;
        seed_departure(
            &db,
            "!voluntary:example.org",
            "vol",
            "@alice:example.org",
            "leave",
            200,
        )
        .await;

        let now = current_stream_token(&ctx).await.unwrap();
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            // The default filter: `include_leave` is false.
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let ban: OwnedRoomId = "!ban:example.org".parse().unwrap();
        let kick: OwnedRoomId = "!kick:example.org".parse().unwrap();
        let voluntary: OwnedRoomId = "!voluntary:example.org".parse().unwrap();
        let ban_entry = rooms
            .leave
            .get(&ban)
            .expect("a ban must be sent on initial sync (sync.py:2688-2696)");
        let kick_entry = rooms
            .leave
            .get(&kick)
            .expect("a kick must be sent on initial sync (sync.py:2688-2696)");
        for (label, entry) in [("ban", ban_entry), ("kick", kick_entry)] {
            assert!(
                !entry.timeline.events.is_empty() || !entry.state.is_empty(),
                "the {label} entry is built with full_state=True \
                 (sync.py:2700-2703) and must carry its state at the departure"
            );
        }
        assert!(
            !rooms.leave.contains_key(&voluntary),
            "a voluntary leave is skipped on initial sync unless include_leave \
             is set (sync.py:2695-2697); got {:?}",
            rooms.leave.keys().collect::<Vec<_>>()
        );
    }

    /// Synapse `FilterCollection.filter_room_ephemeral` (api/filtering.py:
    /// 270-273) runs `Filter._check` over every EDU — including the
    /// `room.ephemeral` section's own `org.matrix.labels` / `not_labels`
    /// matchers (filtering.py:205-208, 349-350, 422, 446-456). A labels rule
    /// on the ephemeral section must drop an unlabelled `m.receipt`, not be
    /// silently ignored.
    /// MSC4354 sticky events are delivered outside the timeline page with a
    /// positive remaining TTL, deduped against timeline IDs.
    #[tokio::test]
    async fn sticky_events_are_emitted_outside_the_timeline_with_remaining_ttl() {
        let db = test_db().await;
        let mut ctx = test_ctx(db.clone()).await;
        ctx.config.msc4354_enabled = true;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_event_row(
            &db,
            "$sticky",
            "m.room.message",
            None,
            5,
            json!({"body": "hello", "msgtype": "m.text"}),
        )
        .await;
        let now = shitpost_data::repo::auth::now_ms();
        db.execute_unprepared(&format!(
            "INSERT INTO sticky_events (event_id, room_id, stream_ordering, start_ts, expires_ts) \
             VALUES ('$sticky', '!room:example.org', 5, 1000, {})",
            now + 60_000,
        ))
        .await
        .unwrap();

        let sticky =
            generate_room_sticky(&ctx, "@alice:example.org", "!room:example.org", &[], None)
                .await
                .unwrap();
        assert_eq!(sticky.events.len(), 1);
        let json: Value = serde_json::from_str(sticky.events[0].json().get()).unwrap();
        assert!(
            json["unsigned"]["msc4354_sticky_duration_ttl_ms"]
                .as_i64()
                .unwrap()
                > 0
        );

        let timeline = vec![raw_of(&json!({"event_id": "$sticky"})).unwrap()];
        let deduped = generate_room_sticky(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &timeline,
            None,
        )
        .await
        .unwrap();
        assert!(deduped.events.is_empty());
    }

    #[tokio::test]
    async fn ephemeral_section_labels_filter_drops_unlabelled_edus() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // One receipt in the window, which `generate_room_ephemeral` emits as
        // a single `m.receipt` EDU (Synapse `receipt_edu`).
        db.execute_unprepared(
            "INSERT INTO receipts_linearized (stream_id, room_id, receipt_type, user_id, \
             event_id, event_stream_ordering, thread_id, data, instance_name) \
             VALUES (1, '!room:example.org', 'm.read', '@alice:example.org', '$msg', 10, \
             '', '{}', 'master')",
        )
        .await
        .unwrap();
        let now = StreamToken {
            receipt_key: MultiWriterStreamToken {
                stream: 100,
                instance_map: BTreeMap::new(),
            },
            ..Default::default()
        };

        let unfiltered = generate_room_ephemeral(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
        )
        .await
        .expect("ephemeral");
        assert_eq!(
            unfiltered.events.len(),
            1,
            "the seeded receipt must be emitted when no labels rule is set"
        );

        // Synapse reads the labels rule off `room.ephemeral` (api/filtering.py
        // 207, 349) — the receipt carries none, so `org.matrix.labels:["pin"]`
        // drops it.
        let raw = json!({ "room": { "ephemeral": { "org.matrix.labels": ["pin"] } } });
        let filter = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let filtered = generate_room_ephemeral(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
            false,
        )
        .await
        .expect("ephemeral");
        assert!(
            filtered.events.is_empty(),
            "room.ephemeral org.matrix.labels must drop an unlabelled EDU \
             (filtering.py:270-273, 446-456); got {:?}",
            filtered.events.len()
        );

        // `not_labels` keeps it — the rule runs per section, not as a blanket
        // "any labels filter empties the block".
        let raw = json!({ "room": { "ephemeral": { "org.matrix.not_labels": ["pin"] } } });
        let filter = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let kept = generate_room_ephemeral(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
            false,
        )
        .await
        .expect("ephemeral");
        assert_eq!(kept.events.len(), 1);
    }

    /// Another user's `m.read.private` receipt must not be disclosed to this
    /// recipient (Synapse `ReceiptEventSource.filter_out_private_receipts`);
    /// its owner still sees it.
    #[tokio::test]
    async fn private_receipts_only_reach_their_owner() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO receipts_linearized (stream_id, room_id, receipt_type, user_id, \
             event_id, event_stream_ordering, thread_id, data, instance_name) \
             VALUES (1, '!room:example.org', 'm.read', '@bob:example.org', '$public', 10, \
             '', '{}', 'master'), \
             (2, '!room:example.org', 'm.read.private', '@bob:example.org', '$private', 11, \
             '', '{}', 'master')",
        )
        .await
        .unwrap();
        let now = StreamToken {
            receipt_key: MultiWriterStreamToken {
                stream: 100,
                instance_map: BTreeMap::new(),
            },
            ..Default::default()
        };
        let for_user = |user: &'static str| {
            let ctx = &ctx;
            let now = &now;
            async move {
                generate_room_ephemeral(
                    ctx,
                    user,
                    "!room:example.org",
                    &FilterCollection::new(FilterDefinition::default()),
                    None,
                    now,
                    false,
                )
                .await
                .expect("ephemeral")
            }
        };
        let events_of = |ephemeral: &Ephemeral| -> Vec<Value> {
            ephemeral
                .events
                .iter()
                .map(|raw| serde_json::from_str(raw.json().get()).unwrap())
                .collect()
        };

        let alice = events_of(&for_user("@alice:example.org").await);
        assert_eq!(alice.len(), 1);
        assert!(alice[0]["content"].get("$public").is_some());
        assert!(
            alice[0]["content"].get("$private").is_none(),
            "another user's private receipt leaked: {}",
            alice[0]
        );

        let bob = events_of(&for_user("@bob:example.org").await);
        assert_eq!(bob.len(), 1);
        assert!(bob[0]["content"].get("$public").is_some());
        assert!(
            bob[0]["content"].get("$private").is_some(),
            "the owner must see their private receipt: {}",
            bob[0]
        );
    }

    /// Synapse `FilterCollection.filter_room_account_data`
    /// (api/filtering.py:275-278) runs `Filter._check` over every room
    /// account-data blob, including the `room.account_data` section's own
    /// `org.matrix.labels` matchers (filtering.py:208, 349-350, 422).
    #[tokio::test]
    async fn account_data_section_labels_filter_drops_unlabelled_blobs() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO room_account_data (user_id, room_id, account_data_type, stream_id, \
             content, instance_name) \
             VALUES ('@alice:example.org', '!room:example.org', 'm.fully_read', 1, \
             '{\"event_id\":\"$e\"}', 'master')",
        )
        .await
        .unwrap();
        let now = StreamToken {
            account_data_key: 100,
            ..Default::default()
        };

        let unfiltered = generate_room_account_data(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
        )
        .await
        .expect("account data");
        assert_eq!(
            unfiltered.events.len(),
            1,
            "the seeded m.fully_read must be emitted when no labels rule is set"
        );

        let raw = json!({ "room": { "account_data": { "org.matrix.labels": ["pin"] } } });
        let filter = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let filtered = generate_room_account_data(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
        )
        .await
        .expect("account data");
        assert!(
            filtered.events.is_empty(),
            "room.account_data org.matrix.labels must drop an unlabelled blob \
             (filtering.py:275-278, 446-456); got {:?}",
            filtered.events.len()
        );

        let raw = json!({ "room": { "account_data": { "org.matrix.not_labels": ["pin"] } } });
        let filter = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let kept = generate_room_account_data(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
        )
        .await
        .expect("account data");
        assert_eq!(kept.events.len(), 1);
    }

    /// Synapse `filter_room_ephemeral` (api/filtering.py:266-270) runs the
    /// FULL `Filter._check` over every EDU — not just the MSC2326 labels
    /// matchers. A `{"room":{"ephemeral":{"types":["m.receipt"]}}}` rule must
    /// drop a non-matching `m.receipt`-less EDU; before, only `apply_labels_filter_json`
    /// ran here and the section's `types` allowlist was dead, so the EDU
    /// leaked and the room stayed in the sync (Synapse drops the EDU, and
    /// with it the room's ephemeral block).
    #[tokio::test]
    async fn ephemeral_section_types_filter_drops_a_non_matching_edu() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // One `m.receipt` EDU in the window.
        db.execute_unprepared(
            "INSERT INTO receipts_linearized (stream_id, room_id, receipt_type, user_id, \
             event_id, event_stream_ordering, thread_id, data, instance_name) \
             VALUES (1, '!room:example.org', 'm.read', '@alice:example.org', '$msg', 10, \
             '', '{}', 'master')",
        )
        .await
        .unwrap();
        let now = StreamToken {
            receipt_key: MultiWriterStreamToken {
                stream: 100,
                instance_map: BTreeMap::new(),
            },
            ..Default::default()
        };

        // `types: ["m.typing"]` must drop the `m.receipt` EDU
        // (Synapse `_check_fields`, api/filtering.py:421, 446-456).
        // The typed fields come from the decoded definition, so decode the
        // raw body like `resolve` does — `FilterDefinition::default()` would
        // leave `types` unset.
        let collection = |raw: Value| {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };
        let filter = collection(json!({ "room": { "ephemeral": { "types": ["m.typing"] } } }));
        let filtered = generate_room_ephemeral(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
            false,
        )
        .await
        .expect("ephemeral");
        assert!(
            filtered.events.is_empty(),
            "room.ephemeral types:[\"m.typing\"] must drop an m.receipt EDU \
             (filtering.py:266-270, 421); got {:?}",
            filtered
                .events
                .iter()
                .map(|raw| raw.json().get().to_owned())
                .collect::<Vec<_>>()
        );

        // The matching type is kept — the rule is an allowlist, not a
        // blanket reject.
        let filter = collection(json!({ "room": { "ephemeral": { "types": ["m.receipt"] } } }));
        let kept = generate_room_ephemeral(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
            false,
        )
        .await
        .expect("ephemeral");
        assert_eq!(kept.events.len(), 1);
    }

    /// Synapse `filter_room_account_data` (api/filtering.py:271-278) runs the
    /// FULL `Filter._check` over every room account-data blob. A
    /// `{"room":{"account_data":{"types":["m.tag"]}}}` rule must drop a
    /// non-matching `m.fully_read` blob; before, only `apply_labels_filter_json`
    /// ran here and the section's `types` allowlist was dead.
    #[tokio::test]
    async fn account_data_section_types_filter_drops_a_non_matching_blob() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO room_account_data (user_id, room_id, account_data_type, stream_id, \
             content, instance_name) \
             VALUES ('@alice:example.org', '!room:example.org', 'm.fully_read', 1, \
             '{\"event_id\":\"$e\"}', 'master')",
        )
        .await
        .unwrap();
        let now = StreamToken {
            account_data_key: 100,
            ..Default::default()
        };

        // `types: ["m.tag"]` must drop the `m.fully_read` blob
        // (Synapse `_check_fields`, api/filtering.py:421, 446-456).
        // The typed fields come from the decoded definition, so decode the
        // raw body like `resolve` does — `FilterDefinition::default()` would
        // leave `types` unset.
        let collection = |raw: Value| {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };
        let filter = collection(json!({ "room": { "account_data": { "types": ["m.tag"] } } }));
        let filtered = generate_room_account_data(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
        )
        .await
        .expect("account data");
        assert!(
            filtered.events.is_empty(),
            "room.account_data types:[\"m.tag\"] must drop an m.fully_read blob \
             (filtering.py:271-278, 421); got {:?}",
            filtered
                .events
                .iter()
                .map(|raw| raw.json().get().to_owned())
                .collect::<Vec<_>>()
        );

        // The matching type is kept.
        let filter =
            collection(json!({ "room": { "account_data": { "types": ["m.fully_read"] } } }));
        let kept = generate_room_account_data(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            &now,
        )
        .await
        .expect("account data");
        assert_eq!(kept.events.len(), 1);
    }

    /// Synapse `_load_filtered_recents` (handlers/sync.py:767-768, 781-881)
    /// over-fetches `load_limit = max(limit * 2, 10)` raw events and RETRIES
    /// up to 5 times to FILL the page after `filter_room_timeline` (labels
    /// included). The symptom: the newest 20 events unlabelled, the 10 older
    /// ones carrying `pin`, `timeline.limit=10` with
    /// `org.matrix.labels=["pin"]` — Synapse walks back and returns the 10
    /// pinned events, while fetching only the newest raw window returns an
    /// empty timeline.
    #[tokio::test]
    async fn timeline_labels_over_fetch_fills_the_page_from_older_events() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // Streams 1..=10 carry `pin`; streams 11..=30 are unlabelled, so the
        // NEWEST 20 events are the unlabelled ones.
        for stream in 1..=30 {
            let id = format!("$e{stream}");
            seed_event_row(
                &db,
                &id,
                "m.room.message",
                None,
                stream,
                json!({ "msgtype": "m.text", "body": id }),
            )
            .await;
        }
        for stream in 1..=10 {
            db.execute_unprepared(&format!(
                "INSERT INTO event_labels (event_id, label, room_id, topological_ordering) \
                 VALUES ('$e{stream}', 'pin', '!room:example.org', {stream})"
            ))
            .await
            .unwrap();
        }

        let raw = json!({ "room": { "timeline": { "limit": 10, "org.matrix.labels": ["pin"] } } });
        let filter = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let (timeline, _chunk) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            Some(RoomStreamToken::live(0)),
            RoomStreamToken::live(30),
            false,
        )
        .await
        .expect("timeline");

        let ids: Vec<String> = timeline
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        assert_eq!(
            ids.len(),
            10,
            "the over-fetch retry loop must walk back and fill the page with \
             the 10 pinned events (sync.py:767-768, 781-881); an empty or \
             short timeline means only the newest raw window was fetched: \
             {ids:?}"
        );
        let expected: Vec<String> = (1..=10).map(|s| format!("$e{s}")).collect();
        assert_eq!(ids, expected, "the page is the 10 pinned events");
    }

    /// Negative labels use the same bounded over-fetch loop as positive ones:
    /// a newest raw window full of excluded events must not produce an empty
    /// timeline while older unlabelled events are available.
    #[tokio::test]
    async fn timeline_not_labels_over_fetch_fills_the_page_from_older_events() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // The ten oldest events survive; the newest twenty are all excluded.
        for stream in 1..=30 {
            let id = format!("$e{stream}");
            seed_event_row(
                &db,
                &id,
                "m.room.message",
                None,
                stream,
                json!({ "msgtype": "m.text", "body": id }),
            )
            .await;
        }
        for stream in 11..=30 {
            db.execute_unprepared(&format!(
                "INSERT INTO event_labels (event_id, label, room_id, topological_ordering) \
                 VALUES ('$e{stream}', 'muted', '!room:example.org', {stream})"
            ))
            .await
            .unwrap();
        }

        let raw = json!({
            "room": { "timeline": { "limit": 10, "org.matrix.not_labels": ["muted"] } }
        });
        let filter = FilterCollection::from_raw(FilterDefinition::default(), &raw);
        let (timeline, _chunk) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            Some(RoomStreamToken::live(0)),
            RoomStreamToken::live(30),
            false,
        )
        .await
        .expect("timeline");

        let ids: Vec<String> = timeline
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        let expected: Vec<String> = (1..=10).map(|s| format!("$e{s}")).collect();
        assert_eq!(ids, expected, "the page is the ten unmuted events");
        assert!(!timeline.limited, "the retry reached the lower token bound");
    }

    /// Synapse derives `limited` from the RAW window only
    /// (`timeline_limit < len(potential_recents)`, handlers/sync.py:686-693,
    /// then `or newly_joined_room or gap_token is not None`, sync.py:888-891).
    /// A filter that removes events must NOT set `limited` — clients would
    /// otherwise page `/messages` for a gap that does not exist.
    #[tokio::test]
    async fn limited_comes_from_the_raw_window_not_the_filter_drop() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // Five events in the (since, now] window; only one survives the
        // `types` rule. The window fits in the default limit of 10. Both
        // types are real ruma message-like types (the wire serializer drops
        // unknown ones), so the visibility gate keeps them.
        let sticker = |id: &str| json!({ "body": id, "info": { "h": 1, "w": 1 }, "url": "mxc://example.org/abc" });
        for (id, ty, stream) in [
            ("$a", "m.room.message", 10),
            ("$b", "m.room.message", 11),
            ("$keep", "m.sticker", 12),
            ("$c", "m.room.message", 13),
            ("$d", "m.room.message", 14),
        ] {
            let content = if ty == "m.sticker" {
                sticker(id)
            } else {
                json!({ "msgtype": "m.text", "body": id })
            };
            seed_event_row(&db, id, ty, None, stream, content).await;
        }

        let raw = json!({ "room": { "timeline": { "types": ["m.sticker"] } } });
        let definition: FilterDefinition =
            serde_json::from_value(raw.clone()).expect("filter definition");
        let filter = FilterCollection::from_raw(definition, &raw);
        let (timeline, _chunk) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            Some(RoomStreamToken::live(5)),
            RoomStreamToken::live(30),
            false,
        )
        .await
        .expect("timeline");
        let ids: Vec<String> = timeline
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("event json");
                value["event_id"].as_str().expect("event_id").to_owned()
            })
            .collect();
        assert_eq!(
            ids,
            vec!["$keep".to_owned()],
            "the types rule keeps one event"
        );
        assert!(
            !timeline.limited,
            "a window that fits the limit must stay unlimited even though the \
             filter dropped events (sync.py:686-693 computes limited from the \
             raw window); got limited=true"
        );

        // The converse is still true: a window BIGGER than the limit is
        // limited whatever the filter does.
        for stream in 20..=34 {
            let id = format!("$f{stream}");
            seed_event_row(&db, &id, "m.sticker", None, stream, sticker(&id)).await;
        }
        let (timeline, _chunk) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            Some(RoomStreamToken::live(5)),
            RoomStreamToken::live(40),
            false,
        )
        .await
        .expect("timeline");
        assert!(
            timeline.limited,
            "a raw window of 20 events against limit 10 is limited \
             (sync.py:2581-2593 fetches timeline_limit+1 and 686-693 trips)"
        );
    }

    /// Synapse `USER_FILTER_SCHEMA` (api/filtering.py:98) plus
    /// `Filtering.check_valid_filter` (api/filtering.py:175-186): a
    /// `org.matrix.labels` value whose items are not strings is a 400
    /// (`SynapseError(400, ...)` from rest/client/sync.py:222), not a silent
    /// empty allowlist that rejects every event with a 200.
    #[tokio::test]
    async fn malformed_inline_labels_filter_is_a_400() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        let error = FilterCollection::resolve(
            &ctx,
            "@alice:example.org",
            Some(r#"{"room":{"timeline":{"org.matrix.labels":[1,2]}}}"#),
        )
        .await
        .expect_err("[1, 2] labels items must 400 like Synapse's check_valid_filter");
        assert_eq!(
            error.0.status_code,
            http::StatusCode::BAD_REQUEST,
            "Synapse raises SynapseError(400, ...) for a schema violation"
        );
    }

    /// Synapse `_check_fields` (api/filtering.py:453-456) with `types` /
    /// `senders`: an explicit EMPTY allowlist is `not any([])` and rejects
    /// EVERY event (only a missing field is unrestricted), and a type pattern
    /// matches exactly unless it ends in `*` (`_matches_wildcard`,
    /// api/filtering.py:532-537) — `m.room.message` does not match
    /// `m.room.message.extra`.
    #[tokio::test]
    async fn timeline_types_and_senders_follow_synapses_allowlist_semantics() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        let event = |id: &str, ty: &str, sender: &str| -> StoredEvent {
            let json = json!({
                "event_id": id,
                "room_id": "!room:example.org",
                "sender": sender,
                "type": ty,
                "origin_server_ts": 1000,
                "content": { "msgtype": "m.text", "body": id },
            });
            StoredEvent {
                event: std::sync::Arc::new(serde_json::from_value(json).expect("timeline event")),
                stream_ordering: 1,
                topological_ordering: 1,
                replaces_state: None,
            }
        };
        let msg = event("$msg", "m.room.message", "@alice:example.org");
        let extra = event("$extra", "m.room.message.extra", "@alice:example.org");
        let other = event("$other", "com.example.other", "@bob:example.org");
        // `from_raw` lifts the labels ruma drops; the typed fields come from
        // the decoded definition, so decode the raw body like `resolve` does.
        let collection = |raw: Value| {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };

        // An empty `types` allowlist rejects everything (`not any([])`).
        let filter = collection(json!({ "room": { "timeline": { "types": [] } } }));
        assert!(
            apply_section_filter(
                &ctx,
                &filter,
                filter::FilterSection::Timeline,
                vec![msg.clone(), extra.clone()]
            )
            .await
            .unwrap()
            .is_empty(),
            "types: [] must reject every event, not be read as 'no restriction'"
        );

        // An empty `senders` allowlist rejects everything too.
        let filter = collection(json!({ "room": { "timeline": { "senders": [] } } }));
        assert!(
            apply_section_filter(
                &ctx,
                &filter,
                filter::FilterSection::Timeline,
                vec![msg.clone()]
            )
            .await
            .unwrap()
            .is_empty(),
            "senders: [] must reject every event, not be read as 'no restriction'"
        );

        // Exact type match: a bare `m.room.message` must not keep
        // `m.room.message.extra`.
        let filter = collection(json!({ "room": { "timeline": { "types": ["m.room.message"] } } }));
        let kept = apply_section_filter(
            &ctx,
            &filter,
            filter::FilterSection::Timeline,
            vec![msg.clone(), extra.clone(), other.clone()],
        )
        .await
        .unwrap();
        let ids: Vec<&str> = kept.iter().map(|e| e.event.event_id().as_str()).collect();
        assert_eq!(
            ids,
            vec!["$msg"],
            "a type pattern matches exactly unless it ends in '*' \
             (_matches_wildcard, filtering.py:532-537)"
        );

        // A trailing `*` is the prefix wildcard.
        let filter = collection(json!({ "room": { "timeline": { "types": ["m.room.*"] } } }));
        let kept = apply_section_filter(
            &ctx,
            &filter,
            filter::FilterSection::Timeline,
            vec![msg.clone(), extra.clone(), other.clone()],
        )
        .await
        .unwrap();
        let ids: Vec<&str> = kept.iter().map(|e| e.event.event_id().as_str()).collect();
        assert_eq!(ids, vec!["$msg", "$extra"], "`m.room.*` prefix-matches");
    }

    /// Synapse `_load_filtered_recents` (handlers/sync.py:749-764) serves a
    /// `blocks_all_room_timeline` filter (`filters_all_types` /
    /// `filters_all_senders` / `filters_all_rooms`, api/filtering.py:308-314
    /// + 358-365) as an EMPTY UNLIMITED timeline in ONE call —
    /// `if not limited or block_all_timeline: ... return TimelineBatch(
    /// events=filtered_recents, prev_batch=..., limited=False)` — and never
    /// runs the 5-page retry loop (sync.py:767-881). Without the helper the
    /// gate degrades to `if !limited`, the retry loop runs five pages against
    /// a window that never exhausts, every event is dropped by the `*`
    /// denylist (`_matches_wildcard`, api/filtering.py:532-537) and `limited`
    /// STAYS TRUE — the client gets an empty timeline with `limited=true` and
    /// a `prev_batch` it would paginate forever. This is the only shape that
    /// distinguishes the two paths: the per-event matcher alone also empties
    /// an UNLIMITED window, so the fixture must exceed the timeline limit.
    #[tokio::test]
    async fn blocks_all_room_timeline_short_circuits_load_filtered_recents() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // 150 messages at s51..=s200 — the window (s50, s300] does not fit
        // the default timeline limit of 10 AND still has >= 21 raw events
        // left for every one of the five retry pages (each keeps
        // `max(limit * 2, 10)` = 20 rows), so `limited` cannot fall back to
        // false by exhaustion on the buggy path.
        for i in 0..150i64 {
            seed_event_row(
                &db,
                &format!("$m{i}"),
                "m.room.message",
                None,
                51 + i,
                json!({ "msgtype": "m.text", "body": format!("m{i}") }),
            )
            .await;
        }

        let raw = json!({ "room": { "timeline": { "not_types": ["*"] } } });
        let definition: FilterDefinition =
            serde_json::from_value(raw.clone()).expect("filter definition");
        let filter = FilterCollection::from_raw(definition, &raw);
        let (timeline, _chunk_start) = load_filtered_recents(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            Some(RoomStreamToken::live(50)),
            RoomStreamToken::live(300),
            false,
        )
        .await
        .expect("recents");

        assert!(
            timeline.events.is_empty(),
            "not_types: [\"*\"] blocks every event (`_matches_wildcard`, \
             api/filtering.py:532-537)"
        );
        assert!(
            !timeline.limited,
            "blocks_all_room_timeline (api/filtering.py:308-314, 362-363) \
             takes the sync.py:749-764 branch and returns limited=False \
             without running the retry loop; without the helper the 5-page \
             retry loop leaves limited=true on this non-exhausted window"
        );
    }

    /// The blocks-all gate returns BEFORE reading storage. Dropping the table
    /// distinguishes that short-circuit from merely fetching every blob and
    /// filtering each one to the same empty response.
    #[tokio::test]
    async fn global_account_data_blocks_all_before_reading_storage() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        db.execute_unprepared("DROP TABLE account_data")
            .await
            .unwrap();
        let raw = json!({ "account_data": { "types": [] } });
        let definition: FilterDefinition =
            serde_json::from_value(raw.clone()).expect("filter definition");
        let filter = FilterCollection::from_raw(definition, &raw);

        let data = generate_global_account_data(&ctx, "@alice:example.org", &filter, None, false)
            .await
            .expect("the short-circuit must not query the dropped account_data table");
        assert!(data.events.is_empty());
    }

    /// Synapse gates the global account-data block on
    /// `not blocks_all_global_account_data()` (handlers/sync.py:1758,
    /// api/filtering.py:287-292) and then runs
    /// `filter_collection.filter_global_account_data` over every blob
    /// (sync.py:2124-2131, api/filtering.py:249-252). `PUT
    /// .../account_data/m.custom` then `GET /sync?filter={"account_data":
    /// {"types":[]}}` must therefore carry NO global account_data — an empty
    /// `types` allowlist is `filters_all_types` (api/filtering.py:362-363) —
    /// `{"account_data":{"not_types":["*"]}}` and `{"account_data":
    /// {"senders":[]}}` are the same gate, and a narrowing allowlist keeps
    /// only the named types.
    #[tokio::test]
    async fn global_account_data_filter_blocks_all_and_narrows_the_allowlist() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        shitpost_data::repo::account_data::add_account_data_for_user(
            &db,
            "@alice:example.org",
            "m.custom",
            &json!({"a": 1}),
        )
        .await
        .expect("account data");
        shitpost_data::repo::account_data::add_account_data_for_user(
            &db,
            "@alice:example.org",
            "m.other",
            &json!({"b": 2}),
        )
        .await
        .expect("account data");

        let filter_for = |raw: Value| -> FilterCollection {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };
        let types_of = |data: &GlobalAccountData| -> Vec<String> {
            data.events
                .iter()
                .map(|raw| {
                    let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                    value["type"].as_str().unwrap().to_owned()
                })
                .collect()
        };

        // No filter: both stored blobs ride the response plus the synthesised
        // `m.push_rules` (sync.py:2118-2121 injects it unconditionally on an
        // initial sync — `since` is `None`). The repository iterates in type
        // order and the synthesis inserts into the same map, so the list is
        // deterministic.
        let unfiltered = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({})),
            None,
            false,
        )
        .await
        .expect("account data");
        assert_eq!(
            types_of(&unfiltered),
            vec![
                "m.custom".to_owned(),
                "m.other".to_owned(),
                "m.push_rules".to_owned()
            ],
            "the default filter keeps every blob including the synthesised \
             m.push_rules (sync.py:2118-2121)"
        );

        // {"account_data":{"types":[]}} — blocks_all_global_account_data
        // (sync.py:1758, api/filtering.py:287-292/362-363): no block at all.
        let blocked = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "account_data": { "types": [] } })),
            None,
            false,
        )
        .await
        .expect("account data");
        assert!(
            blocked.events.is_empty(),
            "account_data.types == [] is blocks_all_global_account_data and drops \
             the whole block (sync.py:1758, api/filtering.py:287-292); got {:?}",
            types_of(&blocked)
        );

        // {"account_data":{"not_types":["*"]}} — the same gate via
        // `"*" in not_types` (api/filtering.py:362-363).
        let star_blocked = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "account_data": { "not_types": ["*"] } })),
            None,
            false,
        )
        .await
        .expect("account data");
        assert!(
            star_blocked.events.is_empty(),
            "not_types: [\"*\"] is blocks_all_global_account_data \
             (api/filtering.py:287-292/362-363); got {:?}",
            types_of(&star_blocked)
        );

        // {"account_data":{"senders":[]}} — the `filters_all_senders` half of
        // the same gate (api/filtering.py:287-292/365-366).
        let senders_blocked = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "account_data": { "senders": [] } })),
            None,
            false,
        )
        .await
        .expect("account data");
        assert!(
            senders_blocked.events.is_empty(),
            "account_data.senders == [] is blocks_all_global_account_data \
             (api/filtering.py:287-292/365-366); got {:?}",
            types_of(&senders_blocked)
        );

        // A narrowing allowlist keeps only the named type
        // (sync.py:2124-2131 runs filter_global_account_data per blob). The
        // synthesised `m.push_rules` goes through the same per-blob matcher —
        // Synapse filters the synthesised list too — so it is dropped here.
        let narrowed = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "account_data": { "types": ["m.custom"] } })),
            None,
            false,
        )
        .await
        .expect("account data");
        assert_eq!(
            types_of(&narrowed),
            vec!["m.custom".to_owned()],
            "the types allowlist runs per blob (sync.py:2124-2131, \
             api/filtering.py:249-252) and drops m.other and the synthesised \
             m.push_rules alike"
        );
    }

    /// Synapse `Filter._check`'s dict path runs the same `rooms` / labels /
    /// `contains_url` matchers over global account-data blobs
    /// (api/filtering.py:404-436), even though the spec's `EventFilter` only
    /// names types/senders. The blobs carry no `room_id`, so a `rooms`
    /// allowlist rejects every one.
    #[tokio::test]
    async fn global_account_data_uses_labels_contains_url_and_rooms() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        shitpost_data::repo::account_data::add_account_data_for_user(
            &db,
            "@alice:example.org",
            "m.pinned",
            &json!({"org.matrix.labels": ["pin"], "url": "https://example.org/"}),
        )
        .await
        .expect("account data");
        shitpost_data::repo::account_data::add_account_data_for_user(
            &db,
            "@alice:example.org",
            "m.plain",
            &json!({"a": 1}),
        )
        .await
        .expect("account data");
        let filter_for = |raw: Value| {
            FilterCollection::from_raw(
                serde_json::from_value::<FilterDefinition>(raw.clone()).unwrap(),
                &raw,
            )
        };
        let types_of = |data: &GlobalAccountData| -> Vec<String> {
            data.events
                .iter()
                .map(|raw| {
                    let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                    value["type"].as_str().unwrap().to_owned()
                })
                .collect()
        };
        let types = json!(["m.pinned", "m.plain"]);

        let labelled_filter = filter_for(json!({"account_data": {
            "types": types,
            "org.matrix.labels": ["pin"],
        }}));
        assert_eq!(
            labelled_filter.account_data_label_rule().labels,
            Some(vec!["pin".to_owned()])
        );
        let plain_fields =
            filter::EventMatchFields::from_json(&json!({"type": "m.plain", "content": {"a": 1}}));
        assert!(plain_fields.labels.is_empty());
        assert!(
            !labelled_filter.global_account_data_matches(&plain_fields),
            "plain blob must fail the labels matcher"
        );
        let stored = shitpost_data::repo::account_data::get_global_account_data_for_user(
            &db,
            "@alice:example.org",
        )
        .await
        .unwrap();
        for (stored_type, stored_content) in &stored {
            let payload = json!({"type": stored_type, "content": stored_content});
            assert_eq!(
                labelled_filter
                    .global_account_data_matches(&filter::EventMatchFields::from_json(&payload)),
                stored_type == "m.pinned",
                "matcher disagrees for {stored_type}: {stored_content}"
            );
        }
        let labelled =
            generate_global_account_data(&ctx, "@alice:example.org", &labelled_filter, None, false)
                .await
                .expect("labelled filter");
        assert_eq!(types_of(&labelled), vec!["m.pinned".to_owned()]);

        let with_url = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({"account_data": {
                "types": types,
                "contains_url": true,
            }})),
            None,
            false,
        )
        .await
        .expect("url filter");
        assert_eq!(types_of(&with_url), vec!["m.pinned".to_owned()]);

        let without_url = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({"account_data": {
                "types": types,
                "contains_url": false,
            }})),
            None,
            false,
        )
        .await
        .expect("url filter");
        assert_eq!(types_of(&without_url), vec!["m.plain".to_owned()]);

        let room_scoped = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({"account_data": {"rooms": ["!room:example.org"]}})),
            None,
            false,
        )
        .await
        .expect("rooms filter");
        assert!(room_scoped.events.is_empty());
    }

    #[tokio::test]
    async fn push_rules_document_follows_the_per_user_msc4306_switch() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;

        // Global off, per-user TRUE row: the postcontent rules are emitted.
        let mut ctx = ctx;
        ctx.config.msc4306_enabled = false;
        db.execute_unprepared(
            "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
             VALUES ('@alice:example.org', 'org.matrix.msc4306', TRUE)",
        )
        .await
        .unwrap();
        let document = push_rules_document(&ctx, "@alice:example.org")
            .await
            .unwrap();
        assert_eq!(
            document["global"]["postcontent"][0]["rule_id"],
            json!(".io.element.msc4306.rule.unsubscribed_thread")
        );

        // Global on, per-user FALSE row: they disappear.
        ctx.config.msc4306_enabled = true;
        db.execute_unprepared(
            "UPDATE per_user_experimental_features SET enabled = FALSE \
             WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4306'",
        )
        .await
        .unwrap();
        let document = push_rules_document(&ctx, "@alice:example.org")
            .await
            .unwrap();
        assert_eq!(document["global"]["postcontent"], json!([]));
    }

    /// Synapse `_generate_sync_entry_for_account_data` synthesises the
    /// `m.push_rules` blob at read time — `m.push_rules` is NOT stored
    /// account data (`PUT /account_data/m.push_rules` is a 400,
    /// account.rs:1004-1008) — so it must be built from the push-rules store
    /// (`push_rules_for_user` handlers/push_rules.py:128-137, the wrapped
    /// `{"global": {...}}` of push/clientformat.py:30-65). sync.py:2118-2121
    /// injects it UNCONDITIONALLY on an initial sync, and sync.py:2104-2112
    /// injects it on an incremental sync exactly when
    /// `have_push_rules_changed_for_user(user_id, since.push_rules_key)` says
    /// the rules moved — a client that learns push rules via sync must see
    /// them on the first /sync, and a change made on another device must
    /// arrive on the next incremental.
    #[tokio::test]
    async fn global_account_data_synthesises_push_rules_on_initial_and_on_change() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;

        let filter_for = |raw: Value| -> FilterCollection {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };
        let push_rules_of = |data: &GlobalAccountData| -> Option<Value> {
            data.events.iter().find_map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                (value["type"].as_str() == Some("m.push_rules")).then(|| value["content"].clone())
            })
        };

        // INITIAL sync (no since): sync.py:2118-2121 injects m.push_rules
        // unconditionally, whatever the account_data_key window would say.
        let initial = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({})),
            None,
            false,
        )
        .await
        .expect("account data");
        let content = push_rules_of(&initial).expect(
            "initial /sync must carry m.push_rules (sync.py:2118-2121); \
             without the synthesised blob a client that learns push rules \
             via sync sees none",
        );
        let global = content.get("global").expect(
            "m.push_rules content is the wrapped {\"global\": {...}} shape \
             (push_rules.py:128-137 -> clientformat.py:30-65)",
        );
        for kind in [
            "override",
            "content",
            "room",
            "sender",
            "underride",
            "postcontent",
        ] {
            assert!(
                global.get(kind).and_then(Value::as_array).is_some(),
                "global.{kind} array missing from the synthesised m.push_rules"
            );
        }
        assert!(
            global["override"]
                .as_array()
                .is_some_and(|rules| !rules.is_empty()),
            "the base rules must be in the blob (merged_rules, base_rules.rs:545)"
        );

        // NEGATIVE: an incremental sync whose push_rules_key is already
        // current must NOT re-ship the blob (sync.py:2104-2112 only injects
        // when the rules moved).
        let since_before = StreamToken {
            account_data_key: 1_000_000,
            push_rules_key: 0,
            ..Default::default()
        };
        let unchanged = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({})),
            Some(&since_before),
            false,
        )
        .await
        .expect("account data");
        assert!(
            push_rules_of(&unchanged).is_none(),
            "no push-rule change since the token: sync.py:2104-2112 must not \
             re-inject m.push_rules"
        );

        // A push-rule write from "another device" — the shape of
        // handlers/push/mod.rs:614-620: one id from
        // PUSH_RULES_STREAM_SEQUENCE, committed with the rule.
        let txn = db.begin().await.unwrap();
        let stream_id = shitpost_data::repo::push::allocate_push_rules_stream_ids(&txn, 1)
            .await
            .unwrap()[0];
        shitpost_data::repo::push::add_push_rule(
            &txn,
            "@alice:example.org",
            "global/override/com.example.custom",
            5,
            &[json!({ "kind": "event_match", "key": "type", "pattern": "m.room.message" })],
            &[json!("notify")],
            None,
            None,
            stream_id,
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        // INCREMENTAL: the same since token now sees the moved
        // push_rules_key and ships the blob (sync.py:2104-2112).
        let changed = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({})),
            Some(&since_before),
            false,
        )
        .await
        .expect("account data");
        let content = push_rules_of(&changed).expect(
            "a push-rule change must appear on the incremental sync \
             (sync.py:2104-2112, have_push_rules_changed_for_user)",
        );
        assert!(
            content["global"]["override"]
                .as_array()
                .is_some_and(|rules| {
                    rules.iter().any(|rule| {
                        // `format_push_rules_for_user` emits the UNscoped rule id
                        // the client sees (`_rule_to_template`).
                        rule["rule_id"] == json!("com.example.custom")
                    })
                }),
            "the rule written on the other device must be in the blob; got {}",
            content
        );

        // Settled: a since token that already covers the write is quiet
        // again (nothing moved past push_rules_key).
        let since_after = StreamToken {
            account_data_key: 1_000_000,
            push_rules_key: stream_id,
            ..Default::default()
        };
        let settled = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({})),
            Some(&since_after),
            false,
        )
        .await
        .expect("account data");
        assert!(
            push_rules_of(&settled).is_none(),
            "push_rules_key is already at the write: sync.py:2104-2112 must \
             not re-inject m.push_rules"
        );
    }

    /// Synapse's `full_state` fallback (handlers/sync.py:2094-2097 else-branch
    /// + 2116-2121): only `since_token and not full_state` slices the window
    /// from `account_data_key`; `?since=S&full_state=true` instead ships EVERY
    /// global blob via `get_global_account_data_for_user`, plus the
    /// synthesised `m.push_rules`. Slicing from `account_data_key` under
    /// `full_state` would silently drop the blobs that predate `S`.
    #[tokio::test]
    async fn global_account_data_full_state_falls_back_to_the_whole_set() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;

        // Two blobs written BEFORE the since token we will use.
        let first = shitpost_data::repo::account_data::add_account_data_for_user(
            &db,
            "@alice:example.org",
            "m.custom",
            &json!({"a": 1}),
        )
        .await
        .expect("account data");
        let second = shitpost_data::repo::account_data::add_account_data_for_user(
            &db,
            "@alice:example.org",
            "m.other",
            &json!({"b": 2}),
        )
        .await
        .expect("account data");
        let last = first.max(second);

        let filter_for = |raw: Value| -> FilterCollection {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };
        let types_of = |data: &GlobalAccountData| -> Vec<String> {
            data.events
                .iter()
                .map(|raw| {
                    let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                    value["type"].as_str().unwrap().to_owned()
                })
                .collect()
        };

        // A since token that already covers both writes.
        let since = StreamToken {
            account_data_key: last,
            push_rules_key: 0,
            ..Default::default()
        };

        // Incremental (the `since_token and not full_state` branch,
        // sync.py:2095-2112): nothing moved past the token, so no stored
        // blob rides — and the push rules have not changed either.
        let incremental = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({})),
            Some(&since),
            false,
        )
        .await
        .expect("account data");
        assert!(
            incremental.events.is_empty(),
            "the incremental window is (account_data_key, ...] and nothing \
             moved; got {:?}",
            types_of(&incremental)
        );

        // `full_state` with the same token takes the else-branch
        // (sync.py:2094-2097 + 2116-2121): the WHOLE set, plus the
        // unconditionally synthesised m.push_rules.
        let full = generate_global_account_data(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({})),
            Some(&since),
            true,
        )
        .await
        .expect("account data");
        assert_eq!(
            types_of(&full),
            vec![
                "m.custom".to_owned(),
                "m.other".to_owned(),
                "m.push_rules".to_owned()
            ],
            "full_state must fall back to get_global_account_data_for_user \
             (sync.py:2094-2097) and inject m.push_rules unconditionally \
             (sync.py:2116-2121); got {:?}",
            types_of(&full)
        );
    }

    /// Synapse `blocks_all_rooms()` (api/filtering.py:278-279, 368-369) is
    /// True for the reachable spelling `"rooms": []`, and the guard at
    /// handlers/sync.py:1784-1787 then skips `_generate_sync_entry_for_rooms`
    /// ENTIRELY — joined, invited, knocked and left all stay empty and
    /// `sync_result_builder.invited` is never extended (sync.py:2347 lives
    /// inside that function) — whenever presence is also suppressed
    /// (`include_presence_data = presence_enabled and not
    /// blocks_all_presence()`, sync.py:1773-1775) and no since token is
    /// provided (`include_device_list_updates = bool(since_token and
    /// since_token.device_list_key)`, sync.py:1777; `device_list_key` is a
    /// `MultiWriterStreamToken`, always truthy, so the clause is just "a since
    /// token is provided"). Alice joined to !r and invited to !i on an initial
    /// sync must therefore come back with NO rooms at all.
    #[tokio::test]
    async fn blocks_all_rooms_skips_every_room_section_when_presence_is_suppressed() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!r:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!r:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        seed_room(&db, "!i:example.org", "@bob:example.org").await;
        seed_membership(
            &db,
            "!i:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            2,
        )
        .await;
        // !i deliberately carries NO create/name/avatar/alias/join_rules: an
        // invite must still be reported off the membership record alone
        // (`encode_invited` always appends the invite membership event to
        // `invite_state.events`, rest/client/sync.py:461-462). The old
        // create-event seed here was a workaround for the missing membership
        // event and hid the fact that the invite used to be dropped outright.

        let filter_for = |raw: Value| -> FilterCollection {
            let definition: FilterDefinition =
                serde_json::from_value(raw.clone()).expect("filter definition");
            FilterCollection::from_raw(definition, &raw)
        };
        let now = StreamToken {
            room_key: RoomStreamToken::live(30),
            ..Default::default()
        };

        // Initial sync (no since), full_state=true so the `|| full_state`
        // joined gate would otherwise emit !r as an empty entry too.
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "room": { "rooms": [] }, "presence": { "types": [] } })),
            None,
            &now,
            false,
            true,
            false,
        )
        .await
        .expect("rooms");
        assert!(
            rooms.join.is_empty(),
            "blocks_all_rooms + suppressed presence skips \
             _generate_sync_entry_for_rooms entirely (sync.py:1784-1787); \
             the joined entry must not ride the full_state gate; got {:?}",
            rooms.join.keys().collect::<Vec<_>>()
        );
        assert!(
            rooms.invite.is_empty(),
            "the invite is built inside the skipped function \
             (sync.py:2347), so rooms.invite must be empty; got {:?}",
            rooms.invite.keys().collect::<Vec<_>>()
        );
        assert!(rooms.knock.is_empty(), "knock likewise");
        assert!(rooms.leave.is_empty(), "leave likewise");

        // The guard matches Synapse's condition exactly: `blocks_all_rooms`
        // alone does NOT skip while presence is still included — the
        // `or include_presence_data` clause at sync.py:1785 — and with
        // full_state the empty joined entry is emitted (sync.py:2951
        // `if room_sync or always_include`, always_include=full_state at
        // sync.py:2341). Invites are always reported once the function runs:
        // `InvitedSyncResult.__bool__` is unconditionally True
        // (sync.py:193-196) and `invited.extend` (sync.py:2347) carries no
        // room-id filter — `_room_filter` only chains into the four event
        // sections (api/filtering.py:254-278), never into invite/knock.
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter_for(json!({ "room": { "rooms": [] } })),
            None,
            &now,
            false,
            true,
            false,
        )
        .await
        .expect("rooms");
        let room_r = "!r:example.org".parse::<OwnedRoomId>().unwrap();
        let room_i = "!i:example.org".parse::<OwnedRoomId>().unwrap();
        assert!(
            rooms.join.contains_key(&room_r),
            "with presence included the guard does not trip and full_state \
             still emits the (filtered-empty) joined entry (sync.py:2951)"
        );
        assert!(
            rooms.invite.contains_key(&room_i),
            "an invite with NO create/name/avatar/alias/join_rules must still \
             be reported: `encode_invited` always appends the invite \
             membership event to `invite_state.events` \
             (rest/client/sync.py:461-462) and `InvitedSyncResult.__bool__` is \
             unconditionally True (sync.py:193-196); the room-id allowlist \
             only filters the four event sections (api/filtering.py:254-278); \
             got {:?}",
            rooms.invite.keys().collect::<Vec<_>>()
        );
    }

    /// Empty stripped state is a valid default, not an empty room result:
    /// Synapse's invited/knocked sync results are truthy even when their event
    /// arrays are empty. Missing membership bodies make that edge concrete.
    #[tokio::test]
    async fn empty_stripped_state_still_emits_invite_and_knock_entries() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!invite:example.org", "@bob:example.org").await;
        seed_room(&db, "!knock:example.org", "@bob:example.org").await;
        seed_membership(
            &db,
            "!invite:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            2,
        )
        .await;
        seed_membership(
            &db,
            "!knock:example.org",
            "@alice:example.org",
            "$knock",
            "knock",
            3,
        )
        .await;
        // No current prejoin state and no event_json bodies: both stripped
        // arrays are genuinely empty, so ruma's `is_empty()` gates would drop
        // both entries even though Synapse emits them.
        let now = StreamToken {
            room_key: RoomStreamToken::live(30),
            ..Default::default()
        };
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let invite_id: OwnedRoomId = "!invite:example.org".parse().unwrap();
        let invite = rooms.invite.get(&invite_id).expect("empty invite emitted");
        assert!(invite.invite_state.events.is_empty());
        let knock_id: OwnedRoomId = "!knock:example.org".parse().unwrap();
        let knock = rooms.knock.get(&knock_id).expect("empty knock emitted");
        assert!(knock.knock_state.events.is_empty());
    }

    /// Synapse `encode_invited` (rest/client/sync.py:457-462) always appends
    /// the invite membership event to `invite_state.events`, so an invite to a
    /// room carrying none of the five prejoin state types still comes back,
    /// with that membership event as its only stripped state — the client can
    /// see who invited it and when. Before the fix `stripped_state` read only
    /// create/join_rules/alias/name/avatar, the list came back empty,
    /// `generate_invited_room` early-bailed and the invite was dropped from
    /// `rooms.invite` entirely.
    #[tokio::test]
    async fn bare_invite_reports_the_stripped_invite_member_event() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!bare:example.org", "@bob:example.org").await;
        seed_membership(
            &db,
            "!bare:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            2,
        )
        .await;
        // The room's ONLY piece of stripped state: Bob's invite of Alice. No
        // m.room.create / name / avatar / canonical_alias / join_rules at all.
        seed_event_row_in(
            &db,
            "!bare:example.org",
            "@bob:example.org",
            "$invite",
            "m.room.member",
            Some("@alice:example.org"),
            2,
            json!({"membership": "invite", "displayname": "Alice"}),
        )
        .await;

        let now = StreamToken {
            room_key: RoomStreamToken::live(30),
            ..Default::default()
        };
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let room: OwnedRoomId = "!bare:example.org".parse().unwrap();
        let entry = rooms
            .invite
            .get(&room)
            .expect("an invite with no prejoin state must still be reported");
        let events: Vec<Value> = entry
            .invite_state
            .events
            .iter()
            .map(|raw| serde_json::from_str::<Value>(raw.json().get()).expect("stripped event"))
            .collect();
        assert_eq!(
            events.len(),
            1,
            "the invite membership event is the only stripped state; got {events:?}"
        );
        let member = &events[0];
        assert_eq!(
            member.get("type").and_then(Value::as_str),
            Some("m.room.member"),
            "the membership event must be appended to invite_state.events \
             (rest/client/sync.py:461-462); got {member:?}"
        );
        assert_eq!(
            member.get("state_key").and_then(Value::as_str),
            Some("@alice:example.org")
        );
        assert_eq!(
            member.get("sender").and_then(Value::as_str),
            Some("@bob:example.org"),
            "the client must see who invited it; got {member:?}"
        );
        assert_eq!(
            member
                .pointer("/content/membership")
                .and_then(Value::as_str),
            Some("invite")
        );
    }

    /// A local invite has no federation `unsigned` snapshot. Its state group
    /// still pins stripped state to the invite, so later current-state changes
    /// do not rewrite history.
    #[tokio::test]
    async fn local_prejoin_state_uses_the_membership_state_group() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@bob:example.org").await;
        seed_event_row(
            &db,
            "$before",
            "m.room.name",
            Some(""),
            5,
            json!({"name": "at invite"}),
        )
        .await;
        seed_event_row_in(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$invite",
            "m.room.member",
            Some("@alice:example.org"),
            10,
            json!({"membership": "invite"}),
        )
        .await;
        seed_state_group(&db, "$invite", state_of(&[("m.room.name", "", "$before")])).await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            10,
        )
        .await;
        seed_event_row(
            &db,
            "$current",
            "m.room.name",
            Some(""),
            20,
            json!({"name": "current"}),
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO current_state_events \
             (event_id, room_id, type, state_key, event_stream_ordering) \
             VALUES ('$current', '!room:example.org', 'm.room.name', '', 20)",
        )
        .await
        .unwrap();

        let invite = generate_invited_room(&ctx, "@alice:example.org", "!room:example.org")
            .await
            .expect("invite");
        let events: Vec<Value> = invite
            .invite_state
            .events
            .iter()
            .map(|raw| serde_json::from_str(raw.json().get()).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["content"]["name"], json!("at invite"));
        assert_eq!(events[1]["content"]["membership"], json!("invite"));
    }

    /// Federation's stripped state is a snapshot carried by the membership
    /// event. Prefer it over the room's current state (including an explicitly
    /// empty snapshot), then append the membership event itself last.
    #[tokio::test]
    async fn stored_prejoin_state_is_not_rebuilt_from_current_state() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;

        for (index, room_id, event_id, membership, stripped) in [
            (
                0_i64,
                "!stored-invite:example.org",
                "$stored-invite",
                "invite",
                json!([{
                    "type": "m.room.name",
                    "state_key": "",
                    "sender": "@bob:example.org",
                    "origin_server_ts": 999,
                    "content": {"name": "at invite"}
                }]),
            ),
            (
                1_i64,
                "!stored-knock:example.org",
                "$stored-knock",
                "knock",
                json!([]),
            ),
        ] {
            let stream = index * 10 + 2;
            seed_room(&db, room_id, "@bob:example.org").await;
            seed_membership(
                &db,
                room_id,
                "@alice:example.org",
                event_id,
                membership,
                stream,
            )
            .await;
            seed_event_row_in(
                &db,
                room_id,
                "@bob:example.org",
                event_id,
                "m.room.member",
                Some("@alice:example.org"),
                stream,
                json!({"membership": membership}),
            )
            .await;
            let field = if membership == "invite" {
                "invite_room_state"
            } else {
                "knock_room_state"
            };
            let body = json!({
                "event_id": event_id,
                "room_id": room_id,
                "sender": "@bob:example.org",
                "type": "m.room.member",
                "state_key": "@alice:example.org",
                "origin_server_ts": 1000,
                "content": {"membership": membership},
                "unsigned": {(field): stripped}
            });
            db.execute_unprepared(&format!(
                "UPDATE event_json SET json = '{}' WHERE event_id = '{event_id}'",
                body.to_string().replace('\'', "''")
            ))
            .await
            .unwrap();

            // This newer current-state event must not replace the snapshot.
            let current_id = format!("{event_id}-current");
            seed_event_row_in(
                &db,
                room_id,
                "@bob:example.org",
                &current_id,
                "m.room.name",
                Some(""),
                stream + 1,
                json!({"name": "current"}),
            )
            .await;
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events \
                 (event_id, room_id, type, state_key, event_stream_ordering) \
                 VALUES ('{current_id}', '{room_id}', 'm.room.name', '', {})",
                stream + 1
            ))
            .await
            .unwrap();
        }

        let invite =
            generate_invited_room(&ctx, "@alice:example.org", "!stored-invite:example.org")
                .await
                .expect("invite");
        let invite_events: Vec<Value> = invite
            .invite_state
            .events
            .iter()
            .map(|raw| serde_json::from_str(raw.json().get()).unwrap())
            .collect();
        assert_eq!(invite_events.len(), 2);
        assert_eq!(invite_events[0]["content"]["name"], json!("at invite"));
        assert_eq!(invite_events[0]["origin_server_ts"], json!(999));
        assert_eq!(invite_events[1]["type"], json!("m.room.member"));
        assert_eq!(invite_events[1]["content"]["membership"], json!("invite"));

        let knock = generate_knocked_room(&ctx, "@alice:example.org", "!stored-knock:example.org")
            .await
            .expect("knock");
        let knock_events: Vec<Value> = knock
            .knock_state
            .events
            .iter()
            .map(|raw| serde_json::from_str(raw.json().get()).unwrap())
            .collect();
        assert_eq!(
            knock_events.len(),
            1,
            "the stored empty array is authoritative; current state must not be added"
        );
        assert_eq!(knock_events[0]["type"], json!("m.room.member"));
        assert_eq!(knock_events[0]["content"]["membership"], json!("knock"));
    }

    /// Synapse `config/api.py:_DEFAULT_PREJOIN_STATE_TYPES_AND_STATE_KEYS`
    /// strips SEVEN types into `invite_state.events`: join_rules,
    /// canonical_alias, avatar, encryption, name, create and topic. The list
    /// was five, silently dropping `m.room.encryption` and `m.room.topic`, so
    /// an invited client could not render the room name/topic it was being
    /// invited into nor know the room is encrypted.
    #[tokio::test]
    async fn prejoin_stripped_state_covers_synapses_seven_default_types() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@bob:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            2,
        )
        .await;
        // One current-state event per Synapse default prejoin type.
        let prejoin = [
            ("m.room.join_rules", "$jr", json!({"join_rule": "invite"})),
            (
                "m.room.canonical_alias",
                "$alias",
                json!({"alias": "#r:example.org"}),
            ),
            (
                "m.room.avatar",
                "$avatar",
                json!({"url": "mxc://example.org/a"}),
            ),
            (
                "m.room.encryption",
                "$enc",
                json!({"algorithm": "m.megolm.v1.aes-sha2"}),
            ),
            ("m.room.name", "$name", json!({"name": "The Room"})),
            (
                "m.room.create",
                "$create",
                json!({"creator": "@bob:example.org"}),
            ),
            ("m.room.topic", "$topic", json!({"topic": "Hello"})),
        ];
        for (i, (event_type, event_id, content)) in prejoin.iter().enumerate() {
            let i = i as i64 + 10;
            seed_event_row_in(
                &db,
                "!room:example.org",
                "@bob:example.org",
                event_id,
                event_type,
                Some(""),
                i,
                content.clone(),
            )
            .await;
            // `stripped_state` reads the room's CURRENT state, so each of the
            // seven has to be current for the lookup to see it.
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key,                  event_stream_ordering) VALUES ('{event_id}', '!room:example.org',                  '{event_type}', '', {i})"
            ))
            .await
            .unwrap();
        }
        seed_event_row_in(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$invite",
            "m.room.member",
            Some("@alice:example.org"),
            2,
            json!({"membership": "invite"}),
        )
        .await;

        let now = StreamToken {
            room_key: RoomStreamToken::live(30),
            ..Default::default()
        };
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");

        let room: OwnedRoomId = "!room:example.org".parse().unwrap();
        let entry = rooms.invite.get(&room).expect("invite reported");
        let types: Vec<String> = entry
            .invite_state
            .events
            .iter()
            .map(|raw| {
                let value: Value = serde_json::from_str(raw.json().get()).expect("stripped event");
                value
                    .get("type")
                    .and_then(Value::as_str)
                    .expect("type")
                    .to_owned()
            })
            .collect();

        for missing in ["m.room.encryption", "m.room.topic"] {
            assert!(
                types.iter().any(|t| t == missing),
                "{missing} must appear in the prejoin stripped state                  (config/api.py:_DEFAULT_PREJOIN_STATE_TYPES_AND_STATE_KEYS); got {types:?}"
            );
        }
        assert_eq!(
            types.len(),
            8,
            "seven Synapse prejoin types plus the invite membership event; got {types:?}"
        );
    }

    /// Synapse's archived emission gate is `if archived_room_sync or
    /// always_include` (handlers/sync.py:2999) with `always_include` equal to
    /// the request's `full_state` (sync.py:2341) — the same `|| full_state`
    /// the joined gate has (sync.py:2951). An otherwise-empty left room must
    /// therefore still ride a `full_state` request: the client learns it was
    /// banned even when the state allowlist empties the forced state block and
    /// the timeline allowlist empties the recents
    /// (`ArchivedSyncResult.__bool__` False, sync.py:170-180).
    #[tokio::test]
    async fn full_state_forces_an_empty_left_room_into_rooms_leave() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        // Bob bans Alice at stream 100 — inside the sync window.
        seed_event_row_in(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$leave",
            "m.room.member",
            Some("@alice:example.org"),
            100,
            json!({"membership": "ban"}),
        )
        .await;
        seed_state_group(
            &db,
            "$leave",
            state_of(&[("m.room.member", "@alice:example.org", "$leave")]),
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$leave",
            "ban",
            100,
        )
        .await;

        let since = StreamToken {
            room_key: RoomStreamToken::live(50),
            ..Default::default()
        };
        let now = current_stream_token(&ctx).await.unwrap();
        // Everything the entry could carry is filtered away: the state
        // allowlist empties the forced state block, the timeline allowlist
        // empties the recents (`filters_all_types` is true for an empty
        // `types` list, api/filtering.py:362-363), and there is no room
        // account data.
        let filter_raw = json!({
            "room": {
                "state": { "types": [] },
                "timeline": { "types": [] },
            }
        });
        let definition: FilterDefinition =
            serde_json::from_value(filter_raw.clone()).expect("filter definition");
        let filter = FilterCollection::from_raw(definition, &filter_raw);

        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter,
            Some(&since),
            &now,
            false,
            true,
            false,
        )
        .await
        .expect("rooms");
        let room: OwnedRoomId = "!room:example.org".parse().unwrap();
        assert!(
            rooms.leave.contains_key(&room),
            "full_state must force the otherwise-empty archived entry into \
             rooms.leave (sync.py:2999 `if archived_room_sync or \
             always_include`, always_include=sync_result_builder.full_state \
             at sync.py:2341); got {:?}",
            rooms.leave.keys().collect::<Vec<_>>()
        );

        // Control: without `full_state` the same empty entry is dropped
        // (ArchivedSyncResult.__bool__ is False, sync.py:170-180) — the
        // `|| full_state` clause is what flips it.
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter,
            Some(&since),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");
        assert!(
            rooms.leave.is_empty(),
            "without full_state the empty archived entry must not be emitted \
             (sync.py:170-180); got {:?}",
            rooms.leave.keys().collect::<Vec<_>>()
        );
    }

    /// MSC1144 / `SyncRestServlet.on_GET`: an appservice caller authenticates
    /// with its `as_token` and gets the ordinary sync surface instead of a 501.
    #[tokio::test]
    async fn appservice_users_can_sync_over_an_as_token() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@bot:example.org", "bot-token", "BOTDEV").await;
        db.execute_unprepared(
            "INSERT INTO application_services (id, token, sender, rate_limited) \
             VALUES ('as1', 'as-token', '@bot:example.org', 0)",
        )
        .await
        .unwrap();

        let response = sync(
            &ctx,
            request(
                http::Method::GET,
                "/_matrix/client/v3/sync",
                Some("as-token"),
                None,
            ),
        )
        .await
        .expect("appservice sync");
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert!(
            body.get("next_batch").and_then(Value::as_str).is_some(),
            "appservice sync must return a batch token, got {body}"
        );
    }

    /// `_generate_sync_entry_for_device_list`: a user who stopped sharing a
    /// room belongs in `device_lists.left`, not `changed`; past the window
    /// both are empty.
    #[tokio::test]
    async fn device_lists_left_reports_users_who_stopped_sharing_a_room() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$alice",
            "join",
            1,
        )
        .await;
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bob",
            "join",
            2,
        )
        .await;
        // Bob leaves at s60 and his device list moved at s70.
        seed_membership(
            &db,
            "!room:example.org",
            "@bob:example.org",
            "$bobleave",
            "leave",
            60,
        )
        .await;
        db.execute_unprepared(
            "INSERT INTO room_memberships (event_id, user_id, sender, room_id, membership, \
             event_stream_ordering) VALUES ('$bobleave', '@bob:example.org', '@bob:example.org', \
             '!room:example.org', 'leave', 60)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO device_lists_stream (stream_id, user_id, device_id, instance_name) \
             VALUES (70, '@bob:example.org', 'BOBDEV', 'master')",
        )
        .await
        .unwrap();

        let before = StreamToken {
            device_list_key: MultiWriterStreamToken {
                stream: 10,
                instance_map: BTreeMap::new(),
            },
            ..Default::default()
        };
        let lists = generate_device_lists(&ctx, "@alice:example.org", Some(&before))
            .await
            .expect("device lists");
        let json = serde_json::to_value(&lists).unwrap();
        assert_eq!(json["left"], json!(["@bob:example.org"]));
        assert!(json.get("changed").is_none_or(|v| v == &json!([])));

        // Second sync: `since` past the change window reports neither.
        let after = StreamToken {
            device_list_key: MultiWriterStreamToken {
                stream: 80,
                instance_map: BTreeMap::new(),
            },
            ..Default::default()
        };
        let lists = generate_device_lists(&ctx, "@alice:example.org", Some(&after))
            .await
            .expect("device lists");
        let json = serde_json::to_value(&lists).unwrap();
        assert!(json.get("left").is_none_or(|v| v == &json!([])));
        assert!(json.get("changed").is_none_or(|v| v == &json!([])));
    }

    /// `_compute_state_delta` lazy-loading (sync.py:1477-1516): the state block
    /// keeps only members in the timeline plus the syncing user, and drops the
    /// timeline's own (redundant) member event.
    #[tokio::test]
    async fn lazy_load_members_prunes_state_to_timeline_and_self() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        for (user, token, device) in [
            ("@alice:example.org", "alice-token", "ALICEDEV"),
            ("@bob:example.org", "bob-token", "BOBDEV"),
            ("@carol:example.org", "carol-token", "CAROLDEV"),
        ] {
            seed_user(&db, user, token, device).await;
        }
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        for (id, user, stream) in [
            ("$alice", "@alice:example.org", 1),
            ("$bob", "@bob:example.org", 2),
            ("$carol", "@carol:example.org", 3),
        ] {
            seed_event_row(
                &db,
                id,
                "m.room.member",
                Some(user),
                stream,
                json!({"membership": "join"}),
            )
            .await;
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key, \
                 membership, event_stream_ordering) VALUES ('{id}', '!room:example.org', \
                 'm.room.member', '{user}', 'join', {stream})"
            ))
            .await
            .unwrap();
        }
        // Bob speaks in the timeline.
        seed_state_group(
            &db,
            "$carol",
            state_of(&[
                ("m.room.member", "@alice:example.org", "$alice"),
                ("m.room.member", "@bob:example.org", "$bob"),
                ("m.room.member", "@carol:example.org", "$carol"),
            ]),
        )
        .await;
        let message = raw_of(&json!({
            "event_id": "$msg",
            "room_id": "!room:example.org",
            "sender": "@bob:example.org",
            "type": "m.room.message",
            "origin_server_ts": 1000,
            "content": {"msgtype": "m.text", "body": "hi"},
        }))
        .unwrap();

        let raw_filter = json!({"room": {"state": {"lazy_load_members": true}}});
        let definition: FilterDefinition = serde_json::from_value(raw_filter.clone()).unwrap();
        let filter = FilterCollection::from_raw(definition, &raw_filter);
        let position = RoomStreamToken::live(10);
        let state = compute_state_delta(
            &ctx,
            "@alice:example.org",
            "!room:example.org",
            &filter,
            None,
            std::slice::from_ref(&message),
            false,
            &position,
            &position,
            true,
            true,
        )
        .await
        .expect("state delta");
        let keys: Vec<String> = match &state {
            State::Before(events) | State::After(events) => events
                .events
                .iter()
                .map(|raw| {
                    let value: Value = serde_json::from_str(raw.json().get()).unwrap();
                    value["state_key"].as_str().unwrap().to_owned()
                })
                .collect(),
            _ => panic!("expected a state block"),
        };
        assert_eq!(
            keys,
            vec![
                "@alice:example.org".to_owned(),
                "@bob:example.org".to_owned()
            ],
            "only the syncing user and the timeline sender survive lazy-loading"
        );
    }

    /// `_get_room_changes_for_incremental_sync`: a standing invite older than
    /// `since` is not re-sent; one inside the window is.
    #[tokio::test]
    async fn stale_invites_are_not_resent_on_incremental_sync() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$invite",
            "invite",
            60,
        )
        .await;
        let filter = FilterCollection::new(FilterDefinition::default());
        let now = StreamToken {
            room_key: RoomStreamToken::live(100),
            ..Default::default()
        };
        let room_id = ruma::room_id!("!room:example.org").to_owned();

        let inside = StreamToken {
            room_key: RoomStreamToken::live(10),
            ..Default::default()
        };
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter,
            Some(&inside),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");
        assert!(
            rooms.invite.contains_key(&room_id),
            "an invite inside the window must be present"
        );

        let after = StreamToken {
            room_key: RoomStreamToken::live(70),
            ..Default::default()
        };
        let (rooms, _, _) = generate_rooms(
            &ctx,
            "@alice:example.org",
            &filter,
            Some(&after),
            &now,
            false,
            false,
            false,
        )
        .await
        .expect("rooms");
        assert!(
            rooms.invite.is_empty(),
            "a standing invite older than since must not be re-sent"
        );
    }

    /// `add_user_fields_to_presence`: presence payloads carry the profile's
    /// `displayname` / `avatar_url`.
    #[tokio::test]
    async fn presence_payloads_carry_display_name_and_avatar() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(&db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        for (user, event, stream) in [
            ("@alice:example.org", "$alice", 1i64),
            ("@bob:example.org", "$bob", 2),
        ] {
            seed_membership(&db, "!room:example.org", user, event, "join", stream).await;
        }
        db.execute_unprepared(
            "INSERT INTO profiles (user_id, displayname, avatar_url) \
             VALUES ('@bob:example.org', 'Bob', 'mxc://example.org/bob')",
        )
        .await
        .unwrap();
        let ts = shitpost_data::repo::auth::now_ms();
        let bob = shitpost_core::types::UserPresenceState {
            user_id: "@bob:example.org".to_owned(),
            state: "online".to_owned(),
            last_active_ts: ts - 5_000,
            last_user_sync_ts: ts - 5_000,
            status_msg: None,
            currently_active: true,
        };
        shitpost_data::repo::ephemeral::update_presence(&db, std::slice::from_ref(&bob))
            .await
            .unwrap();
        let now_token = shitpost_data::repo::ephemeral::get_current_presence_token(&db)
            .await
            .unwrap();
        let now = StreamToken {
            presence_key: now_token,
            ..Default::default()
        };
        let (presence, _) = generate_presence(
            &ctx,
            "@alice:example.org",
            &FilterCollection::new(FilterDefinition::default()),
            None,
            &now,
            false,
            &Rooms::new(),
        )
        .await
        .expect("presence");
        let content = presence
            .events
            .iter()
            .map(|raw| {
                serde_json::from_str::<Value>(raw.json().get())
                    .unwrap()
                    .get("content")
                    .cloned()
                    .unwrap()
            })
            .find(|content| content["presence"] == "online")
            .expect("Bob's presence");
        assert_eq!(content["displayname"], "Bob");
        assert_eq!(content["avatar_url"], "mxc://example.org/bob");
    }

    /// The fallback deadline is jittered within ±20 %, so a restart does not
    /// re-arm every waiter on the same tick.
    #[test]
    fn the_fallback_delay_stays_within_twenty_percent() {
        let base = Duration::from_secs(5);
        for _ in 0..1_000 {
            let delay = jittered(base);
            assert!(delay >= base * 4 / 5, "{delay:?} below the band");
            assert!(delay <= base * 6 / 5, "{delay:?} above the band");
        }
    }

    /// A publish must wake a waiter immediately, not at the next fallback poll.
    #[tokio::test]
    async fn a_publish_wakes_a_waiter_within_100ms() {
        let db = test_db().await;
        let ctx = test_ctx(db).await;
        let now = current_stream_token(&ctx).await.expect("token");
        let since = Some(now.clone());
        let before = FRONTIER_READS.load(Ordering::Relaxed);

        let wait = wait_for_stream_progress(&ctx, &since, &now, Duration::from_secs(2));
        let wake = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let start = Instant::now();
            ctx.notify.publish("events");
            while FRONTIER_READS.load(Ordering::Relaxed) == before {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            start.elapsed()
        };

        let (waited, latency) = tokio::join!(wait, wake);
        waited.expect("wait completed");
        assert!(
            latency < Duration::from_millis(100),
            "woke after {latency:?}"
        );
    }

    /// One hint costs exactly one frontier read per waiter. Without hints the
    /// same 200 waiters would read nothing in the 120 ms window and only wake on
    /// the 500 ms poll.
    #[tokio::test]
    async fn a_hint_costs_one_frontier_read_per_waiter() {
        const WAITERS: usize = 200;
        let db = test_db().await;
        let ctx = std::sync::Arc::new(test_ctx(db).await);
        let now = current_stream_token(&ctx).await.expect("token");

        let mut tasks = Vec::with_capacity(WAITERS);
        for _ in 0..WAITERS {
            let ctx = ctx.clone();
            let since = Some(now.clone());
            let now = now.clone();
            tasks.push(tokio::spawn(async move {
                wait_for_stream_progress(&ctx, &since, &now, Duration::from_millis(250)).await
            }));
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        let before = FRONTIER_READS.load(Ordering::Relaxed);
        ctx.notify.publish("events");
        tokio::time::sleep(Duration::from_millis(120)).await;
        let reads = FRONTIER_READS.load(Ordering::Relaxed) - before;

        for task in tasks {
            task.await.expect("join").expect("waiter");
        }

        assert!(
            (WAITERS..=WAITERS + WAITERS / 10).contains(&reads),
            "{reads} frontier reads for {WAITERS} waiters"
        );
    }

    fn receipt_error(error: &ApiError) -> Value {
        let response = error.0.clone().try_into_http_response::<Vec<u8>>().unwrap();
        serde_json::from_slice(response.body()).unwrap()
    }

    /// Rows in `receipts_linearized` for one receipt type.
    async fn receipt_rows(db: &DatabaseConnection, receipt_type: &str) -> i64 {
        let rows = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                format!(
                    "SELECT COUNT(*) FROM receipts_linearized WHERE receipt_type = '{receipt_type}'"
                ),
            ))
            .await
            .unwrap();
        rows[0].try_get_by_index::<i64>(0).unwrap()
    }

    /// One `event_relations` edge (`get_thread_id` reads only this table).
    async fn seed_relation(
        db: &DatabaseConnection,
        event_id: &str,
        relates_to: &str,
        relation_type: &str,
    ) {
        db.execute_unprepared(&format!(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
             VALUES ('{event_id}', '{relates_to}', '{relation_type}')"
        ))
        .await
        .unwrap();
    }

    async fn receipt_fixture() -> (DatabaseConnection, Ctx) {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_room(&db, "!room:example.org", "@alice:example.org").await;
        seed_membership(
            &db,
            "!room:example.org",
            "@alice:example.org",
            "$join",
            "join",
            1,
        )
        .await;
        // Receipts now require a visible event; seed the ids the tests use.
        for (stream, id) in [
            (2, "$fully"),
            (3, "$read"),
            (4, "$event"),
            (5, "$main-event"),
            (6, "$root"),
            (7, "$in-thread"),
        ] {
            seed_event_row(
                &db,
                id,
                "m.room.message",
                None,
                stream,
                json!({"msgtype": "m.text", "body": id}),
            )
            .await;
        }
        (db, ctx)
    }

    /// `m.fully_read` through postReceipt is the same account-data marker as
    /// `setReadMarker`, not an ephemeral receipt; `m.read` stays ephemeral.
    #[tokio::test]
    async fn post_receipt_fully_read_writes_the_account_data_marker() {
        let (db, ctx) = receipt_fixture().await;
        let response = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!room:example.org/receipt/m.fully_read/$fully",
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .expect("fully read");
        assert_eq!(response.status(), http::StatusCode::OK);
        let data = shitpost_data::repo::account_data::get_account_data_for_room(
            &db,
            "@alice:example.org",
            "!room:example.org",
        )
        .await
        .unwrap();
        assert_eq!(data["m.fully_read"], json!({"event_id": "$fully"}));
        assert_eq!(receipt_rows(&db, "m.fully_read").await, 0);

        let response = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!room:example.org/receipt/m.read/$read",
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .expect("read receipt");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(receipt_rows(&db, "m.read").await, 1);
        // The marker did not move and no receipt was stored under it.
        let data = shitpost_data::repo::account_data::get_account_data_for_room(
            &db,
            "@alice:example.org",
            "!room:example.org",
        )
        .await
        .unwrap();
        assert_eq!(data["m.fully_read"], json!({"event_id": "$fully"}));
        assert_eq!(receipt_rows(&db, "m.fully_read").await, 0);
    }

    /// setReadMarker's fully-read half writes the same marker and its receipt
    /// halves stay ephemeral.
    #[tokio::test]
    async fn set_read_marker_writes_the_fully_read_marker_and_receipts() {
        let (db, ctx) = receipt_fixture().await;
        let response = set_read_marker(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!room:example.org/read_markers",
                Some("alice-token"),
                Some(json!({"m.fully_read": "$fully", "m.read": "$read"})),
            ),
        )
        .await
        .expect("read marker");
        assert_eq!(response.status(), http::StatusCode::OK);
        let data = shitpost_data::repo::account_data::get_account_data_for_room(
            &db,
            "@alice:example.org",
            "!room:example.org",
        )
        .await
        .unwrap();
        assert_eq!(data["m.fully_read"], json!({"event_id": "$fully"}));
        assert_eq!(receipt_rows(&db, "m.read").await, 1);
    }

    #[tokio::test]
    async fn set_read_marker_publishes_a_receipts_hint() {
        let (_db, ctx) = receipt_fixture().await;
        let mut hints = ctx.notify.subscribe();
        set_read_marker(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!room:example.org/read_markers",
                Some("alice-token"),
                Some(json!({"m.read": "$read"})),
            ),
        )
        .await
        .expect("read marker");
        let hint = tokio::time::timeout(Duration::from_secs(1), hints.recv())
            .await
            .expect("hint published")
            .unwrap();
        assert_eq!(&*hint, "receipts");
    }

    /// setReadMarker requires a body naming at least one marker, and validates
    /// every named event (exists, in this room, visible) before writing any.
    #[tokio::test]
    async fn set_read_marker_requires_a_body_and_validates_every_event() {
        let (db, ctx) = receipt_fixture().await;
        seed_event_row_in(
            &db,
            "!other:example.org",
            "@alice:example.org",
            "$other-room",
            "m.room.message",
            None,
            9,
            json!({"msgtype": "m.text", "body": "elsewhere"}),
        )
        .await;
        let uri = "/_matrix/client/v3/rooms/!room:example.org/read_markers";
        let post = |body: Option<Value>| {
            let ctx = &ctx;
            async move {
                set_read_marker(
                    ctx,
                    request(http::Method::POST, uri, Some("alice-token"), body),
                )
                .await
            }
        };

        // No body at all, and an object with no marker key.
        let error = post(None).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(receipt_error(&error)["errcode"], "M_NOT_JSON");
        let error = post(Some(json!({}))).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(receipt_error(&error)["errcode"], "M_INVALID_PARAM");

        // A missing event, and one that lives in another room, are 404.
        for event in ["$missing", "$other-room"] {
            let error = post(Some(json!({"m.read": event}))).await.unwrap_err();
            assert_eq!(
                error.0.status_code,
                http::StatusCode::NOT_FOUND,
                "event {event}"
            );
        }

        // Validation runs before any write: the valid `m.fully_read` half is
        // not stored when `m.read` names a missing event.
        let error = post(Some(
            json!({"m.fully_read": "$fully", "m.read": "$missing"}),
        ))
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);
        let data = shitpost_data::repo::account_data::get_account_data_for_room(
            &db,
            "@alice:example.org",
            "!room:example.org",
        )
        .await
        .unwrap();
        assert!(!data.contains_key("m.fully_read"));
        assert_eq!(receipt_rows(&db, "m.read").await, 0);

        // The thread root is a main-timeline event, and a thread reply is still
        // a valid main-timeline marker: both store, unthreaded.
        let response = post(Some(json!({
            "m.read": "$root",
            "m.read.private": "$in-thread",
        })))
        .await
        .expect("read marker");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(receipt_rows(&db, "m.read").await, 1);
        assert_eq!(receipt_rows(&db, "m.read.private").await, 1);
        let rows = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT DISTINCT thread_id FROM receipts_linearized".to_owned(),
            ))
            .await
            .unwrap();
        let threads: Vec<String> = rows
            .iter()
            .map(|row| row.try_get_by_index::<String>(0).unwrap())
            .collect();
        assert_eq!(threads, vec![String::new()], "markers are unthreaded");
    }

    /// `postReceipt` is rate-limited per user: the bucket is drained into a
    /// `429 M_LIMIT_EXCEEDED` with `Retry-After`, and another user's bucket is
    /// untouched by it.
    #[tokio::test]
    async fn post_receipt_is_rate_limited_per_user_with_retry_after() {
        let url = std::env::var("SHITPOST_TEST_REDIS_URL")
            .unwrap_or_else(|_| "redis://127.0.0.1:6379".to_owned());
        let (db, mut ctx) = receipt_fixture().await;
        let Ok(temp) = shitpost_ephemeral::Temp::connect(Some(&url)).await else {
            return;
        };
        ctx.temp = temp;
        // Separate users keep this bucket clear of the other receipt tests.
        for (user, token, device, stream) in [
            ("@bob:example.org", "bob-token", "BOBDEV", 20),
            ("@carol:example.org", "carol-token", "CAROLDEV", 21),
        ] {
            seed_user(&db, user, token, device).await;
            seed_membership(&db, "!room:example.org", user, "$join", "join", stream).await;
        }

        async fn post(ctx: &Ctx, token: &str) -> Result<Response> {
            let uri = "/_matrix/client/v3/rooms/!room:example.org/receipt/m.read/$read";
            post_receipt(
                ctx,
                request(http::Method::POST, uri, Some(token), Some(json!({}))),
            )
            .await
        }

        let mut limited = None;
        for _ in 0..RC_RECEIPT.burst_count * 3 {
            match post(&ctx, "bob-token").await {
                Ok(_) => {}
                Err(error) => {
                    limited = Some(error);
                    break;
                }
            }
        }
        let error = limited.expect("the burst is exhausted");
        assert_eq!(error.0.status_code, http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(receipt_error(&error)["errcode"], "M_LIMIT_EXCEEDED");
        let response = error.0.clone().try_into_http_response::<Vec<u8>>().unwrap();
        assert!(
            response.headers().contains_key(http::header::RETRY_AFTER),
            "the 429 carries Retry-After"
        );

        // Carol has her own bucket.
        post(&ctx, "carol-token")
            .await
            .expect("another user is not limited");
    }

    /// The `thread_id` rows of receipts.yaml's 400: non-string, empty,
    /// incompatible receipt type, and an event outside the named thread.
    #[tokio::test]
    async fn post_receipt_validates_the_thread_id() {
        let (db, ctx) = receipt_fixture().await;
        seed_relation(&db, "$in-thread", "$root", "m.thread").await;

        let post = |event: &str, body: Value| {
            let ctx = &ctx;
            let uri = format!("/_matrix/client/v3/rooms/!room:example.org/receipt/m.read/{event}");
            async move {
                post_receipt(
                    ctx,
                    request(http::Method::POST, &uri, Some("alice-token"), Some(body)),
                )
                .await
            }
        };

        for body in [json!({"thread_id": 7}), json!({"thread_id": ""})] {
            let error = post("$event", body).await.unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
            assert_eq!(receipt_error(&error)["errcode"], "M_INVALID_PARAM");
        }

        // `m.fully_read` takes no thread at all.
        let uri = "/_matrix/client/v3/rooms/!room:example.org/receipt/m.fully_read/$fully";
        let error = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                uri,
                Some("alice-token"),
                Some(json!({"thread_id": "main"})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(receipt_error(&error)["errcode"], "M_INVALID_PARAM");

        // A thread receipt for an event in another thread / the main timeline.
        let error = post("$main-event", json!({"thread_id": "$root"}))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(receipt_error(&error)["errcode"], "M_INVALID_PARAM");
        let error = post("$in-thread", json!({"thread_id": "main"}))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(receipt_error(&error)["errcode"], "M_INVALID_PARAM");

        // Matching thread and a main-timeline event under `main` both store.
        let response = post("$in-thread", json!({"thread_id": "$root"}))
            .await
            .expect("thread receipt");
        assert_eq!(response.status(), http::StatusCode::OK);
        let response = post("$root", json!({"thread_id": "main"}))
            .await
            .expect("main receipt");
        assert_eq!(response.status(), http::StatusCode::OK);
        let rows = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT event_id, thread_id FROM receipts_linearized ORDER BY event_id".to_owned(),
            ))
            .await
            .unwrap();
        let stored: Vec<(String, String)> = rows
            .iter()
            .map(|row| {
                (
                    row.try_get_by_index::<String>(0).unwrap(),
                    row.try_get_by_index::<String>(1).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            stored,
            vec![
                ("$in-thread".to_owned(), "$root".to_owned()),
                ("$root".to_owned(), "main".to_owned()),
            ]
        );
    }

    /// Receipts require a JSON object body, reject unknown receipt types, and
    /// record the receipt time while bumping local presence.
    #[tokio::test]
    async fn post_receipt_requires_json_and_stores_the_receipt_time() {
        let (db, ctx) = receipt_fixture().await;
        let uri = "/_matrix/client/v3/rooms/!room:example.org/receipt/m.read/$read";

        // No body at all.
        let error = post_receipt(
            &ctx,
            request(http::Method::POST, uri, Some("alice-token"), None),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(receipt_error(&error)["errcode"], "M_NOT_JSON");

        // Unknown receipt type.
        let unknown = "/_matrix/client/v3/rooms/!room:example.org/receipt/m.unknown/$read";
        let error = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                unknown,
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(receipt_error(&error)["errcode"], "M_INVALID_PARAM");

        // An event that does not exist is a 404.
        let missing = "/_matrix/client/v3/rooms/!room:example.org/receipt/m.read/$missing";
        let error = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                missing,
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::NOT_FOUND);

        // A valid receipt stores its `ts` and bumps presence activity.
        let response = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                uri,
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .expect("receipt");
        assert_eq!(response.status(), http::StatusCode::OK);
        let rows = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT data FROM receipts_linearized WHERE event_id = '$read'".to_owned(),
            ))
            .await
            .unwrap();
        let data: String = rows[0].try_get_by_index(0).unwrap();
        let data: Value = serde_json::from_str(&data).unwrap();
        assert!(
            data["ts"].as_i64().is_some_and(|ts| ts > 0),
            "the receipt time is stored: {data}"
        );
        let presence = shitpost_data::repo::ephemeral::get_presence_for_user(&db, &session_user())
            .await
            .unwrap()
            .expect("presence");
        assert!(presence.currently_active);
        assert!(presence.last_active_ts > 0);
    }

    /// A receipt on the thread root names the root itself as `thread_id`, which
    /// is valid even though `get_thread_id(root)` reports `main`.
    #[tokio::test]
    async fn post_receipt_accepts_the_thread_root_as_thread_id() {
        let (db, ctx) = receipt_fixture().await;
        let response = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!room:example.org/receipt/m.read/$root",
                Some("alice-token"),
                Some(json!({"thread_id": "$root"})),
            ),
        )
        .await
        .expect("root thread receipt");
        assert_eq!(response.status(), http::StatusCode::OK);
        let rows = db
            .query_all_raw(shitpost_data::sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT event_id, thread_id FROM receipts_linearized".to_owned(),
            ))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].try_get_by_index::<String>(0).unwrap(), "$root");
        assert_eq!(rows[0].try_get_by_index::<String>(1).unwrap(), "$root");
    }

    /// With presence disabled, a receipt stores no presence row.
    #[tokio::test]
    async fn post_receipt_skips_presence_when_disabled() {
        let (db, mut ctx) = receipt_fixture().await;
        ctx.config.presence.enabled = false;
        let response = post_receipt(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!room:example.org/receipt/m.read/$read",
                Some("alice-token"),
                Some(json!({})),
            ),
        )
        .await
        .expect("receipt");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(
            shitpost_data::repo::ephemeral::get_presence_for_user(&db, &session_user())
                .await
                .unwrap()
                .is_none(),
            "presence disabled: no presence row is written"
        );
    }

    fn session_user() -> ruma::OwnedUserId {
        ruma::user_id!("@alice:example.org").to_owned()
    }

    /// sync.yaml's `set_presence`: omitted marks the client online, `offline`
    /// leaves the stored state alone, `unavailable` marks it idle.
    #[tokio::test]
    async fn sync_applies_set_presence() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let alice = ruma::user_id!("@alice:example.org");

        let presence = |uri: &'static str| {
            let ctx = &ctx;
            async move {
                sync(
                    ctx,
                    request(http::Method::GET, uri, Some("alice-token"), None),
                )
                .await
            }
        };

        // Omitted (ruma's default is `online`).
        let response = presence("/_matrix/client/v3/sync?timeout=0")
            .await
            .expect("default sync");
        assert_eq!(response.status(), http::StatusCode::OK);
        let stored = shitpost_data::repo::ephemeral::get_presence_for_user(&db, alice)
            .await
            .unwrap()
            .expect("presence row");
        assert_eq!(stored.state, "online");
        assert!(stored.currently_active);

        // `offline` does not mark the client online: the stored state stays.
        let response = presence("/_matrix/client/v3/sync?timeout=0&set_presence=offline")
            .await
            .expect("offline sync");
        assert_eq!(response.status(), http::StatusCode::OK);
        let stored = shitpost_data::repo::ephemeral::get_presence_for_user(&db, alice)
            .await
            .unwrap()
            .expect("presence row");
        assert_eq!(stored.state, "online");

        // `unavailable` marks the client idle.
        let response = presence("/_matrix/client/v3/sync?timeout=0&set_presence=unavailable")
            .await
            .expect("unavailable sync");
        assert_eq!(response.status(), http::StatusCode::OK);
        let stored = shitpost_data::repo::ephemeral::get_presence_for_user(&db, alice)
            .await
            .unwrap()
            .expect("presence row");
        assert_eq!(stored.state, "unavailable");
        assert!(!stored.currently_active);
    }

    fn presence_request(
        method: http::Method,
        uri: &str,
        body: Option<Value>,
    ) -> HttpRequest<Bytes> {
        request(method, uri, Some("alice-token"), body)
    }

    #[tokio::test]
    async fn set_presence_publishes_a_presence_hint() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let mut hints = ctx.notify.subscribe();
        set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                "/_matrix/client/v3/presence/@alice:example.org/status",
                Some(json!({"presence": "online"})),
            ),
        )
        .await
        .expect("set presence");
        let hint = tokio::time::timeout(Duration::from_secs(1), hints.recv())
            .await
            .expect("hint published")
            .unwrap();
        assert_eq!(&*hint, "presence");
    }

    /// setPresence without a `status_msg` must not clear the stored message;
    /// an explicit `null` does.
    #[tokio::test]
    async fn set_presence_keeps_status_msg_unless_cleared() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let alice = ruma::user_id!("@alice:example.org");

        set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                "/_matrix/client/v3/presence/@alice:example.org/status",
                Some(json!({"presence": "online", "status_msg": "At work"})),
            ),
        )
        .await
        .expect("set presence");
        // No status_msg in the body: the message stays.
        set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                "/_matrix/client/v3/presence/@alice:example.org/status",
                Some(json!({"presence": "unavailable"})),
            ),
        )
        .await
        .expect("set presence");
        let stored = shitpost_data::repo::ephemeral::get_presence_for_user(&db, alice)
            .await
            .unwrap()
            .expect("presence row");
        assert_eq!(stored.state, "unavailable");
        assert_eq!(stored.status_msg.as_deref(), Some("At work"));

        // Explicit null clears it.
        set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                "/_matrix/client/v3/presence/@alice:example.org/status",
                Some(json!({"presence": "unavailable", "status_msg": null})),
            ),
        )
        .await
        .expect("set presence");
        let stored = shitpost_data::repo::ephemeral::get_presence_for_user(&db, alice)
            .await
            .unwrap()
            .expect("presence row");
        assert_eq!(stored.status_msg, None);
    }

    #[tokio::test]
    async fn set_presence_rejects_unknown_keys_and_bad_status_msg() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let uri = "/_matrix/client/v3/presence/@alice:example.org/status";

        let error = set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                uri,
                Some(json!({"presence": "online", "bogus": 1})),
            ),
        )
        .await
        .expect_err("unknown key");
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);

        let error = set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                uri,
                Some(json!({"presence": "online", "status_msg": 7})),
            ),
        )
        .await
        .expect_err("non-string status_msg");
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);

        let long = "a".repeat(5001);
        let error = set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                uri,
                Some(json!({"presence": "online", "status_msg": long})),
            ),
        )
        .await
        .expect_err("oversized status_msg");
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
    }

    /// A user whose presence row was never written reads back offline instead
    /// of 404, and a lapsed live record drops the active bit.
    #[tokio::test]
    async fn get_presence_missing_row_is_offline_and_stale_online_is_inactive() {
        let db = test_db().await;
        let ctx = test_ctx(db.clone()).await;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let alice = ruma::user_id!("@alice:example.org");
        let uri = "/_matrix/client/v3/presence/@alice:example.org/status";

        let response = get_presence(&ctx, presence_request(http::Method::GET, uri, None))
            .await
            .expect("get presence");
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["presence"], json!("offline"));
        assert_eq!(body["currently_active"], json!(false));
        assert_eq!(body["last_active_ago"], json!(0));

        // A durable `online` row reads back as online. With no temporary store
        // (the test `Temp` is not configured) the durable active bit is the
        // only liveness source, so it is preserved.
        let now = shitpost_data::repo::auth::now_ms();
        shitpost_data::repo::ephemeral::update_presence(
            &db,
            &[shitpost_core::types::UserPresenceState {
                user_id: alice.to_string(),
                state: "online".to_owned(),
                last_active_ts: now,
                last_user_sync_ts: now,
                status_msg: None,
                currently_active: true,
            }],
        )
        .await
        .unwrap();
        let response = get_presence(&ctx, presence_request(http::Method::GET, uri, None))
            .await
            .expect("get presence");
        let body = body_json(response).await;
        assert_eq!(body["presence"], json!("online"));
        assert_eq!(body["currently_active"], json!(true));
    }

    #[tokio::test]
    async fn disabled_presence_reads_offline_and_put_is_a_noop() {
        let db = test_db().await;
        let mut ctx = test_ctx(db.clone()).await;
        ctx.config.presence.enabled = false;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        let alice = ruma::user_id!("@alice:example.org");
        let uri = "/_matrix/client/v3/presence/@alice:example.org/status";

        set_presence(
            &ctx,
            presence_request(
                http::Method::PUT,
                uri,
                Some(json!({"presence": "online", "status_msg": "Hi"})),
            ),
        )
        .await
        .expect("put is a no-op");
        assert!(
            shitpost_data::repo::ephemeral::get_presence_for_user(&db, alice)
                .await
                .unwrap()
                .is_none()
        );

        let response = get_presence(&ctx, presence_request(http::Method::GET, uri, None))
            .await
            .expect("get presence");
        let body = body_json(response).await;
        assert_eq!(body["presence"], json!("offline"));
        assert_eq!(body["currently_active"], json!(false));
        assert!(body.get("status_msg").is_none());
    }

    /// `filter_timeline_limit` clamps the stored timeline limit.
    #[tokio::test]
    async fn define_filter_clamps_the_timeline_limit() {
        let db = test_db().await;
        let mut ctx = test_ctx(db.clone()).await;
        ctx.config.filter_timeline_limit = 5;
        seed_user(&db, "@alice:example.org", "alice-token", "ALICEDEV").await;

        let response = define_filter(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/user/@alice:example.org/filter",
                Some("alice-token"),
                Some(json!({"room": {"timeline": {"limit": 50}}})),
            ),
        )
        .await
        .expect("define filter");
        let created = body_json(response).await;
        let filter_id = created["filter_id"].as_str().expect("filter_id");
        let stored = shitpost_data::repo::account_data::get_user_filter(
            &db,
            "@alice:example.org",
            filter_id.parse().unwrap(),
        )
        .await
        .unwrap()
        .expect("stored filter");
        assert_eq!(stored["room"]["timeline"]["limit"], json!(5));

        let collection = FilterCollection::resolve(&ctx, "@alice:example.org", Some(filter_id))
            .await
            .expect("resolve");
        assert_eq!(collection.timeline_limit(), 5);
    }
}
