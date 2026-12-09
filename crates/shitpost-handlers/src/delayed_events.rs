//! MSC4140 delayed events.
//!
//! Rows live on the sender's home shard. The schedule and management/get
//! routes run there (the edge routes management/get by access-token home, and
//! a schedule request's room id must not pull it to the room placement). Only
//! the actual event insertion happens on the room placement: the worker and
//! the `send` action hand the row over with the normal signed internal hop,
//! and the placement builds it against the *then-current* room state.
//!
//! The worker is region-scoped, claims due rows with a 30 s lease and a
//! `scheduled -> sending` CAS, and finalises `sent`/`error`. A `send` action
//! runs the same delivery synchronously and reverts to `scheduled` on failure
//! (MSC4140: the row survives a failed send and the ordinary endpoint's error
//! is returned). `cancel`/`restart` CAS `scheduled` and answer 409 on a
//! conflicting final state.

use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use bytes::Bytes;
use http::{Method, Request as HttpRequest, StatusCode, header};
use ruma::api::error::RetryAfter;
use ruma::api::error::{Error as RumaError, ErrorBody};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::delayed_events as repo;

use crate::message::ClientEventRequest;
use crate::{Ctx, event_auth, internal, message};

const INTERVAL: Duration = Duration::from_secs(1);
const BATCH: u64 = 100;
const RETENTION_INTERVAL_TICKS: u32 = 300;

/// Rate limits, separate per endpoint family. The send-time `msg:` bucket is
/// consumed separately inside delivery, exactly like an ordinary send.
const RC_SCHEDULE: shitpost_ephemeral::RateLimit = shitpost_ephemeral::RateLimit {
    burst_count: 20,
    rate_hz: 5.0,
};
const RC_ACTION: shitpost_ephemeral::RateLimit = shitpost_ephemeral::RateLimit {
    burst_count: 10,
    rate_hz: 2.0,
};
const RC_GET: shitpost_ephemeral::RateLimit = shitpost_ephemeral::RateLimit {
    burst_count: 20,
    rate_hz: 10.0,
};

fn now_ms() -> i64 {
    shitpost_data::repo::auth::now_ms()
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

fn decode(segment: &str) -> String {
    percent_encoding::percent_decode_str(segment)
        .decode_utf8_lossy()
        .into_owned()
}

/// Path segments after `marker`, in order, or `None` when the path is short.
fn after(path: &str, marker: &str, count: usize) -> Option<Vec<String>> {
    let mut segments = path.split('/');
    while let Some(segment) = segments.next() {
        if segment == marker {
            let out: Vec<String> = segments.take(count).map(decode).collect();
            return (out.len() == count).then_some(out);
        }
    }
    None
}

fn query_param<'a>(request: &'a HttpRequest<Bytes>, name: &str) -> Option<&'a str> {
    let query = request.uri().query()?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (decode(key) == name).then_some(value)
    })
}

fn json_response(status: StatusCode, body: &Value) -> Result<Response> {
    let body = serde_json::to_vec(body)
        .map_err(|error| ApiError::internal_error(format!("response body: {error}")))?;
    http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .map_err(|error| ApiError::internal_error(format!("response build: {error}")))
}

fn empty_action_response() -> Result<Response> {
    json_response(StatusCode::OK, &json!({}))
}

async fn authenticate(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    crate::auth::login::authenticate_route(ctx, request).await
}

/// Both stable and unstable delayed-event routes are hidden from users whose
/// switch (global or per-user) disables MSC4140. A per-user row overrides the
/// global switch in either direction; a disabled route fails with the stable
/// scheduling error, `403 M_FORBIDDEN`, on either spelling.
async fn ensure_enabled(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !crate::experimental_features::enabled(
        &ctx.database,
        user_id,
        "org.matrix.msc4140",
        ctx.config.delayed_events.enabled,
    )
    .await?
    {
        return Err(ApiError::forbidden("Delayed events are disabled"));
    }
    Ok(())
}

async fn consume(ctx: &Ctx, key: &str, limit: shitpost_ephemeral::RateLimit) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(key, limit, 1, true)
        .await
        .map_err(|error| ApiError::internal_error(format!("rate limit: {error}")))?;
    if outcome.allowed {
        Ok(())
    } else {
        Err(ApiError::limit_exceeded(
            outcome.retry_after.map(RetryAfter::Delay),
        ))
    }
}

fn self_region(ctx: &Ctx) -> String {
    ctx.cluster
        .as_ref()
        .map(|cluster| cluster.self_region().to_owned())
        .unwrap_or_default()
}

fn is_unstable_route(path: &str) -> bool {
    path.starts_with("/_matrix/client/unstable/org.matrix.msc4140/")
}

/// `400` oversized-delay error. MSC4140's unstable route carries the
/// namespaced errcode; the stable route uses the stable `M_DELAY_TOO_LARGE`.
fn delay_too_large(unstable: bool, max: u64) -> ApiError {
    event_auth::custom_code_error(
        StatusCode::BAD_REQUEST,
        if unstable {
            "ORG.MATRIX.MSC4140_DELAY_TOO_LARGE"
        } else {
            "M_DELAY_TOO_LARGE"
        },
        format!("The delay must not exceed {max} ms"),
    )
}

/// Does `event_type` name a state event? The check is on the wire name so an
/// unknown custom state type is still caught.
fn is_state_event_type(event_type: &ruma::events::TimelineEventType) -> bool {
    matches!(
        event_type.to_string().as_str(),
        "m.room.aliases"
            | "m.room.avatar"
            | "m.room.canonical_alias"
            | "m.room.create"
            | "m.room.encryption"
            | "m.room.guest_access"
            | "m.room.history_visibility"
            | "m.room.join_rules"
            | "m.room.member"
            | "m.room.name"
            | "m.room.pinned_events"
            | "m.room.power_levels"
            | "m.room.server_acl"
            | "m.room.third_party_invite"
            | "m.room.tombstone"
            | "m.room.topic"
            | "m.space.child"
            | "m.space.parent"
            | "m.call.member"
            | "m.policy.rule.room"
            | "m.policy.rule.server"
            | "m.policy.rule.user"
    )
}

/// `409 M_UNKNOWN` — the row is in a final state that conflicts with the
/// requested action.
fn conflict(message: &str) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ruma::api::error::ErrorKind::Unknown,
        message,
    )
}

fn random_delay_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("entropy");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Serialize concurrent schedules of one user by locking their `users` row in
/// the caller's transaction. Without this the `max_scheduled` count-read and
/// the insert can interleave and both pass the cap. PostgreSQL takes a row
/// lock; SQLite serializes writes anyway, so the suffix is skipped there.
///
/// A missing user row (deactivated mid-flight) still holds the transaction's
/// write lock in practice; it cannot schedule anything either way.
async fn lock_user(txn: &shitpost_data::sea_orm::DatabaseTransaction, user_id: &str) -> Result<()> {
    use shitpost_data::sea_orm::{ConnectionTrait, DbBackend};
    let backend = txn.get_database_backend();
    let suffix = if backend == DbBackend::Postgres {
        " FOR UPDATE"
    } else {
        ""
    };
    txn.query_one_raw(shitpost_data::repo::sql_stmt(
        backend,
        format!("SELECT name FROM users WHERE name = ?{suffix}"),
        vec![user_id.to_owned().into()],
    ))
    .await
    .map_err(db)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// schedule
// ---------------------------------------------------------------------------

struct Schedule {
    user_id: String,
    device_id: Option<String>,
    room_id: String,
    event_type: String,
    state_key: Option<String>,
    content_json: String,
    delay_ms: i64,
    sticky_duration_ms: Option<u32>,
    origin_server_ts: Option<i64>,
    region: String,
    created_ts: i64,
}

/// `PUT /_matrix/client/*/rooms/{roomId}/delayed_event/{eventType}/{txnId}`
pub async fn send_delayed_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;

    let path = request.uri().path().to_owned();
    let [room_id]: [String; 1] = after(&path, "rooms", 1)
        .ok_or_else(|| ApiError::unrecognized("Bad delayed_event path"))?
        .try_into()
        .map_err(|_| ApiError::unrecognized("Bad delayed_event path"))?;
    let [event_type, txn_id]: [String; 2] = after(&path, "delayed_event", 2)
        .ok_or_else(|| ApiError::unrecognized("Bad delayed_event path"))?
        .try_into()
        .map_err(|_| ApiError::unrecognized("Bad delayed_event path"))?;
    let room_id: ruma::OwnedRoomId = room_id
        .parse()
        .map_err(|error| ApiError::invalid_param(format!("roomId: {error}")))?;
    let event_type: ruma::events::TimelineEventType = event_type.as_str().to_owned().into();

    let body: Value = serde_json::from_slice(request.body())?;
    let object = body
        .as_object()
        .ok_or_else(|| ApiError::bad_json("Request body must be an object"))?;
    let delay_ms = object
        .get("delay_ms")
        .and_then(Value::as_u64)
        .filter(|delay| *delay > 0)
        .ok_or_else(|| ApiError::bad_json("delay_ms must be a positive integer"))?;
    if delay_ms > ctx.config.delayed_events.max_delay_ms {
        return Err(delay_too_large(
            is_unstable_route(&path),
            ctx.config.delayed_events.max_delay_ms,
        ));
    }
    let content = object
        .get("content")
        .filter(|content| content.is_object())
        .ok_or_else(|| ApiError::bad_json("content must be a JSON object"))?;
    let state_key = match object.get("state_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(key)) => Some(key.clone()),
        Some(_) => return Err(ApiError::bad_json("state_key must be a string")),
    };
    let sticky_duration_ms = object
        .get("org.matrix.msc4354.sticky_duration_ms")
        .or_else(|| object.get("sticky_duration_ms"))
        .map(|value| {
            value
                .as_u64()
                .filter(|value| *value > 0)
                .map(|value| u32::try_from(value).unwrap_or(u32::MAX).min(3_600_000))
                .ok_or_else(|| {
                    ApiError::invalid_param("sticky_duration_ms must be a positive integer")
                })
        })
        .transpose()?
        .filter(|_| ctx.config.msc4354_enabled);
    if sticky_duration_ms.is_some() && state_key.is_some() {
        return Err(ApiError::invalid_param(
            "sticky_duration_ms and state_key are mutually exclusive",
        ));
    }
    // The event type dictates part of the shape: a message needs its
    // `msgtype`, a redaction its `redacts`, and a state event its
    // `state_key` (the member rule below is the specialized case).
    if event_type == ruma::events::TimelineEventType::RoomMessage
        && content.get("msgtype").and_then(Value::as_str).is_none()
    {
        return Err(ApiError::bad_json(
            "m.room.message requires a string content.msgtype",
        ));
    }
    if event_type == ruma::events::TimelineEventType::RoomRedaction
        && content.get("redacts").and_then(Value::as_str).is_none()
    {
        return Err(ApiError::bad_json(
            "m.room.redaction requires a string content.redacts",
        ));
    }
    if event_type != ruma::events::TimelineEventType::RoomMember
        && is_state_event_type(&event_type)
        && state_key.is_none()
    {
        return Err(ApiError::bad_json("State events require a state_key"));
    }
    // A member event is dispatched through the membership pipeline at
    // delivery, which requires the shape a member event must have.
    if event_type == ruma::events::TimelineEventType::RoomMember
        && (state_key.is_none() || content.get("membership").and_then(Value::as_str).is_none())
    {
        return Err(ApiError::bad_json(
            "m.room.member requires a state_key and an object content.membership",
        ));
    }

    // Scheduling-time membership check (MSC4140 SHOULD); the authoritative
    // auth check runs at send time against the then-current state.
    let joined =
        crate::membership_projection::membership(ctx, session.user_id.as_str(), room_id.as_str())
            .await?
            .as_deref()
            == Some("join");
    if !joined {
        return Err(ApiError::forbidden("User not in room"));
    }

    // `?ts=` is application-service-only, and becomes the eventual
    // `origin_server_ts`. `finalised_ts` stays the wall clock. A malformed
    // value is a 400, not a silently dropped timestamp.
    let origin_server_ts =
        match query_param(&request, "ts").filter(|_| session.appservice_id.is_some()) {
            None => None,
            Some(raw) => Some(
                raw.parse::<i64>()
                    .map_err(|_| ApiError::invalid_param("ts must be a millisecond timestamp"))?,
            ),
        };

    let sender = session.user_id.to_string();
    consume(ctx, &format!("rc_delayed_schedule:{sender}"), RC_SCHEDULE).await?;

    let schedule = Schedule {
        user_id: sender.clone(),
        device_id: session.device_id.as_ref().map(ToString::to_string),
        room_id: room_id.to_string(),
        event_type: event_type.to_string(),
        state_key,
        content_json: content.to_string(),
        delay_ms: i64::try_from(delay_ms).unwrap_or(i64::MAX),
        sticky_duration_ms,
        origin_server_ts,
        region: self_region(ctx),
        created_ts: now_ms(),
    };
    let key = shitpost_core::types::TxnCacheKey {
        requester_key: crate::auth::txn::requester_key(
            &sender,
            session.device_id.as_ref().map(|id| id.as_str()),
            session.is_guest,
            session.appservice_id.as_deref(),
        ),
        txn_id: txn_id.clone(),
    };
    let max_scheduled = ctx.config.delayed_events.max_scheduled;
    let schedule = Arc::new(schedule);
    let (_, body) = crate::auth::txn::fetch_or_execute(
        ctx,
        &key,
        "PUT",
        &path,
        async { Ok::<_, ApiError>(Arc::clone(&schedule)) },
        move |txn, schedule| {
            Box::pin(async move {
                // Serialize against a concurrent schedule by this user so the
                // cap check and the insert below are one atomic step.
                lock_user(txn, &schedule.user_id).await?;
                let scheduled = repo::count_scheduled(txn, &schedule.user_id)
                    .await
                    .map_err(db)?;
                if scheduled >= max_scheduled as i64 {
                    let now = now_ms();
                    let retry = repo::next_due(txn, &schedule.user_id)
                        .await
                        .map_err(db)?
                        .map(|due| ((due - now).max(0) as u64).div_ceil(1000))
                        .unwrap_or(1);
                    return Err(ApiError::limit_exceeded(Some(RetryAfter::Delay(
                        Duration::from_secs(retry),
                    ))));
                }
                let delay_id = random_delay_id();
                let row = repo::DelayedEventRow {
                    delay_id: delay_id.clone(),
                    user_id: schedule.user_id.clone(),
                    device_id: schedule.device_id.clone(),
                    token_hash: None,
                    room_id: schedule.room_id.clone(),
                    event_type: schedule.event_type.clone(),
                    state_key: schedule.state_key.clone(),
                    content_json: schedule.content_json.clone(),
                    delay_ms: schedule.delay_ms,
                    sticky_duration_ms: schedule.sticky_duration_ms.map(i64::from),
                    running_since: schedule.created_ts,
                    due_ts: schedule.created_ts.saturating_add(schedule.delay_ms),
                    origin_server_ts: schedule.origin_server_ts,
                    region: schedule.region.clone(),
                    status: "scheduled".to_owned(),
                    event_id: None,
                    error_json: None,
                    finalised_ts: None,
                    lease_ts: 0,
                    created_ts: schedule.created_ts,
                };
                repo::insert(txn, &row).await.map_err(db)?;
                Ok((200, json!({ "delay_id": delay_id })))
            })
        },
    )
    .await?;
    json_response(StatusCode::OK, &body)
}

// ---------------------------------------------------------------------------
// management actions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Action {
    Send,
    Cancel,
    Restart,
}

/// `POST /_matrix/client/*/delayed_events/{delayId}/{action}`
pub async fn update_delayed_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let path = request.uri().path().to_owned();
    let [delay_id, action]: [String; 2] = after(&path, "delayed_events", 2)
        .ok_or_else(|| ApiError::unrecognized("Bad delayed_events path"))?
        .try_into()
        .map_err(|_| ApiError::unrecognized("Bad delayed_events path"))?;
    let action = match action.as_str() {
        "send" => Action::Send,
        "cancel" => Action::Cancel,
        "restart" => Action::Restart,
        other => return Err(ApiError::not_found(format!("Unknown action {other}"))),
    };
    let user = session.user_id.to_string();
    consume(ctx, &format!("rc_delayed_action:{user}"), RC_ACTION).await?;

    // A management action races the worker on the same row. Re-read after a
    // lost CAS and decide again from the winner's state.
    for _ in 0..3 {
        let Some(row) = repo::get_for_user(&ctx.database, &delay_id, &user)
            .await
            .map_err(db)?
        else {
            return Err(ApiError::not_found("Unknown delay_id"));
        };
        match action {
            Action::Send => match row.status.as_str() {
                "sent" => return empty_action_response(),
                "cancelled" | "error" => return Err(conflict("Delayed event is finalised")),
                "sending" => {}
                "scheduled" => {
                    if let Some(lease) = repo::begin_send(&ctx.database, &delay_id)
                        .await
                        .map_err(db)?
                    {
                        match deliver(ctx, &SendJob::from_row(&row)).await {
                            Ok(event_id) => {
                                repo::finish(
                                    &ctx.database,
                                    &delay_id,
                                    lease,
                                    "sent",
                                    Some(&event_id),
                                    None,
                                )
                                .await
                                .map_err(db)?;
                                return empty_action_response();
                            }
                            Err(error) => {
                                // The row stays scheduled (MSC4140): the
                                // client sees the ordinary send error and can
                                // retry.
                                let _ = repo::revert_to_scheduled(&ctx.database, &delay_id, lease)
                                    .await;
                                return Err(error);
                            }
                        }
                    }
                }
                _ => return Err(ApiError::internal_error("unknown delayed status")),
            },
            Action::Cancel => match row.status.as_str() {
                "cancelled" | "error" => return empty_action_response(),
                "sent" => return Err(conflict("Delayed event was already sent")),
                "scheduled" => {
                    if repo::cancel(&ctx.database, &delay_id).await.map_err(db)? {
                        return empty_action_response();
                    }
                }
                "sending" => return Err(conflict("Delayed event is being sent")),
                _ => return Err(ApiError::internal_error("unknown delayed status")),
            },
            Action::Restart => match row.status.as_str() {
                "scheduled" => {
                    let due = now_ms().saturating_add(row.delay_ms);
                    if repo::restart(&ctx.database, &delay_id, due)
                        .await
                        .map_err(db)?
                    {
                        return empty_action_response();
                    }
                }
                // Restart differs from send/cancel: it never finalises the
                // row, and every final outcome conflicts with it. A worker
                // lease is not final, but its timer cannot be reset mid-send.
                "sent" | "cancelled" | "error" => {
                    return Err(conflict("Delayed event is finalised"));
                }
                "sending" => return Err(conflict("Delayed event is being sent")),
                _ => return Err(ApiError::internal_error("unknown delayed status")),
            },
        }
    }
    Err(conflict("Delayed event changed concurrently"))
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/*/delayed_events/{delayId}`
pub async fn get_delayed_event(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let path = request.uri().path().to_owned();
    let [delay_id]: [String; 1] = after(&path, "delayed_events", 1)
        .ok_or_else(|| ApiError::unrecognized("Bad delayed_events path"))?
        .try_into()
        .map_err(|_| ApiError::unrecognized("Bad delayed_events path"))?;
    let user = session.user_id.to_string();
    consume(ctx, &format!("rc_delayed_get:{user}"), RC_GET).await?;

    let Some(row) = repo::get_for_user(&ctx.database, &delay_id, &user)
        .await
        .map_err(db)?
    else {
        return Err(ApiError::not_found("Unknown delay_id"));
    };

    let mut body = Map::new();
    body.insert("delay_id".to_owned(), json!(row.delay_id));
    body.insert("room_id".to_owned(), json!(row.room_id));
    body.insert("type".to_owned(), json!(row.event_type));
    if let Some(state_key) = row.state_key {
        body.insert("state_key".to_owned(), json!(state_key));
    }
    body.insert(
        "content".to_owned(),
        serde_json::from_str(&row.content_json).unwrap_or_else(|_| json!({})),
    );
    body.insert("delay_ms".to_owned(), json!(row.delay_ms));
    body.insert("delayed_since_ts".to_owned(), json!(row.running_since));
    if let Some(finalised_ts) = row.finalised_ts {
        let mut finalised = Map::new();
        if let Some(event_id) = row.event_id {
            finalised.insert("event_id".to_owned(), json!(event_id));
        }
        if let Some(error) = row.error_json {
            finalised.insert(
                "error".to_owned(),
                serde_json::from_str(&error).unwrap_or_else(|_| json!({})),
            );
        }
        finalised.insert("finalised_ts".to_owned(), json!(finalised_ts));
        body.insert("finalised".to_owned(), Value::Object(finalised));
    }
    json_response(StatusCode::OK, &Value::Object(body))
}

// ---------------------------------------------------------------------------
// delivery
// ---------------------------------------------------------------------------

/// The fields delivery needs, from either a stored row or the internal hop.
struct SendJob {
    delay_id: String,
    user_id: String,
    device_id: Option<String>,
    room_id: String,
    event_type: String,
    state_key: Option<String>,
    content: Value,
    origin_server_ts: Option<i64>,
    sticky_duration_ms: Option<u32>,
}

impl SendJob {
    fn from_row(row: &repo::DelayedEventRow) -> Self {
        Self {
            delay_id: row.delay_id.clone(),
            user_id: row.user_id.clone(),
            device_id: row.device_id.clone(),
            room_id: row.room_id.clone(),
            event_type: row.event_type.clone(),
            state_key: row.state_key.clone(),
            content: serde_json::from_str(&row.content_json).unwrap_or_else(|_| json!({})),
            origin_server_ts: row.origin_server_ts,
            sticky_duration_ms: row.sticky_duration_ms.and_then(|v| u32::try_from(v).ok()),
        }
    }
}

#[derive(Deserialize)]
struct WireJob {
    delay_id: String,
    user_id: String,
    room_id: String,
    event_type: String,
    state_key: Option<String>,
    content: Value,
    origin_server_ts: Option<i64>,
    sticky_duration_ms: Option<u32>,
}

/// Deliver through the room placement: locally when this process is the
/// placement (or there is no cluster), otherwise with the signed second hop.
async fn deliver(ctx: &Ctx, job: &SendJob) -> Result<String> {
    let Some(cluster) = &ctx.cluster else {
        return deliver_local(ctx, job).await;
    };
    let placement = cluster
        .ensure_room(&job.room_id)
        .await
        .map_err(|error| ApiError::internal_error(format!("placement: {error}")))?;
    if placement.region == cluster.self_region() {
        return deliver_local(ctx, job).await;
    }
    let base = cluster
        .region_urls()
        .get(&placement.region)
        .ok_or_else(|| ApiError::internal_error("unknown region"))?;
    let encode = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let uri = format!(
        "/_internal/rooms/{}/delayed-events/send",
        encode(&job.room_id)
    );
    let body = serde_json::to_vec(&json!({
        "delay_id": job.delay_id,
        "user_id": job.user_id,
        "device_id": job.device_id,
        "room_id": job.room_id,
        "event_type": job.event_type,
        "state_key": job.state_key,
        "content": job.content,
        "origin_server_ts": job.origin_server_ts,
    }))
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let session = Session {
        user_id: job
            .user_id
            .parse()
            .map_err(|_| ApiError::unknown_token(false))?,
        device_id: job.device_id.clone().map(Into::into),
        appservice_id: None,
        is_guest: false,
    };
    let assertion = internal::assertion(
        ctx,
        &session,
        internal::AssertionTarget::new(&job.room_id, placement.fence, &placement.region),
        &Method::POST,
        &uri,
        &body,
    )
    .await?;
    let response = ctx
        .internal
        .post(format!("{}{}", base.trim_end_matches('/'), uri))
        .header(internal::ASSERTION, assertion)
        .header(internal::FENCE, placement.fence.to_string())
        .header(internal::REGION, cluster.self_region())
        .header(internal::HOP, "1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| ApiError::internal_error(format!("delayed send hop: {error}")))?;
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|error| ApiError::internal_error(format!("delayed send hop: {error}")))?;
    let value: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    if status.is_success() {
        return value
            .get("event_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| ApiError::internal_error("delayed send hop returned no event_id"));
    }
    Err(ApiError(RumaError::new(status, ErrorBody::Json(value))))
}

/// Build and persist on this process's room placement.
async fn deliver_local(ctx: &Ctx, job: &SendJob) -> Result<String> {
    let request = ClientEventRequest {
        room_id: job.room_id.clone(),
        sender: job.user_id.clone(),
        device_id: job.device_id.clone(),
        event_type: job.event_type.clone(),
        state_key: job.state_key.clone(),
        content: job.content.clone(),
        txn_id: Some(job.delay_id.clone()),
        origin_server_ts: job.origin_server_ts,
        redacts: None,
        sticky_duration_ms: job.sticky_duration_ms,
    };
    let result = if job.event_type == "m.room.member" {
        message::create_and_send_member_event(ctx, &request).await?
    } else {
        message::create_and_send_nonmember_event(ctx, &request).await?
    };
    result
        .event_ids
        .first()
        .cloned()
        .ok_or_else(|| ApiError::internal_error("persist returned no event id"))
}

/// `POST /_internal/rooms/{roomId}/delayed-events/send` — internal hop for a
/// due row. Runs where the room lives.
pub async fn internal_send(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = internal::session(ctx, &request)
        .await?
        .ok_or_else(ApiError::missing_token)?;
    let job: WireJob = serde_json::from_slice(request.body())?;
    if job.user_id != session.user_id.as_str() {
        return Err(ApiError::unknown_token(false));
    }
    let job = SendJob {
        delay_id: job.delay_id,
        user_id: job.user_id,
        device_id: session.device_id.as_ref().map(ToString::to_string),
        room_id: job.room_id,
        event_type: job.event_type,
        state_key: job.state_key,
        content: job.content,
        origin_server_ts: job.origin_server_ts,
        sticky_duration_ms: job.sticky_duration_ms,
    };
    let event_id = deliver_local(ctx, &job).await?;
    json_response(StatusCode::OK, &json!({ "event_id": event_id }))
}

// ---------------------------------------------------------------------------
// worker
// ---------------------------------------------------------------------------

pub fn spawn(ctx: Arc<Ctx>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut ticks = 0u32;
        loop {
            interval.tick().await;
            let region = self_region(&ctx);
            if let Err(error) = drain_once(&ctx, &region).await {
                tracing::warn!(%error, "delayed events");
            }
            ticks = ticks.wrapping_add(1);
            if ticks.is_multiple_of(RETENTION_INTERVAL_TICKS)
                && let Err(error) = repo::retain(&ctx.database, now_ms() - repo::RETENTION_MS).await
            {
                tracing::warn!(%error, "delayed events retention");
            }
        }
    })
}

async fn drain_once(ctx: &Ctx, region: &str) -> Result<()> {
    if crate::in_recovery(ctx).await? {
        return Ok(());
    }
    let rows = repo::claim(&ctx.database, region, BATCH)
        .await
        .map_err(db)?;
    for row in rows {
        if let Err(error) = finalise_due(ctx, &row).await {
            tracing::warn!(%error, delay_id = %row.delay_id, "delayed event");
        }
    }
    Ok(())
}

fn error_body(error: &ApiError) -> Value {
    match &error.0.body {
        ErrorBody::Json(value) => value.clone(),
        ErrorBody::Standard(body) => json!({
            "errcode": body.kind.errcode().as_str(),
            "error": body.message,
        }),
        ErrorBody::NotJson { .. } => json!({"errcode": "M_UNKNOWN"}),
    }
}

async fn finish_error(ctx: &Ctx, row: &repo::DelayedEventRow, error: &ApiError) -> Result<()> {
    let body = error_body(error);
    repo::finish(
        &ctx.database,
        &row.delay_id,
        row.lease_ts,
        "error",
        None,
        Some(&body),
    )
    .await
    .map_err(db)?;
    Ok(())
}

/// One claimed row: re-check membership, consume the normal send limiter (a
/// rate-limit failure finalises as `error` and is not retried), deliver, then
/// finalise.
async fn finalise_due(ctx: &Ctx, row: &repo::DelayedEventRow) -> Result<()> {
    let joined = crate::membership_projection::membership(ctx, &row.user_id, &row.room_id)
        .await?
        .as_deref()
        == Some("join");
    if !joined {
        return finish_error(ctx, row, &ApiError::forbidden("User not in room")).await;
    }

    if ctx.temp.is_available() {
        let outcome = ctx
            .temp
            .rate_limit(
                &format!("msg:{}", row.user_id),
                shitpost_ephemeral::RateLimit {
                    burst_count: 10,
                    rate_hz: 2.0,
                },
                1,
                true,
            )
            .await
            .map_err(|error| ApiError::internal_error(format!("rate limit: {error}")))?;
        if !outcome.allowed {
            let error = ApiError::limit_exceeded(outcome.retry_after.map(RetryAfter::Delay));
            return finish_error(ctx, row, &error).await;
        }
    }

    match deliver(ctx, &SendJob::from_row(row)).await {
        Ok(event_id) => {
            repo::finish(
                &ctx.database,
                &row.delay_id,
                row.lease_ts,
                "sent",
                Some(&event_id),
                None,
            )
            .await
            .map_err(db)?;
        }
        Err(error) => finish_error(ctx, row, &error).await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_data::sea_orm::{
        ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait,
    };

    pub(super) async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0150_accounts_experimental.sql"),
            include_str!("../../shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../shitpost-data/src/migrations/0300_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/1300_push.sql"),
            include_str!("../../shitpost-data/src/migrations/1400_directory.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/1700_threads.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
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

    pub(super) async fn test_ctx(db: DatabaseConnection) -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            delayed_events: shitpost_core::config::DelayedEventsConfig {
                enabled: true,
                max_delay_ms: 10_000,
                max_scheduled: 2,
            },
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
    }

    async fn seed_room(db: &DatabaseConnection, room_id: &str) {
        shitpost_data::repo::rooms::store_room(db, room_id, "@alice:example.org", false, "10")
            .await
            .expect("room");
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_event(
        db: &DatabaseConnection,
        event_id: &str,
        room_id: &str,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        ts: i64,
        topo: i64,
        stream: i64,
    ) {
        let state_key_sql = match state_key {
            Some(key) => format!("'{}'", key.replace('\'', "''")),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES ({topo}, '{event_id}', '{event_type}', '{room_id}', 0, {topo}, {ts}, \
             '{sender}', {stream}, {state_key_sql})"
        ))
        .await
        .expect("events row");
        let mut json = Map::new();
        json.insert("event_id".to_owned(), json!(event_id));
        json.insert("room_id".to_owned(), json!(room_id));
        json.insert("sender".to_owned(), json!(sender));
        json.insert("type".to_owned(), json!(event_type));
        json.insert("origin_server_ts".to_owned(), json!(ts));
        json.insert("content".to_owned(), content);
        if let Some(state_key) = state_key {
            json.insert("state_key".to_owned(), json!(state_key));
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key, \
                 membership, event_stream_ordering) VALUES ('{event_id}', '{room_id}', \
                 '{event_type}', '{state_key}', NULL, {stream})"
            ))
            .await
            .expect("current state");
        }
        let json_text = Value::Object(json).to_string().replace('\'', "''");
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('{event_id}', '{room_id}', '{{}}', '{json_text}')"
        ))
        .await
        .expect("event_json row");
    }

    async fn seed_membership(
        db: &DatabaseConnection,
        room_id: &str,
        user_id: &str,
        event_id: &str,
    ) {
        let txn = db.begin().await.unwrap();
        shitpost_data::repo::rooms::upsert_local_current_membership(
            &txn,
            room_id,
            user_id,
            event_id,
            "join",
            Some(1),
        )
        .await
        .expect("membership");
        txn.commit().await.unwrap();
    }

    async fn seed_room_state(db: &DatabaseConnection) {
        seed_user(db, "@alice:example.org", "alice-token", "ALICEDEV").await;
        seed_user(db, "@bob:example.org", "bob-token", "BOBDEV").await;
        seed_room(db, "!room:example.org").await;
        seed_event(
            db,
            "$create",
            "!room:example.org",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "10"}),
            1,
            1,
            1,
        )
        .await;
        seed_event(
            db,
            "$power",
            "!room:example.org",
            "@alice:example.org",
            "m.room.power_levels",
            Some(""),
            json!({"users": {"@alice:example.org": 100}}),
            2,
            2,
            2,
        )
        .await;
        seed_event(
            db,
            "$join",
            "!room:example.org",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            3,
            3,
            3,
        )
        .await;
        seed_membership(db, "!room:example.org", "@alice:example.org", "$join").await;
        db.execute_unprepared(
            "INSERT INTO event_forward_extremities (event_id, room_id) VALUES ('$join', '!room:example.org')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO state_groups (id, room_id, event_id) VALUES (1, '!room:example.org', '$join')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO stream_sequences (stream_name, last_id) VALUES ('events_stream_seq', 3)",
        )
        .await
        .unwrap();
        // The seeded state group above consumed id 1; the allocator must
        // continue past it.
        db.execute_unprepared(
            "INSERT INTO stream_sequences (stream_name, last_id) VALUES ('state_group_id_seq', 1)",
        )
        .await
        .unwrap();
        for (id, event_type, state_key) in [
            ("$create", "m.room.create", ""),
            ("$power", "m.room.power_levels", ""),
            ("$join", "m.room.member", "@alice:example.org"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('{id}', 1)"
            ))
            .await
            .unwrap();
            db.execute_unprepared(&format!(
                "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id) \
                 VALUES (1, '!room:example.org', '{event_type}', '{state_key}', '{id}')"
            ))
            .await
            .unwrap();
        }
    }

    fn request(method: Method, uri: &str, token: &str, body: Option<Value>) -> HttpRequest<Bytes> {
        let mut builder = http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        match body {
            Some(body) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                builder.body(Bytes::from(body.to_string())).unwrap()
            }
            None => builder.body(Bytes::new()).unwrap(),
        }
    }

    fn schedule_uri() -> &'static str {
        "/_matrix/client/unstable/org.matrix.msc4140/rooms/!room:example.org/delayed_event/m.room.message/txn-1"
    }

    async fn schedule(ctx: &Ctx, txn: &str, delay_ms: u64) -> Result<Response> {
        let uri = format!(
            "/_matrix/client/unstable/org.matrix.msc4140/rooms/!room:example.org/delayed_event/m.room.message/{txn}"
        );
        send_delayed_event(
            ctx,
            request(
                Method::PUT,
                &uri,
                "alice-token",
                Some(json!({"delay_ms": delay_ms, "content": {"body": "hi", "msgtype": "m.text"}})),
            ),
        )
        .await
    }

    async fn delay_id(response: Response) -> String {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        value["delay_id"].as_str().unwrap().to_owned()
    }

    async fn status_of(result: Result<Response>) -> StatusCode {
        match result {
            Ok(response) => response.status(),
            Err(error) => error.0.status_code,
        }
    }

    fn action_uri(delay_id: &str, action: &str) -> String {
        format!("/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}/{action}")
    }

    async fn act(ctx: &Ctx, delay_id: &str, action: &str) -> Result<Response> {
        update_delayed_event(
            ctx,
            request(
                Method::POST,
                &action_uri(delay_id, action),
                "alice-token",
                Some(json!({})),
            ),
        )
        .await
    }

    #[tokio::test]
    async fn delay_must_be_positive_and_content_an_object() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;

        let zero = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                schedule_uri(),
                "alice-token",
                Some(json!({"delay_ms": 0, "content": {}})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(zero.0.status_code, StatusCode::BAD_REQUEST);

        let no_content = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                schedule_uri(),
                "alice-token",
                Some(json!({"delay_ms": 5})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(no_content.0.status_code, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn delayed_membership_requires_state_key_and_membership() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let uri = "/_matrix/client/unstable/org.matrix.msc4140/rooms/!room:example.org/delayed_event/m.room.member/txn-m";

        let no_key = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                uri,
                "alice-token",
                Some(json!({"delay_ms": 10, "content": {"membership": "leave"}})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(no_key.0.status_code, StatusCode::BAD_REQUEST);

        let no_membership = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                uri,
                "alice-token",
                Some(json!({"delay_ms": 10, "state_key": "@alice:example.org", "content": {}})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(no_membership.0.status_code, StatusCode::BAD_REQUEST);

        let ok = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                uri,
                "alice-token",
                Some(json!({
                    "delay_ms": 10,
                    "state_key": "@alice:example.org",
                    "content": {"membership": "leave"},
                })),
            ),
        )
        .await
        .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn delayed_membership_delivers_through_the_member_path() {
        // The member pipeline, not the message one: without the dispatch a
        // `m.room.member` send would 500 ("Tried to send member event
        // through non-member codepath").
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let id = delay_id(
            send_delayed_event(
                &ctx,
                request(
                    Method::PUT,
                    "/_matrix/client/unstable/org.matrix.msc4140/rooms/!room:example.org/delayed_event/m.room.member/txn-leave",
                    "alice-token",
                    Some(json!({
                        "delay_ms": 10,
                        "state_key": "@alice:example.org",
                        "content": {"membership": "leave"},
                    })),
                ),
            )
            .await
            .unwrap(),
        )
        .await;

        let result = act(&ctx, &id, "send").await;
        if let Err(error) = &result {
            eprintln!("send error: {error:?}");
        }
        assert_eq!(status_of(result).await, StatusCode::OK);
        let row = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, "sent");
        let event_id = row.event_id.expect("event id recorded");
        let body = shitpost_data::repo::events::get_event_json(&ctx.database, &event_id)
            .await
            .unwrap()
            .unwrap();
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["type"], "m.room.member");
        assert_eq!(body["content"]["membership"], "leave");
    }

    #[tokio::test]
    async fn invalid_appservice_ts_is_rejected() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO application_services (id, token, sender, namespaces, protocols) \
                 VALUES ('as', 'as-token', '@alice:example.org', '{}', '{}')",
            )
            .await
            .unwrap();
        let uri = "/_matrix/client/unstable/org.matrix.msc4140/rooms/!room:example.org/delayed_event/m.room.message/txn-ts?ts=soon";
        let error = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                uri,
                "as-token",
                Some(json!({"delay_ms": 10, "content": {"msgtype": "m.text"}})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert!(matches!(error.0.body, ErrorBody::Standard(ref body)
            if body.kind.errcode().as_str() == "M_INVALID_PARAM"));
    }

    #[tokio::test]
    async fn a_delay_beyond_i64_is_clamped_not_wrapped() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        ctx.config.delayed_events.max_delay_ms = u64::MAX;
        let response = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                "/_matrix/client/unstable/org.matrix.msc4140/rooms/!room:example.org/delayed_event/m.room.message/txn-max",
                "alice-token",
                Some(json!({"delay_ms": u64::MAX, "content": {"msgtype": "m.text"}})),
            ),
        )
        .await
        .unwrap();
        let id = delay_id(response).await;
        let row = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.delay_ms, i64::MAX);
    }

    #[tokio::test]
    async fn delay_above_the_capability_limit_is_rejected() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let error = schedule(&ctx, "big", 10_001).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert!(matches!(error.0.body, ErrorBody::Json(ref body)
            if body["errcode"] == "ORG.MATRIX.MSC4140_DELAY_TOO_LARGE"));
    }

    #[tokio::test]
    async fn delay_errcode_follows_the_route() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;

        // The unstable route uses MSC4140's namespaced errcode.
        let unstable = schedule(&ctx, "unstable-big", 10_001).await.unwrap_err();
        assert_eq!(unstable.0.status_code, StatusCode::BAD_REQUEST);
        assert!(matches!(unstable.0.body, ErrorBody::Json(ref body)
            if body["errcode"] == "ORG.MATRIX.MSC4140_DELAY_TOO_LARGE"));

        // The stable route answers the stable name.
        let stable = send_delayed_event(
            &ctx,
            request(
                Method::PUT,
                "/_matrix/client/v3/rooms/!room:example.org/delayed_event/m.room.message/stable-big",
                "alice-token",
                Some(json!({"delay_ms": 10_001, "content": {"body": "hi", "msgtype": "m.text"}})),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(stable.0.status_code, StatusCode::BAD_REQUEST);
        assert!(matches!(stable.0.body, ErrorBody::Json(ref body)
            if body["errcode"] == "M_DELAY_TOO_LARGE"));
    }

    async fn schedule_type(
        ctx: &Ctx,
        event_type: &str,
        txn: &str,
        extra: Value,
    ) -> Result<Response> {
        let mut body = json!({"delay_ms": 10, "content": {}});
        if let Some(extra) = extra.as_object() {
            for (key, value) in extra {
                body[key.as_str()] = value.clone();
            }
        }
        let uri = format!(
            "/_matrix/client/unstable/org.matrix.msc4140/rooms/!room:example.org/delayed_event/{event_type}/{txn}"
        );
        send_delayed_event(ctx, request(Method::PUT, &uri, "alice-token", Some(body))).await
    }

    #[tokio::test]
    async fn event_shape_follows_the_event_type() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;

        // A message needs a string `msgtype`.
        assert_eq!(
            status_of(schedule_type(&ctx, "m.room.message", "msg", Value::Null).await).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status_of(
                schedule_type(
                    &ctx,
                    "m.room.message",
                    "msg",
                    json!({"content": {"msgtype": 5}})
                )
                .await
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        // A state event needs a string `state_key`.
        assert_eq!(
            status_of(schedule_type(&ctx, "m.room.name", "name", Value::Null).await).await,
            StatusCode::BAD_REQUEST
        );
        // A redaction needs `redacts`.
        assert_eq!(
            status_of(schedule_type(&ctx, "m.room.redaction", "redact", Value::Null).await).await,
            StatusCode::BAD_REQUEST
        );
        // Valid shapes pass.
        assert_eq!(
            status_of(
                schedule_type(
                    &ctx,
                    "m.room.name",
                    "name-ok",
                    json!({"content": {"name": "x"}, "state_key": ""}),
                )
                .await
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            status_of(
                schedule_type(
                    &ctx,
                    "m.room.redaction",
                    "redact-ok",
                    json!({"content": {"redacts": "$e"}}),
                )
                .await
            )
            .await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn disabled_feature_is_forbidden() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        ctx.config.delayed_events.enabled = false;
        let error = schedule(&ctx, "off", 10).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn per_user_gate_and_delay_errcodes_follow_the_route_family() {
        let mut ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4140', FALSE)",
            )
            .await
            .unwrap();
        let families = [
            (
                "/_matrix/client/v3",
                "/_matrix/client/v1",
                "M_DELAY_TOO_LARGE",
            ),
            (
                "/_matrix/client/unstable/org.matrix.msc4140",
                "/_matrix/client/unstable/org.matrix.msc4140",
                "ORG.MATRIX.MSC4140_DELAY_TOO_LARGE",
            ),
        ];

        for (schedule_base, management_base, _) in families {
            let schedule = send_delayed_event(
                &ctx,
                request(
                    Method::PUT,
                    &format!(
                        "{schedule_base}/rooms/!room:example.org/delayed_event/m.room.message/gated"
                    ),
                    "alice-token",
                    Some(json!({"delay_ms": 100, "content": {"msgtype": "m.text"}})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(schedule.0.status_code, StatusCode::FORBIDDEN);
            assert_eq!(schedule.errcode().as_str(), "M_FORBIDDEN");

            let action = update_delayed_event(
                &ctx,
                request(
                    Method::POST,
                    &format!("{management_base}/delayed_events/missing/restart"),
                    "alice-token",
                    Some(json!({})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(action.0.status_code, StatusCode::FORBIDDEN);
            assert_eq!(action.errcode().as_str(), "M_FORBIDDEN");

            let get = get_delayed_event(
                &ctx,
                request(
                    Method::GET,
                    &format!("{management_base}/delayed_events/missing"),
                    "alice-token",
                    None,
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(get.0.status_code, StatusCode::FORBIDDEN);
            assert_eq!(get.errcode().as_str(), "M_FORBIDDEN");
        }

        // The same row opts this user back in even with the global switch
        // off. Reaching delay validation also checks the route-specific code.
        ctx.config.delayed_events.enabled = false;
        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4140'",
            )
            .await
            .unwrap();
        for (schedule_base, management_base, delay_errcode) in families {
            let delayed = send_delayed_event(
                &ctx,
                request(
                    Method::PUT,
                    &format!("{schedule_base}/rooms/!room:example.org/delayed_event/m.room.message/enabled"),
                    "alice-token",
                    Some(json!({"delay_ms": 10_001, "content": {"msgtype": "m.text"}})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(delayed.0.status_code, StatusCode::BAD_REQUEST);
            assert!(matches!(&delayed.0.body, ErrorBody::Json(body)
                if body["errcode"] == delay_errcode));

            let action = update_delayed_event(
                &ctx,
                request(
                    Method::POST,
                    &format!("{management_base}/delayed_events/missing/restart"),
                    "alice-token",
                    Some(json!({})),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(action.0.status_code, StatusCode::NOT_FOUND);
            assert_eq!(action.errcode().as_str(), "M_NOT_FOUND");

            let get = get_delayed_event(
                &ctx,
                request(
                    Method::GET,
                    &format!("{management_base}/delayed_events/missing"),
                    "alice-token",
                    None,
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(get.0.status_code, StatusCode::NOT_FOUND);
            assert_eq!(get.errcode().as_str(), "M_NOT_FOUND");
        }
    }

    #[tokio::test]
    async fn per_user_cap_is_429_with_retry_after() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        schedule(&ctx, "one", 5_000).await.unwrap();
        schedule(&ctx, "two", 5_000).await.unwrap();
        let error = schedule(&ctx, "three", 5_000).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::TOO_MANY_REQUESTS);
        let ErrorBody::Standard(body) = &error.0.body else {
            panic!("standard limit body");
        };
        let retry = body.kind.errcode().to_string();
        assert_eq!(retry, "M_LIMIT_EXCEEDED");
        assert!(
            matches!(&body.kind, ruma::api::error::ErrorKind::LimitExceeded(data)
            if data.retry_after.is_some())
        );
    }

    #[tokio::test]
    async fn txn_id_replays_the_same_delay_id() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let first = delay_id(schedule(&ctx, "same", 100).await.unwrap()).await;
        let second = delay_id(schedule(&ctx, "same", 100).await.unwrap()).await;
        assert_eq!(first, second);
        assert_eq!(
            repo::count_scheduled(&ctx.database, "@alice:example.org")
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn get_has_the_exact_shape_and_404s_for_another_user() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let delay_id = delay_id(schedule(&ctx, "shape", 100).await.unwrap()).await;

        let response = get_delayed_event(
            &ctx,
            request(
                Method::GET,
                &format!("/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}"),
                "alice-token",
                None,
            ),
        )
        .await
        .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["delay_id"], delay_id);
        assert_eq!(value["room_id"], "!room:example.org");
        assert_eq!(value["type"], "m.room.message");
        assert_eq!(value["delay_ms"], 100);
        assert!(value["delayed_since_ts"].as_i64().unwrap() > 0);
        assert_eq!(value["content"]["body"], "hi");
        assert!(value.get("finalised").is_none());

        let error = get_delayed_event(
            &ctx,
            request(
                Method::GET,
                &format!("/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}"),
                "bob-token",
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn cancel_is_idempotent_and_conflicts_with_send_and_restart() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let id = delay_id(schedule(&ctx, "cancel", 100).await.unwrap()).await;
        let before = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            status_of(act(&ctx, &id, "cancel").await).await,
            StatusCode::OK
        );
        let cancelled = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.status, "cancelled");
        assert!(cancelled.finalised_ts.is_some());
        assert!(cancelled.event_id.is_none());
        assert!(cancelled.error_json.is_none());
        assert_eq!(cancelled.running_since, before.running_since);
        assert_eq!(cancelled.due_ts, before.due_ts);

        // Retrying cancel is a read-only idempotent success, not a restart.
        assert_eq!(
            status_of(act(&ctx, &id, "cancel").await).await,
            StatusCode::OK
        );
        let retried = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retried.finalised_ts, cancelled.finalised_ts);
        assert_eq!(retried.due_ts, cancelled.due_ts);

        for action in ["send", "restart"] {
            let error = act(&ctx, &id, action).await.unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::CONFLICT);
            assert_eq!(error.errcode().as_str(), "M_UNKNOWN");
        }
    }

    #[tokio::test]
    async fn restart_moves_due_and_is_rejected_after_finalisation() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let id = delay_id(schedule(&ctx, "restart", 100).await.unwrap()).await;
        let before = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(
            status_of(act(&ctx, &id, "restart").await).await,
            StatusCode::OK
        );
        let after = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert!(after.due_ts > before.due_ts);
        assert!(after.running_since >= before.running_since);
        assert!(after.due_ts >= after.running_since + 100);
        assert_eq!(after.status, "scheduled");
        assert!(after.finalised_ts.is_none());
        assert_eq!(after.delay_ms, before.delay_ms);
        assert_eq!(after.content_json, before.content_json);

        assert_eq!(
            status_of(act(&ctx, &id, "cancel").await).await,
            StatusCode::OK
        );
        assert_eq!(
            status_of(act(&ctx, &id, "restart").await).await,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn cancel_matches_an_error_outcome_while_send_and_restart_conflict() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let id = delay_id(schedule(&ctx, "error-actions", 100).await.unwrap()).await;
        let lease = repo::begin_send(&ctx.database, &id).await.unwrap().unwrap();
        let error = json!({"errcode": "M_FORBIDDEN", "error": "send failed"});
        assert!(
            repo::finish(&ctx.database, &id, lease, "error", None, Some(&error))
                .await
                .unwrap()
        );
        let before = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();

        // An error is already a cancel-compatible final outcome. Retrying
        // cancel must not turn it into a fresh user cancellation or restart.
        assert_eq!(
            status_of(act(&ctx, &id, "cancel").await).await,
            StatusCode::OK
        );
        let after = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.status, "error");
        assert_eq!(after.error_json, Some(error.to_string()));
        assert_eq!(after.finalised_ts, before.finalised_ts);
        assert_eq!(after.due_ts, before.due_ts);
        for action in ["send", "restart"] {
            let error = act(&ctx, &id, action).await.unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::CONFLICT);
            assert_eq!(error.errcode().as_str(), "M_UNKNOWN");
        }
    }

    #[tokio::test]
    async fn failed_send_keeps_the_row_scheduled() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let id = delay_id(schedule(&ctx, "fail", 100).await.unwrap()).await;
        // Leaving the room makes the plan fail with the ordinary 403.
        ctx.database
            .execute_unprepared("DELETE FROM local_current_membership")
            .await
            .unwrap();
        let error = act(&ctx, &id, "send").await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
        let row = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, "scheduled");
        assert!(row.finalised_ts.is_none());
    }

    #[tokio::test]
    async fn send_persists_finalises_and_get_returns_the_event() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let id = delay_id(schedule(&ctx, "ok", 100).await.unwrap()).await;
        let sent = act(&ctx, &id, "send").await;
        let status = match &sent {
            Ok(response) => response.status(),
            Err(error) => error.0.status_code,
        };
        assert_eq!(status, StatusCode::OK, "{:?}", sent.as_ref().err());

        let row = repo::get_for_user(&ctx.database, &id, "@alice:example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, "sent");
        assert!(row.event_id.is_some());

        let response = get_delayed_event(
            &ctx,
            request(
                Method::GET,
                &format!("/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{id}"),
                "alice-token",
                None,
            ),
        )
        .await
        .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value["finalised"]["event_id"],
            *row.event_id.as_ref().unwrap()
        );
        assert!(value["finalised"]["finalised_ts"].as_i64().unwrap() > 0);
        assert_eq!(
            status_of(act(&ctx, &id, "send").await).await,
            StatusCode::OK
        );
        assert_eq!(
            status_of(act(&ctx, &id, "cancel").await).await,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn cas_transitions_are_exclusive_and_a_crash_reclaims() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let id = delay_id(schedule(&ctx, "cas", 100).await.unwrap()).await;
        // Make it due and claim it.
        ctx.database
            .execute_unprepared("UPDATE delayed_events SET due_ts = 0")
            .await
            .unwrap();
        let claimed = repo::claim(&ctx.database, "", 10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].status, "sending");
        assert!(
            repo::begin_send(&ctx.database, &id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!repo::cancel(&ctx.database, &id).await.unwrap());
        assert!(!repo::restart(&ctx.database, &id, 5).await.unwrap());

        // Simulate the crash: the lease expires and the row is due again.
        ctx.database
            .execute_unprepared("UPDATE delayed_events SET lease_ts = 0")
            .await
            .unwrap();
        let again = repo::claim(&ctx.database, "", 10).await.unwrap();
        assert_eq!(again.len(), 1);
        let lease = again[0].lease_ts;
        assert!(
            repo::finish(&ctx.database, &id, lease, "sent", Some("$x"), None)
                .await
                .unwrap()
        );
        assert!(
            !repo::finish(&ctx.database, &id, lease, "error", None, Some(&json!({})))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn retention_drops_old_and_excess_finalised_rows() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        let old = delay_id(schedule(&ctx, "old", 100).await.unwrap()).await;
        let fresh = delay_id(schedule(&ctx, "fresh", 100).await.unwrap()).await;
        assert!(repo::cancel(&ctx.database, &old).await.unwrap());
        assert!(repo::cancel(&ctx.database, &fresh).await.unwrap());
        ctx.database
            .execute_unprepared(&format!(
                "UPDATE delayed_events SET finalised_ts = 1 WHERE delay_id = '{old}'"
            ))
            .await
            .unwrap();

        repo::retain(&ctx.database, 1_000).await.unwrap();
        assert!(
            repo::get_for_user(&ctx.database, &old, "@alice:example.org")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo::get_for_user(&ctx.database, &fresh, "@alice:example.org")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn deactivation_drops_every_row() {
        let ctx = test_ctx(test_db().await).await;
        seed_room_state(&ctx.database).await;
        schedule(&ctx, "gone", 100).await.unwrap();
        repo::delete_all_for_user(&ctx.database, "@alice:example.org")
            .await
            .unwrap();
        assert_eq!(
            repo::count_scheduled(&ctx.database, "@alice:example.org")
                .await
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod feature_gate_tests {
    use super::tests::{test_ctx, test_db};
    use super::*;
    use shitpost_data::sea_orm::ConnectionTrait;

    const USER: &str = "@alice:example.org";

    #[tokio::test]
    async fn per_user_override_controls_the_delayed_gate() {
        let mut ctx = test_ctx(test_db().await).await;
        ensure_enabled(&ctx, USER).await.expect("default on");
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('{USER}', 'org.matrix.msc4140', FALSE)"
            ))
            .await
            .unwrap();
        let error = ensure_enabled(&ctx, USER).await.unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);

        ctx.config.delayed_events.enabled = false;
        ctx.database
            .execute_unprepared(&format!(
                "UPDATE per_user_experimental_features SET enabled = TRUE \
                 WHERE user_id = '{USER}' AND feature = 'org.matrix.msc4140'"
            ))
            .await
            .unwrap();
        ensure_enabled(&ctx, USER)
            .await
            .expect("enabled by override");
    }
}
