//! MSC4306 thread subscription endpoints.
//!
//! `PUT` / `DELETE` / `GET /rooms/{roomId}/thread/{eventId}/subscription`
//! (stable v1 and the `io.element.msc4306` unstable alias). `{eventId}` is the
//! thread root.
//!
//! State is local to this homeserver: no federation, no S2S replication. The
//! state machine in `repo::thread_subscriptions` owns the ordering rules; this
//! module authenticates, resolves the room/thread/cause with the event
//! visibility gates, and maps the contract's status codes:
//!
//! * `404 M_NOT_FOUND` — thread absent, in another room, or inaccessible.
//! * `400 M_NOT_IN_THREAD` — an automatic cause event not inside the thread.
//! * `409 M_CONFLICTING_UNSUBSCRIPTION` — automatic resubscription whose cause
//!   is not newer than the unsubscription.

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use ruma::api::error::{Error as RumaError, ErrorBody};
use ruma::{OwnedEventId, OwnedRoomId};
use serde_json::{Value, json};
use shitpost_core::{ApiError, Result};
use shitpost_data::sea_orm::TransactionTrait;

use crate::Ctx;
use crate::event_auth;
use crate::room_membership;

const MAX_BODY: usize = 64 * 1024;

/// `M_NOT_IN_THREAD` — the automatic cause is not inside the thread.
fn not_in_thread() -> ApiError {
    custom(
        StatusCode::BAD_REQUEST,
        "M_NOT_IN_THREAD",
        "Automatic subscription cause is not in the thread",
    )
}

/// `M_CONFLICTING_UNSUBSCRIPTION` — the automatic cause is not newer than the
/// unsubscription.
fn conflicting_unsubscription() -> ApiError {
    custom(
        StatusCode::CONFLICT,
        "M_CONFLICTING_UNSUBSCRIPTION",
        "Thread was unsubscribed after the automatic subscription cause",
    )
}

fn custom(status: StatusCode, errcode: &str, message: &str) -> ApiError {
    ApiError(RumaError::new(
        status,
        ErrorBody::Json(json!({ "errcode": errcode, "error": message })),
    ))
}

fn not_found() -> ApiError {
    ApiError::not_found("Thread not found")
}

/// Decoded `(room_id, thread_root_id)` from either route prefix.
fn path_ids(path: &str) -> Result<(OwnedRoomId, OwnedEventId)> {
    let rest = path
        .split_once("/rooms/")
        .map(|(_, rest)| rest)
        .ok_or_else(|| ApiError::unrecognized(format!("not a thread subscription path: {path}")))?;
    let (room, rest) = rest
        .split_once("/thread/")
        .ok_or_else(|| ApiError::unrecognized(format!("not a thread subscription path: {path}")))?;
    let (event, tail) = rest
        .split_once("/subscription")
        .ok_or_else(|| ApiError::unrecognized(format!("not a thread subscription path: {path}")))?;
    if !tail.is_empty() {
        return Err(ApiError::unrecognized(format!(
            "not a thread subscription path: {path}"
        )));
    }
    let room: String = percent_encoding::percent_decode_str(room)
        .decode_utf8()
        .map_err(|_| ApiError::invalid_param("Malformed room id"))?
        .into_owned();
    let event: String = percent_encoding::percent_decode_str(event)
        .decode_utf8()
        .map_err(|_| ApiError::invalid_param("Malformed event id"))?
        .into_owned();
    let room = room
        .parse()
        .map_err(|_| ApiError::invalid_param("Malformed room id"))?;
    let event = event
        .parse()
        .map_err(|_| ApiError::invalid_param("Malformed event id"))?;
    Ok((room, event))
}

/// Authenticate and resolve a visible thread root. Every failure to reach the
/// room or the root is the contract's 404.
async fn resolve_root(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
) -> Result<(shitpost_core::types::Session, OwnedRoomId, OwnedEventId)> {
    let session = room_membership::authenticate(ctx, request).await?;
    let (room_id, thread_id) = path_ids(request.uri().path())?;
    if event_auth::check_user_in_room_or_world_readable(
        ctx,
        room_id.as_str(),
        session.user_id.as_str(),
        false,
    )
    .await
    .is_err()
    {
        return Err(not_found());
    }
    let Some(root) = shitpost_data::repo::events::get_event(&ctx.database, thread_id.as_str())
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
    else {
        return Err(not_found());
    };
    if root.event.room_id().as_str() != room_id.as_str() {
        return Err(not_found());
    }
    // A thread root has no `m.thread` relation of its own.
    if shitpost_data::repo::relations::get_thread_id(&ctx.database, thread_id.as_str())
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        != "main"
    {
        return Err(not_found());
    }
    Ok((session, room_id, thread_id))
}

/// `GET /rooms/{roomId}/thread/{eventId}/subscription`
pub async fn get_thread_subscription(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let (session, room_id, thread_id) = resolve_root(ctx, &request).await?;
    let subscription = shitpost_data::repo::thread_subscriptions::get_subscription(
        &ctx.database,
        session.user_id.as_str(),
        room_id.as_str(),
        thread_id.as_str(),
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?
    .ok_or_else(not_found)?;
    let body = json!({ "subscribed": true, "automatic": subscription.automatic });
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// `PUT /rooms/{roomId}/thread/{eventId}/subscription`
pub async fn put_thread_subscription(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    if request.body().len() > MAX_BODY {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ruma::api::error::ErrorKind::TooLarge,
            "subscription body is too large",
        ));
    }
    let (session, room_id, thread_id) = resolve_root(ctx, &request).await?;

    let parsed: Value = if request.body().is_empty() {
        json!({})
    } else {
        serde_json::from_slice(request.body())
            .map_err(|error| ApiError::bad_json(format!("invalid JSON: {error}")))?
    };
    if !parsed.is_object() {
        return Err(ApiError::bad_json("body must be a JSON object"));
    }
    let automatic_id = match parsed.get("automatic") {
        None | Some(Value::Null) => None,
        Some(Value::String(event_id)) => Some(event_id.as_str()),
        Some(_) => return Err(ApiError::invalid_param("`automatic` must be an event id")),
    };

    let cause = match automatic_id {
        None => None,
        Some(cause) => {
            let cause_id: OwnedEventId = cause
                .parse()
                .map_err(|_| ApiError::invalid_param("Malformed automatic cause event id"))?;
            // The cause must be inside the thread: the root itself or any
            // event that walks up to it.
            let inside = cause_id == thread_id
                || shitpost_data::repo::relations::get_thread_id(&ctx.database, cause_id.as_str())
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?
                    == thread_id.as_str();
            if !inside {
                return Err(not_in_thread());
            }
            let Some(event) =
                shitpost_data::repo::events::get_event(&ctx.database, cause_id.as_str())
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?
            else {
                return Err(not_in_thread());
            };
            if event.event.room_id().as_str() != room_id.as_str() {
                return Err(not_in_thread());
            }
            Some(shitpost_data::repo::thread_subscriptions::AutomaticCause {
                event_id: cause_id.to_string(),
                topological_ordering: event.topological_ordering,
                stream_ordering: event.stream_ordering,
            })
        }
    };

    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let outcome = shitpost_data::repo::thread_subscriptions::put(
        &txn,
        session.user_id.as_str(),
        room_id.as_str(),
        thread_id.as_str(),
        cause.as_ref(),
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    match outcome {
        shitpost_data::repo::thread_subscriptions::PutOutcome::Conflict => {
            return Err(conflicting_unsubscription());
        }
        shitpost_data::repo::thread_subscriptions::PutOutcome::Changed => {
            ctx.notify
                .publish(shitpost_data::repo::thread_subscriptions::STREAM);
        }
        shitpost_data::repo::thread_subscriptions::PutOutcome::Unchanged => {}
    }
    Ok(empty_ok())
}

/// `DELETE /rooms/{roomId}/thread/{eventId}/subscription`
pub async fn delete_thread_subscription(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let (session, room_id, thread_id) = resolve_root(ctx, &request).await?;
    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let changed = shitpost_data::repo::thread_subscriptions::delete(
        &txn,
        session.user_id.as_str(),
        room_id.as_str(),
        thread_id.as_str(),
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if changed {
        ctx.notify
            .publish(shitpost_data::repo::thread_subscriptions::STREAM);
    }
    Ok(empty_ok())
}

fn empty_ok() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from("{}"))
        .expect("static response")
}
