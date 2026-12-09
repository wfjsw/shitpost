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

/// The endpoints are unrecognized while MSC4306 is disabled for this user,
/// just as they are when Synapse has not registered the servlet. This is
/// distinct from an enabled subscription whose thread is absent (`M_NOT_FOUND`).
async fn ensure_enabled(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !crate::experimental_features::enabled(
        &ctx.database,
        user_id,
        "org.matrix.msc4306",
        ctx.config.msc4306_enabled,
    )
    .await?
    {
        return Err(ApiError::unrecognized("Thread subscriptions are disabled"));
    }
    Ok(())
}

/// MSC4306 renames its contract codes while unstable: the unstable route
/// (`io.element.msc4306`) uses the `IO.ELEMENT.MSC4306.` prefix, `v1` the
/// stable `M_` spelling.
fn contract_code(path: &str, stable: &str, unstable: &str) -> String {
    if path.contains("/unstable/io.element.msc4306/") {
        format!("IO.ELEMENT.MSC4306.{unstable}")
    } else {
        stable.to_owned()
    }
}

/// `M_NOT_IN_THREAD` — the automatic cause is not inside the thread.
fn not_in_thread(path: &str) -> ApiError {
    custom(
        StatusCode::BAD_REQUEST,
        &contract_code(path, "M_NOT_IN_THREAD", "M_NOT_IN_THREAD"),
        "Automatic subscription cause is not in the thread",
    )
}

/// `M_CONFLICTING_UNSUBSCRIPTION` — the automatic cause is not newer than the
/// unsubscription.
fn conflicting_unsubscription(path: &str) -> ApiError {
    custom(
        StatusCode::CONFLICT,
        &contract_code(
            path,
            "M_CONFLICTING_UNSUBSCRIPTION",
            "M_CONFLICTING_UNSUBSCRIPTION",
        ),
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

/// Resolve a visible thread root. Every failure to reach the room or the root
/// is the contract's 404. The caller has already authenticated and checked the
/// feature switch, so a disabled feature 404s before any room lookup.
async fn resolve_root(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    session: &shitpost_core::types::Session,
) -> Result<(OwnedRoomId, OwnedEventId)> {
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
    Ok((room_id, thread_id))
}

/// `GET /rooms/{roomId}/thread/{eventId}/subscription`
pub async fn get_thread_subscription(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = room_membership::authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let (room_id, thread_id) = resolve_root(ctx, &request, &session).await?;
    let subscription = shitpost_data::repo::thread_subscriptions::get_subscription(
        &ctx.database,
        session.user_id.as_str(),
        room_id.as_str(),
        thread_id.as_str(),
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?
    .ok_or_else(not_found)?;
    let body = json!({ "automatic": subscription.automatic });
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
    let path = request.uri().path().to_owned();
    let session = room_membership::authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let (room_id, thread_id) = resolve_root(ctx, &request, &session).await?;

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
                return Err(not_in_thread(&path));
            }
            let Some(event) =
                shitpost_data::repo::events::get_event(&ctx.database, cause_id.as_str())
                    .await
                    .map_err(|error| ApiError::internal_error(error.to_string()))?
            else {
                return Err(not_in_thread(&path));
            };
            if event.event.room_id().as_str() != room_id.as_str() {
                return Err(not_in_thread(&path));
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
            return Err(conflicting_unsubscription(&path));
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
    let session = room_membership::authenticate(ctx, &request).await?;
    ensure_enabled(ctx, session.user_id.as_str()).await?;
    let (room_id, thread_id) = resolve_root(ctx, &request, &session).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::DatabaseConnection;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database};

    const USER: &str = "@alice:example.org";
    const TOKEN: &str = "alice-token";
    const ROOM: &str = "!r:example.org";
    const ROOT: &str = "$root:example.org";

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
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1000_to_device.sql"),
            include_str!("../../shitpost-data/src/migrations/1500_appservice.sql"),
            include_str!("../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
            include_str!("../../shitpost-data/src/migrations/1700_threads.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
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
            ephemeral: EphemeralConfig::default(),
            threepid: ThreepidConfig::default(),
            idp: IdpConfig::default(),
            msc4306_enabled: true,
            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    async fn seed_event(ctx: &Ctx, event_id: &str, topo: i64, stream: i64) {
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
                 origin_server_ts, received_ts, sender, stream_ordering) \
                 VALUES ({topo}, '{event_id}', 'm.room.message', '{ROOM}', false, {topo}, 1, 1, \
                 '{USER}', {stream})"
            ))
            .await
            .unwrap();
        // `get_event` parses this column back into a full timeline event.
        let json = format!(
            r#"{{"event_id":"{event_id}","room_id":"{ROOM}","sender":"{USER}","type":"m.room.message","origin_server_ts":1,"content":{{"msgtype":"m.text","body":"hi"}},"unsigned":{{}}}}"#
        );
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
                 VALUES ('{event_id}', '{ROOM}', '{{}}', '{}', 1)",
                json.replace('\'', "''")
            ))
            .await
            .unwrap();
    }

    async fn seed(ctx: &Ctx) {
        shitpost_data::repo::accounts::register_user(
            &ctx.database,
            USER,
            None,
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        shitpost_data::repo::auth::add_access_token_to_user(
            &ctx.database,
            USER,
            TOKEN,
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        shitpost_data::repo::rooms::store_room(&ctx.database, ROOM, USER, false, "10")
            .await
            .unwrap();
        seed_event(ctx, ROOT, 1, 1).await;
        seed_event(ctx, "$cause:example.org", 2, 2).await;
        seed_event(ctx, "$other:example.org", 3, 3).await;
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
                 origin_server_ts, received_ts, sender, stream_ordering, state_key) \
                 VALUES (4, '$join', 'm.room.member', '{ROOM}', false, 4, 1, 1, '{USER}', 4, '{USER}')"
            ))
            .await
            .unwrap();
        let json = format!(
            r#"{{"event_id":"$join","room_id":"{ROOM}","sender":"{USER}","type":"m.room.member","state_key":"{USER}","origin_server_ts":1,"content":{{"membership":"join"}},"unsigned":{{}}}}"#
        );
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
                 VALUES ('$join', '{ROOM}', '{{}}', '{}', 1)",
                json.replace('\'', "''")
            ))
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key) \
                 VALUES ('$join', '{ROOM}', 'm.room.member', '{USER}')"
            ))
            .await
            .unwrap();
        // `$cause` is inside the thread; `$other` is only in the room.
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
                 VALUES ('$cause:example.org', '{ROOT}', 'm.thread')"
            ))
            .await
            .unwrap();
        let txn = ctx.database.begin().await.unwrap();
        shitpost_data::repo::rooms::upsert_local_current_membership(
            &txn,
            ROOM,
            USER,
            "$join",
            "join",
            Some(1),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
    }

    fn request(method: &str, path: &str, body: Option<Value>) -> HttpRequest<Bytes> {
        let builder = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header(http::header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        match body {
            Some(body) => builder
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(body.to_string()))
                .unwrap(),
            None => builder.body(Bytes::new()).unwrap(),
        }
    }

    fn stable_path() -> String {
        format!("/_matrix/client/v1/rooms/{ROOM}/thread/{ROOT}/subscription")
    }

    fn unstable_path() -> String {
        format!(
            "/_matrix/client/unstable/io.element.msc4306/rooms/{ROOM}/thread/{ROOT}/subscription"
        )
    }

    fn errcode(error: &ApiError) -> String {
        match &error.0.body {
            ErrorBody::Json(body) => body
                .get("errcode")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            _ => error.errcode().as_str().to_owned(),
        }
    }

    #[tokio::test]
    async fn every_endpoint_is_unrecognized_while_disabled() {
        let mut ctx = test_ctx().await;
        seed(&ctx).await;
        ctx.config.msc4306_enabled = false;
        for path in [stable_path(), unstable_path()] {
            for (method, body) in [("GET", None), ("PUT", Some(json!({}))), ("DELETE", None)] {
                let error = match method {
                    "GET" => get_thread_subscription(&ctx, request(method, &path, body))
                        .await
                        .unwrap_err(),
                    "PUT" => put_thread_subscription(&ctx, request(method, &path, body))
                        .await
                        .unwrap_err(),
                    _ => delete_thread_subscription(&ctx, request(method, &path, body))
                        .await
                        .unwrap_err(),
                };
                assert_eq!(
                    error.0.status_code,
                    StatusCode::NOT_FOUND,
                    "{method} {path}"
                );
                assert_eq!(errcode(&error), "M_UNRECOGNIZED");
            }
        }
    }

    #[tokio::test]
    async fn enabled_missing_thread_is_not_an_unrecognized_route() {
        let ctx = test_ctx().await;
        seed(&ctx).await;
        for path in [stable_path(), unstable_path()] {
            let missing = path.replace(ROOT, "$missing:example.org");
            let error = get_thread_subscription(&ctx, request("GET", &missing, None))
                .await
                .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
            assert_eq!(errcode(&error), "M_NOT_FOUND", "{path}");
        }
    }

    #[tokio::test]
    async fn per_user_override_beats_the_global_switch() {
        let mut ctx = test_ctx().await;
        seed(&ctx).await;
        ctx.config.msc4306_enabled = false;
        ctx.database
            .execute_unprepared(
                "INSERT INTO per_user_experimental_features (user_id, feature, enabled) \
                 VALUES ('@alice:example.org', 'org.matrix.msc4306', TRUE)",
            )
            .await
            .unwrap();
        let response =
            put_thread_subscription(&ctx, request("PUT", &stable_path(), Some(json!({}))))
                .await
                .expect("enabled by override");
        assert_eq!(response.status(), StatusCode::OK);

        ctx.database
            .execute_unprepared(
                "UPDATE per_user_experimental_features SET enabled = FALSE \
                 WHERE user_id = '@alice:example.org' AND feature = 'org.matrix.msc4306'",
            )
            .await
            .unwrap();
        ctx.config.msc4306_enabled = true;
        let error = put_thread_subscription(&ctx, request("PUT", &stable_path(), Some(json!({}))))
            .await
            .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_subscription_body_carries_only_the_contract_fields() {
        let ctx = test_ctx().await;
        seed(&ctx).await;

        // An automatic subscription (no row yet) reports `automatic: true`.
        put_thread_subscription(
            &ctx,
            request(
                "PUT",
                &stable_path(),
                Some(json!({ "automatic": "$cause:example.org" })),
            ),
        )
        .await
        .unwrap();
        let response = get_thread_subscription(&ctx, request("GET", &stable_path(), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        // `subscribed` is not part of the contract: success is implicit.
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({ "automatic": true })
        );

        // A manual PUT upgrades the subscription and clears the flag.
        put_thread_subscription(&ctx, request("PUT", &stable_path(), Some(json!({}))))
            .await
            .unwrap();
        let response = get_thread_subscription(&ctx, request("GET", &stable_path(), None))
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({ "automatic": false })
        );
    }

    #[tokio::test]
    async fn unstable_route_uses_the_unstable_codes() {
        let ctx = test_ctx().await;
        seed(&ctx).await;
        // The cause is in the room but not in the thread.
        for (path, expected) in [
            (stable_path(), "M_NOT_IN_THREAD"),
            (unstable_path(), "IO.ELEMENT.MSC4306.M_NOT_IN_THREAD"),
        ] {
            let error = put_thread_subscription(
                &ctx,
                request(
                    "PUT",
                    &path,
                    Some(json!({ "automatic": "$other:example.org" })),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.0.status_code,
                StatusCode::BAD_REQUEST,
                "{:?}",
                error.0.body
            );
            assert_eq!(errcode(&error), expected, "{path}");
        }

        // Subscribe, record the tip at/after the cause, unsubscribe, then retry
        // the stale automatic cause.
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO threads (room_id, thread_id, latest_event_id, topological_ordering, \
                 stream_ordering) VALUES ('{ROOM}', '{ROOT}', '$cause:example.org', 2, 2)"
            ))
            .await
            .unwrap();
        for (path, expected) in [
            (stable_path(), "M_CONFLICTING_UNSUBSCRIPTION"),
            (
                unstable_path(),
                "IO.ELEMENT.MSC4306.M_CONFLICTING_UNSUBSCRIPTION",
            ),
        ] {
            // Start from unsubscribed each iteration.
            let _ = put_thread_subscription(
                &ctx,
                request(
                    "PUT",
                    &path,
                    Some(json!({ "automatic": "$cause:example.org" })),
                ),
            )
            .await;
            delete_thread_subscription(&ctx, request("DELETE", &path, None))
                .await
                .unwrap();
            let error = put_thread_subscription(
                &ctx,
                request(
                    "PUT",
                    &path,
                    Some(json!({ "automatic": "$cause:example.org" })),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::CONFLICT);
            assert_eq!(errcode(&error), expected, "{path}");
        }
    }
}
