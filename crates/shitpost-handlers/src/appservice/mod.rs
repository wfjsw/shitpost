//! `appservice` service group. One function per operationId.
//!
//! Synapse's cut: `rest/client/appservice_ping.py` and
//! `rest/client/directory.py:ClientAppserviceDirectoryListServer` on top of
//! `handlers/appservice.py`, `appservice/api.py`, `appservice/scheduler.py`.
//! The transaction-delivery half lives in [`background`], started from the
//! appservice binary's `main()` (`docs/design/RESOLVED.md`,
//! "background-workers").

use axum::response::Response;
use bytes::Bytes;
use http::Request as HttpRequest;
use ruma::api::IncomingRequestExt;
use ruma::api::client::appservice::{request_ping, set_room_visibility};
use ruma::api::client::room::Visibility;
use ruma::api::{OutgoingResponseExt, error::ErrorKind};
use serde_json::json;
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use crate::Ctx;
use crate::auth::login as credentials;

pub mod background;
pub mod ephemeral;
pub mod outbound;
pub(crate) mod users;

/// `POST /_matrix/client/v1/appservice/{appserviceId}/ping` — pingAppservice
///
/// Synapse: `synapse/rest/client/appservice_ping.py` +
/// `synapse/appservice/api.py:ApplicationServiceApi.ping`. Only an
/// application service may ping, only itself, and only when it has a URL —
/// then the HS POSTs `/_matrix/app/v1/ping` back at it and reports the round
/// trip. A successful ping also clears the scheduler's backoff
/// (`txn_ctrl.force_retry`), which [`background`] observes as a state flip to
/// `up`.
pub async fn ping_appservice(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = require_appservice_caller(
        ctx,
        &request,
        "Only application services can use the /appservice/ping endpoint",
    )
    .await?;
    let request = parse_request::<request_ping::v1::Request>(
        request,
        "/_matrix/client/v1/appservice/{appservice_id}/ping",
    )?;

    let as_id = session
        .appservice_id
        .as_deref()
        .expect("require_appservice_caller returned a non-AS session");
    if as_id != request.appservice_id {
        return Err(ApiError::forbidden(
            "Mismatching application service ID in path",
        ));
    }
    let service = repo::appservice::get_app_service_by_id(&ctx.database, as_id)
        .await
        .map_err(db)?
        .ok_or_else(|| {
            ApiError::forbidden("Only application services can use the /appservice/ping endpoint")
        })?;
    let Some(url) = service.url.as_deref().filter(|url| !url.is_empty()) else {
        return Err(ApiError::new(
            http::StatusCode::BAD_REQUEST,
            ErrorKind::UrlNotSet,
            "The application service does not have a URL set",
        ));
    };

    let body = json!({
        "transaction_id": request.transaction_id.as_ref().map(|t| t.to_string()),
    });
    let started = std::time::Instant::now();
    match outbound::post_json(
        &ctx.http,
        &outbound::as_endpoint(url, "/_matrix/app/v1/ping"),
        &service.hs_token.unwrap_or_default(),
        &body,
    )
    .await
    {
        Ok(outbound::AsReply::Ok) => {}
        Ok(outbound::AsReply::BadStatus { status, body }) => {
            // Synapse `CodeMessageException` -> 502 M_BAD_STATUS with the
            // AS's own status and body echoed back.
            let mut data = ruma::api::error::BadStatusErrorData::new();
            data.status = status;
            data.body = body;
            return Err(ApiError::new(
                http::StatusCode::BAD_GATEWAY,
                ErrorKind::BadStatus(data),
                format!(
                    "HTTP {} {}",
                    status.map(|s| s.as_u16()).unwrap_or(0),
                    "the application service returned an error status"
                ),
            ));
        }
        Err(outbound::AsError::Timeout(message)) => {
            return Err(ApiError::new(
                http::StatusCode::GATEWAY_TIMEOUT,
                ErrorKind::ConnectionTimeout,
                message,
            ));
        }
        Err(outbound::AsError::Failed(message)) => {
            return Err(ApiError::new(
                http::StatusCode::BAD_GATEWAY,
                ErrorKind::ConnectionFailed,
                message,
            ));
        }
    }

    // The AS answered: it is up. `force_retry` clears any recovery backoff —
    // the durable half is the state row, which the drain loop also writes.
    repo::appservice::set_appservice_state(
        &ctx.database,
        as_id,
        shitpost_core::types::ApplicationServiceState::Up,
    )
    .await
    .map_err(db)?;

    let duration = started.elapsed();
    respond(request_ping::v1::Response::new(duration))
}

/// `PUT /_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}` —
/// updateAppserviceRoomDirectoryVisibility
///
/// Synapse `ClientAppserviceDirectoryListServer._edit` +
/// `handlers/directory.py:edit_published_appservice_room_list`. The row is
/// keyed on the **caller's** appservice id (never a request parameter), and
/// only `appservice_room_list` is written — `rooms.is_public` belongs to the
/// ordinary room directory and is untouched.
pub async fn update_appservice_room_directory_visibility(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let session = require_appservice_caller(
        ctx,
        &request,
        "Only appservices can edit the appservice published room list",
    )
    .await?;
    let request = parse_request::<set_room_visibility::v3::Request>(
        request,
        "/_matrix/client/v3/directory/list/appservice/{network_id}/{room_id}",
    )?;

    let as_id = session
        .appservice_id
        .as_deref()
        .expect("require_appservice_caller returned a non-AS session");
    let is_public = matches!(request.visibility, Visibility::Public);
    repo::directory::set_room_is_public_appservice(
        &ctx.database,
        request.room_id.as_str(),
        as_id,
        &request.network_id,
        is_public,
    )
    .await
    .map_err(db)?;
    respond(set_room_visibility::v3::Response::new())
}

// ---------------------------------------------------------------------------
// Shared AS-only gate
// ---------------------------------------------------------------------------

/// Synapse's "only appservices can ...": the caller must have authenticated
/// with an `as_token`. A user token (or a guest) gets
/// `403 M_FORBIDDEN <message>` — never a 501 — and a missing token is the
/// `401 M_MISSING_TOKEN` [`credentials::authenticate`] already raises.
async fn require_appservice_caller(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    forbidden_message: &str,
) -> Result<Session> {
    let session = credentials::authenticate(ctx, request).await?;
    if session.appservice_id.is_none() {
        return Err(ApiError::forbidden(forbidden_message));
    }
    Ok(session)
}

// ---------------------------------------------------------------------------
// Parse / respond plumbing (the same shape as the other handler modules)
// ---------------------------------------------------------------------------

/// Match a request path against a route pattern with `{placeholders}` and
/// return the captured values in placeholder order — the order ruma's
/// `try_from_http_request` wants its `path_args` in.
fn path_args(route: &str, path: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut rest = path;
    let mut pattern = route;
    while let Some(brace) = pattern.find('{') {
        let literal = &pattern[..brace];
        let Some(stripped) = rest.strip_prefix(literal) else {
            return Err(ApiError::unrecognized(format!(
                "path {path:?} does not match {route:?}"
            )));
        };
        rest = stripped;
        let end = pattern[brace..]
            .find('}')
            .ok_or_else(|| ApiError::internal_error(format!("bad route pattern {route:?}")))?;
        let close = brace + end;
        let segment = rest.split('/').next().unwrap_or("");
        args.push(percent_decode(segment));
        rest = &rest[segment.len()..];
        pattern = &pattern[close + 1..];
    }
    if rest != pattern
        && !(rest.is_empty() && pattern.is_empty())
        && rest.trim_end_matches('/') != pattern.trim_end_matches('/')
    {
        return Err(ApiError::unrecognized(format!(
            "path {path:?} does not match {route:?}"
        )));
    }
    Ok(args)
}

/// Decode `%XX` escapes in one path or query segment.
fn percent_decode(input: &str) -> String {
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

/// Parse a ruma request from the HTTP request plus the route's path args.
fn parse_request<R>(request: HttpRequest<Bytes>, route: &str) -> Result<R>
where
    R: IncomingRequestExt,
{
    let path = request.uri().path().to_owned();
    let args = path_args(route, &path)?;
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let (parts, body) = request.into_parts();
    R::try_from_http_request(http::Request::from_parts(parts, body.as_ref()), &borrowed)
        .map_err(Into::into)
}

/// Wrap a ruma response in an axum one.
fn respond<R: OutgoingResponseExt>(response: R) -> Result<Response> {
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

#[cfg(test)]
mod tests {
    //! The two operations against SQLite in-memory, through the handler:
    //! caller gates, error codes, and the `appservice_room_list` write.

    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::{Value as JsonValue, json};
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::entity::application_services;
    use shitpost_data::sea_orm::ActiveValue::Set;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::*;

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
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../shitpost-data/src/migrations");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("migrations dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).expect("read migration");
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("migration {} failed: {error}", file.display()));
            }
        }
        db
    }

    async fn test_ctx() -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: IdpConfig::default(),
            threepid: ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig::default(),
            registration: RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: true,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig {
                typing_timeout: Duration::from_secs(2 * 60),
                presence_timeout: Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, test_db().await).await.unwrap()
    }

    /// Register the AS `irc` with `as_token` / `hs_token` and a user namespace.
    async fn register_as(ctx: &Ctx, id: &str, as_token: &str, url: Option<&str>) {
        let model = application_services::ActiveModel {
            id: Set(id.to_owned()),
            token: Set(as_token.to_owned()),
            sender: Set(format!("@{id}as:example.org")),
            url: Set(url.map(str::to_owned)),
            hs_token: Set(Some("hs-tok".to_owned())),
            namespaces: Set(Some(
                json!({ "users": [{ "regex": format!("@{id}_.*"), "exclusive": true }] })
                    .to_string(),
            )),
            protocols: Set(None),
            rate_limited: Set(false),
            supports_ephemeral: Set(false),
            ip_range_whitelist: Set(None),
        };
        repo::appservice::upsert_app_service(&ctx.database, &model)
            .await
            .expect("upsert appservice");
    }

    /// Mint a normal user + access token (never an AS token).
    async fn register_user(ctx: &Ctx, localpart: &str) -> String {
        let user_id = format!("@{localpart}:example.org");
        repo::accounts::register_user(
            &ctx.database,
            &user_id,
            Some(""),
            true,
            false,
            None,
            None,
            false,
        )
        .await
        .expect("register user");
        repo::auth::add_access_token_to_user(
            &ctx.database,
            &user_id,
            &format!("tok-{localpart}"),
            Some("DEV"),
            None,
            None,
            None,
        )
        .await
        .expect("access token");
        format!("tok-{localpart}")
    }

    fn put(path: &str, token: &str, body: &serde_json::Value) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder()
            .method(http::Method::PUT)
            .uri(path)
            .header(http::header::CONTENT_TYPE, "application/json");
        if !token.is_empty() {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Bytes::from(body.to_string())).unwrap()
    }

    fn post(path: &str, token: &str, body: &serde_json::Value) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder()
            .method(http::Method::POST)
            .uri(path)
            .header(http::header::CONTENT_TYPE, "application/json");
        if !token.is_empty() {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Bytes::from(body.to_string())).unwrap()
    }

    async fn outcome(response: Response) -> (http::StatusCode, JsonValue) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = if body.is_empty() {
            JsonValue::Null
        } else {
            serde_json::from_slice(&body).unwrap_or(JsonValue::Null)
        };
        (status, json)
    }

    fn errcode(error: &ApiError) -> String {
        error.errcode().as_str().to_owned()
    }

    // -- pingAppservice ----------------------------------------------------

    #[tokio::test]
    async fn ping_requires_an_appservice_caller() {
        let ctx = test_ctx().await;

        // No token: 401 M_MISSING_TOKEN (never 501).
        let error = ping_appservice(
            &ctx,
            post(
                "/_matrix/client/v1/appservice/irc/ping",
                "",
                &json!({ "transaction_id": "t1" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&error), "M_MISSING_TOKEN");

        // A user token is not an application service.
        let user_token = register_user(&ctx, "alice").await;
        let error = ping_appservice(
            &ctx,
            post(
                "/_matrix/client/v1/appservice/irc/ping",
                &user_token,
                &json!({ "transaction_id": "t1" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&error), "M_FORBIDDEN");
        assert!(
            message(&error).contains("Only application services"),
            "message: {}",
            message(&error)
        );
    }

    #[tokio::test]
    async fn ping_rejects_a_mismatching_appservice_id() {
        let ctx = test_ctx().await;
        register_as(&ctx, "irc", "as-tok", Some("http://127.0.0.1:9")).await;

        let error = ping_appservice(
            &ctx,
            post(
                "/_matrix/client/v1/appservice/telegram/ping",
                "as-tok",
                &json!({ "transaction_id": "t1" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&error), "M_FORBIDDEN");
        assert_eq!(
            message(&error),
            "Mismatching application service ID in path"
        );
    }

    #[tokio::test]
    async fn ping_without_a_url_is_m_url_not_set() {
        let ctx = test_ctx().await;
        register_as(&ctx, "irc", "as-tok", None).await;

        let error = ping_appservice(
            &ctx,
            post(
                "/_matrix/client/v1/appservice/irc/ping",
                "as-tok",
                &json!({ "transaction_id": "t1" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&error), "M_URL_NOT_SET");
    }

    // -- updateAppserviceRoomDirectoryVisibility ---------------------------

    #[tokio::test]
    async fn room_directory_visibility_is_apps_only() {
        let ctx = test_ctx().await;
        let user_token = register_user(&ctx, "alice").await;

        let error = update_appservice_room_directory_visibility(
            &ctx,
            put(
                "/_matrix/client/v3/directory/list/appservice/irc/!room:example.org",
                &user_token,
                &json!({ "visibility": "public" }),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(errcode(&error), "M_FORBIDDEN");
        assert!(
            message(&error).contains("Only appservices can edit"),
            "message: {}",
            message(&error)
        );
    }

    #[tokio::test]
    async fn room_directory_visibility_writes_the_as_room_list() {
        let ctx = test_ctx().await;
        register_as(&ctx, "irc", "as-tok", Some("http://127.0.0.1:9")).await;

        let (status, body) = outcome(
            update_appservice_room_directory_visibility(
                &ctx,
                put(
                    "/_matrix/client/v3/directory/list/appservice/irc/!room:example.org",
                    "as-tok",
                    &json!({ "visibility": "public" }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(body, json!({}));
        assert!(
            repo::directory::is_room_published_appservice(
                &ctx.database,
                "!room:example.org",
                "irc",
                "irc",
            )
            .await
            .unwrap(),
            "public visibility publishes the room on the caller's network"
        );

        // Private deletes the row (Synapse `visibility == "public"` is the
        // only write; anything else is a delete).
        let (status, _) = outcome(
            update_appservice_room_directory_visibility(
                &ctx,
                put(
                    "/_matrix/client/v3/directory/list/appservice/irc/!room:example.org",
                    "as-tok",
                    &json!({ "visibility": "private" }),
                ),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert!(
            !repo::directory::is_room_published_appservice(
                &ctx.database,
                "!room:example.org",
                "irc",
                "irc",
            )
            .await
            .unwrap(),
            "private visibility withdraws the room"
        );
    }

    /// The `error` field of a standard Matrix error body.
    fn message(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Standard(standard) => standard.message.clone(),
            other => panic!("expected a standard error body, got {other:?}"),
        }
    }

    // -- user query (`GET /_matrix/app/v1/users/{userId}`) -----------------

    /// A mock AS answering every user query with `status`, recording
    /// `"<path> <authorization>"` per hit.
    async fn spawn_user_query(status: http::StatusCode) -> (String, Arc<Mutex<Vec<String>>>) {
        use axum::routing::get;

        let seen = Arc::new(Mutex::new(Vec::new()));
        let router = axum::Router::new().route(
            "/_matrix/app/v1/users/{userId}",
            get({
                let seen = seen.clone();
                move |request: axum::extract::Request| {
                    let seen = seen.clone();
                    async move {
                        let authorization = request
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_owned();
                        seen.lock()
                            .unwrap()
                            .push(format!("{} {authorization}", request.uri().path()));
                        axum::response::Response::builder()
                            .status(status)
                            .body(axum::body::Body::empty())
                            .unwrap()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (format!("http://{addr}"), seen)
    }

    async fn query_user(ctx: &Ctx, user_id: &str) -> Option<bool> {
        let user_id: ruma::OwnedUserId = user_id.try_into().unwrap();
        users::user_exists(ctx, &user_id).await.unwrap()
    }

    #[tokio::test]
    async fn user_query_asks_the_interested_service_with_the_hs_token() {
        let ctx = test_ctx().await;
        let (url, seen) = spawn_user_query(http::StatusCode::OK).await;
        register_as(&ctx, "irc", "as-tok", Some(url.as_str())).await;

        assert_eq!(query_user(&ctx, "@irc_alice:other.org").await, Some(true));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0],
            "/_matrix/app/v1/users/%40irc_alice%3Aother.org Bearer hs-tok"
        );
    }

    #[tokio::test]
    async fn user_query_404_is_a_no() {
        let ctx = test_ctx().await;
        let (url, _seen) = spawn_user_query(http::StatusCode::NOT_FOUND).await;
        register_as(&ctx, "irc", "as-tok", Some(url.as_str())).await;

        assert_eq!(
            query_user(&ctx, "@irc_alice:example.org").await,
            Some(false)
        );
    }

    #[tokio::test]
    async fn user_query_ignores_uninterested_services_and_senders() {
        let ctx = test_ctx().await;
        let (url, seen) = spawn_user_query(http::StatusCode::OK).await;
        register_as(&ctx, "irc", "as-tok", Some(url.as_str())).await;

        // Outside the `@irc_.*` namespace.
        assert_eq!(query_user(&ctx, "@alice:example.org").await, None);
        // The service's own sender.
        assert_eq!(query_user(&ctx, "@ircas:example.org").await, None);
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn user_query_server_error_is_a_no() {
        let ctx = test_ctx().await;
        let (url, _seen) = spawn_user_query(http::StatusCode::INTERNAL_SERVER_ERROR).await;
        register_as(&ctx, "irc", "as-tok", Some(url.as_str())).await;

        assert_eq!(
            query_user(&ctx, "@irc_alice:example.org").await,
            Some(false)
        );
    }
}
