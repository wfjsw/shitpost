//! Tests for the `moderation` service group.
//!
//! The Synapse reporting/admin decision tables, run against SQLite in-memory
//! through the handler functions (`tests/rest/client/test_reporting.py` and
//! admin.yaml's status/errcode table).

use super::*;
use serde_json::json;
use shitpost_core::config::{EphemeralConfig, MediaConfig, RegistrationConfig, TurnConfig};
use shitpost_data::sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
};
use std::time::Duration;

fn split_sql(file: &str) -> Vec<String> {
    let stripped: String = file
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    stripped
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

async fn test_db() -> DatabaseConnection {
    let mut opt = ConnectOptions::new("sqlite::memory:");
    opt.max_connections(1).sqlx_logging(false);
    let db = Database::connect(opt).await.expect("connect sqlite");
    for file in [
        include_str!("../../../shitpost-data/src/migrations/0100_accounts.sql"),
        include_str!("../../../shitpost-data/src/migrations/0200_auth.sql"),
        include_str!("../../../shitpost-data/src/migrations/0400_rooms.sql"),
        include_str!("../../../shitpost-data/src/migrations/0500_events.sql"),
        include_str!("../../../shitpost-data/src/migrations/0700_streams.sql"),
        include_str!("../../../shitpost-data/src/migrations/1500_appservice.sql"),
        include_str!("../../../shitpost-data/src/migrations/1600_moderation.sql"),
    ] {
        for statement in split_sql(file) {
            db.execute_unprepared(&statement)
                .await
                .unwrap_or_else(|error| panic!("migration statement failed: {error}"));
        }
    }
    db
}

async fn test_ctx() -> Ctx {
    let config = shitpost_core::Config {
        server_name: "example.org".try_into().unwrap(),
        listen_addr: ([127, 0, 0, 1], 0).into(),
        database_url: "sqlite::memory:".to_owned(),
        redis_url: None,
        memcached_url: None,
        media: MediaConfig::default(),
        registration: RegistrationConfig {
            enable_registration: true,
            enable_registration_without_verification: false,
            enable_3pid_changes: true,
            registration_shared_secret: None,
            registration_token_validity: Duration::from_secs(24 * 60 * 60),
        },
        turn: TurnConfig::default(),
        ephemeral: EphemeralConfig {
            typing_timeout: Duration::from_secs(2 * 60),
            presence_timeout: Duration::from_secs(60),
        },
    };
    Ctx::new(config, test_db().await).await.unwrap()
}

async fn seed_user(ctx: &Ctx, user_id: &str, token: &str) {
    accounts::register_user(&ctx.database, user_id, None, true, false, None, None, false)
        .await
        .unwrap();
    auth_repo::add_access_token_to_user(
        &ctx.database,
        user_id,
        token,
        Some("DEV"),
        None,
        None,
        None,
    )
    .await
    .unwrap();
}

async fn seed_admin(ctx: &Ctx, user_id: &str, token: &str) {
    seed_user(ctx, user_id, token).await;
    accounts::set_server_admin(&ctx.database, user_id, true)
        .await
        .unwrap();
}

async fn seed_room(ctx: &Ctx, room_id: &str) {
    rooms::store_room(&ctx.database, room_id, "@alice:example.org", false, "10")
        .await
        .unwrap();
}

async fn seed_membership(ctx: &Ctx, room_id: &str, user_id: &str, membership: &str) {
    let txn = ctx.database.begin().await.unwrap();
    rooms::upsert_local_current_membership(
        &txn,
        room_id,
        user_id,
        "$membership",
        membership,
        Some(1),
    )
    .await
    .unwrap();
    txn.commit().await.unwrap();
}

async fn seed_event(ctx: &Ctx, room_id: &str, event_id: &str) {
    ctx.database
        .execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, \
             depth, origin_server_ts, sender, stream_ordering) \
             VALUES (1, '{event_id}', 'm.room.message', '{room_id}', 0, 1, 1, \
             '@alice:example.org', 1)"
        ))
        .await
        .unwrap();
}

fn request(
    method: http::Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> HttpRequest<Bytes> {
    let mut builder = HttpRequest::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(body) => Bytes::from(serde_json::to_vec(&body).unwrap()),
        None => Bytes::new(),
    };
    builder.body(body).unwrap()
}

async fn json_body(response: Response) -> Value {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn error_json(error: &ApiError) -> Value {
    let response = error.0.clone().try_into_http_response::<Vec<u8>>().unwrap();
    serde_json::from_slice(response.body()).unwrap()
}

// ---------------------------------------------------------------------------
// reportEvent
// ---------------------------------------------------------------------------

async fn report_event_status(ctx: &Ctx, body: Value) -> std::result::Result<StatusCode, Value> {
    let room_id = "!room:example.org";
    let event_id = "$evt";
    match report_event(
        ctx,
        request(
            http::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room_id}/report/{event_id}"),
            Some("alice-token"),
            Some(body),
        ),
    )
    .await
    {
        Ok(response) => Ok(response.status()),
        Err(error) => Err(error_json(&error)),
    }
}

/// Synapse `ReportEventTestCase`: the `reason` / `score` type matrix.
#[tokio::test]
async fn report_event_validates_reason_and_score() {
    let ctx = test_ctx().await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    seed_room(&ctx, "!room:example.org").await;
    seed_event(&ctx, "!room:example.org", "$evt").await;
    seed_membership(&ctx, "!room:example.org", "@alice:example.org", "join").await;

    for body in [
        json!({"reason": "this makes me sad", "score": -100}),
        json!({"score": 0}),
        json!({"reason": "this makes me sad"}),
        json!({}),
    ] {
        assert_eq!(
            report_event_status(&ctx, body).await.unwrap(),
            StatusCode::OK
        );
    }
    for body in [
        json!({"reason": 10, "score": "string"}),
        json!({"reason": 0, "score": ""}),
        json!({"reason": null, "score": null}),
        json!({"reason": "ok", "score": null}),
        json!({"reason": "ok", "score": "string"}),
        json!({"reason": "ok", "score": 1.5}),
    ] {
        let error = report_event_status(&ctx, body).await.unwrap_err();
        assert_eq!(
            error["errcode"].as_str().unwrap(),
            "M_BAD_JSON",
            "body must be rejected"
        );
    }
}

/// Synapse `test_cannot_report_nonexistent_event` /
/// `test_cannot_report_event_if_not_in_room`: one 404 message for both.
#[tokio::test]
async fn report_event_404s_an_unknown_or_unjoinable_event() {
    let ctx = test_ctx().await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    seed_user(&ctx, "@bob:example.org", "bob-token").await;
    seed_room(&ctx, "!room:example.org").await;
    seed_event(&ctx, "!room:example.org", "$evt").await;
    seed_membership(&ctx, "!room:example.org", "@alice:example.org", "join").await;
    let message = "Unable to report event: it does not exist or you aren't able to see it.";

    let error = report_event(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/rooms/!room:example.org/report/$nonsense",
            Some("alice-token"),
            Some(json!({"reason": "i am very sad"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    assert_eq!(error_json(&error)["error"], message);

    // An event in a room the reporter has not joined.
    let error = report_event(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/rooms/!room:example.org/report/$evt",
            Some("bob-token"),
            Some(json!({"reason": "i am very sad"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    assert_eq!(error_json(&error)["error"], message);
}

/// The raw request body is what lands in `event_reports.content` (Synapse
/// stores the parsed dict, `score` and all).
#[tokio::test]
async fn report_event_snapshots_the_raw_body() {
    let ctx = test_ctx().await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    seed_room(&ctx, "!room:example.org").await;
    seed_event(&ctx, "!room:example.org", "$evt").await;
    seed_membership(&ctx, "!room:example.org", "@alice:example.org", "join").await;

    let response = report_event(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/rooms/!room:example.org/report/$evt",
            Some("alice-token"),
            Some(json!({"reason": "spam", "score": -100, "extra": "kept"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({}));

    let rows = shitpost_data::entity::event_reports::Entity::find()
        .all(&ctx.database)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reason.as_deref(), Some("spam"));
    let content: Value = serde_json::from_str(rows[0].content.as_deref().unwrap()).unwrap();
    assert_eq!(
        content,
        json!({"reason": "spam", "score": -100, "extra": "kept"})
    );
}

// ---------------------------------------------------------------------------
// reportRoom
// ---------------------------------------------------------------------------

/// Synapse `ReportRoomTestCase`: `reason` is required and must be a string;
/// unknown rooms are `404 "Room does not exist"`.
#[tokio::test]
async fn report_room_requires_a_reason_and_a_real_room() {
    let ctx = test_ctx().await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    seed_room(&ctx, "!room:example.org").await;

    let response = report_room(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/rooms/!room:example.org/report",
            Some("alice-token"),
            Some(json!({"reason": "this makes me sad"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({}));
    let rows = shitpost_data::entity::room_reports::Entity::find()
        .all(&ctx.database)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reason, "this makes me sad");

    for body in [
        json!({"not_reason": "for typechecking"}),
        json!({"reason": 42}),
        json!({"reason": null}),
    ] {
        let error = report_room(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/rooms/!room:example.org/report",
                Some("alice-token"),
                Some(body),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    }

    let error = report_room(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/rooms/!bloop:example.org/report",
            Some("alice-token"),
            Some(json!({"reason": "i am very sad"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    assert_eq!(error_json(&error)["error"], "Room does not exist");
}

// ---------------------------------------------------------------------------
// reportUser
// ---------------------------------------------------------------------------

/// Synapse `ReportUserTestCase` + `handlers/reports.py`: the reason bound,
/// and the silent-200 hides for remote and missing targets.
#[tokio::test]
async fn report_user_bounds_and_hides_the_target() {
    let ctx = test_ctx().await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    seed_user(&ctx, "@target:example.org", "target-token").await;

    let response = report_user(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/users/@target:example.org/report",
            Some("alice-token"),
            Some(json!({"reason": "this makes me sad"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let rows = shitpost_data::entity::user_reports::Entity::find()
        .all(&ctx.database)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].target_user_id, "@target:example.org");

    for body in [
        json!({"not_reason": "for typechecking"}),
        json!({"reason": 42}),
        json!({"reason": null}),
    ] {
        let error = report_user(
            &ctx,
            request(
                http::Method::POST,
                "/_matrix/client/v3/users/@target:example.org/report",
                Some("alice-token"),
                Some(body),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    }

    let error = report_user(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/users/@target:example.org/report",
            Some("alice-token"),
            Some(json!({"reason": "x".repeat(1001)})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    assert_eq!(
        error_json(&error)["error"],
        "Reason must be less than 1000 characters"
    );

    // Non-local and nonexistent targets are silently accepted, and nothing
    // is filed (anti-enumeration).
    for target in ["@bloop:elsewhere.example", "@ghost:example.org"] {
        let response = report_user(
            &ctx,
            request(
                http::Method::POST,
                &format!("/_matrix/client/v3/users/{target}/report"),
                Some("alice-token"),
                Some(json!({"reason": "i am very sad"})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(
        shitpost_data::entity::user_reports::Entity::find()
            .all(&ctx.database)
            .await
            .unwrap()
            .len(),
        1
    );
}

// ---------------------------------------------------------------------------
// admin lock / suspend
// ---------------------------------------------------------------------------

fn lock_uri(user_id: &str) -> String {
    format!("/_matrix/client/v1/admin/lock/{user_id}")
}

fn suspend_uri(user_id: &str) -> String {
    format!("/_matrix/client/v1/admin/suspend/{user_id}")
}

/// admin.yaml's status/errcode table for the lock endpoints: 403 for a
/// non-admin caller (before any account lookup), 400 for a remote target,
/// 404 for a missing or deactivated one, 403 for another admin and for
/// self-locking, 200 otherwise. Locking revokes the target's access tokens
/// in the same transaction.
#[tokio::test]
async fn lock_user_follows_the_admin_yaml_contract() {
    let ctx = test_ctx().await;
    seed_admin(&ctx, "@admin:example.org", "admin-token").await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    seed_user(&ctx, "@ghost:example.org", "ghost-token").await;
    accounts::set_user_deactivated_status(&ctx.database, "@ghost:example.org", true)
        .await
        .unwrap();

    // Non-admin caller: 403 before any account lookup.
    let error = get_admin_lock_user(
        &ctx,
        request(
            http::Method::GET,
            &lock_uri("@alice:example.org"),
            Some("alice-token"),
            None,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
    assert_eq!(
        error_json(&error)["error"],
        "Requesting user is not a server administrator."
    );
    let error = set_admin_lock_user(
        &ctx,
        request(
            http::Method::PUT,
            &lock_uri("@alice:example.org"),
            Some("alice-token"),
            Some(json!({"locked": true})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);

    // Remote target: 400 M_INVALID_PARAM.
    let error = get_admin_lock_user(
        &ctx,
        request(
            http::Method::GET,
            &lock_uri("@remote:elsewhere.example"),
            Some("admin-token"),
            None,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    assert_eq!(
        error_json(&error)["errcode"].as_str().unwrap(),
        "M_INVALID_PARAM"
    );

    // Missing and deactivated targets share one 404.
    for target in ["@nobody:example.org", "@ghost:example.org"] {
        let error = get_admin_lock_user(
            &ctx,
            request(
                http::Method::GET,
                &lock_uri(target),
                Some("admin-token"),
                None,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
        assert_eq!(error_json(&error)["error"], "User not found.");
    }

    // Self-lock is 403; locking another admin is 403.
    let error = set_admin_lock_user(
        &ctx,
        request(
            http::Method::PUT,
            &lock_uri("@admin:example.org"),
            Some("admin-token"),
            Some(json!({"locked": true})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
    seed_admin(&ctx, "@admin2:example.org", "admin2-token").await;
    let error = set_admin_lock_user(
        &ctx,
        request(
            http::Method::PUT,
            &lock_uri("@admin2:example.org"),
            Some("admin-token"),
            Some(json!({"locked": true})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);

    // Happy path: 200 {locked}, the flag lands, and the tokens are gone.
    let response = set_admin_lock_user(
        &ctx,
        request(
            http::Method::PUT,
            &lock_uri("@alice:example.org"),
            Some("admin-token"),
            Some(json!({"locked": true})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({"locked": true}));
    let response = get_admin_lock_user(
        &ctx,
        request(
            http::Method::GET,
            &lock_uri("@alice:example.org"),
            Some("admin-token"),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        json_body(response).await,
        json!({"user_id": "@alice:example.org", "locked": true})
    );
    assert!(
        auth_repo::get_user_by_access_token(&ctx.database, "alice-token")
            .await
            .unwrap()
            .is_none(),
        "locking revokes access tokens"
    );
}

/// The suspend endpoints share the lock contract; the response is the spec
/// route's `{suspended}`.
#[tokio::test]
async fn suspend_user_follows_the_admin_yaml_contract() {
    let ctx = test_ctx().await;
    seed_admin(&ctx, "@admin:example.org", "admin-token").await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;

    let error = set_admin_suspend_user(
        &ctx,
        request(
            http::Method::PUT,
            &suspend_uri("@admin:example.org"),
            Some("admin-token"),
            Some(json!({"suspended": true})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);

    let error = set_admin_suspend_user(
        &ctx,
        request(
            http::Method::PUT,
            &suspend_uri("@nobody:example.org"),
            Some("admin-token"),
            Some(json!({"suspended": true})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);

    let response = set_admin_suspend_user(
        &ctx,
        request(
            http::Method::PUT,
            &suspend_uri("@alice:example.org"),
            Some("admin-token"),
            Some(json!({"suspended": true})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({"suspended": true}));
    let response = get_admin_suspend_user(
        &ctx,
        request(
            http::Method::GET,
            &suspend_uri("@alice:example.org"),
            Some("admin-token"),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        json_body(response).await,
        json!({"user_id": "@alice:example.org", "suspended": true})
    );
}

// ---------------------------------------------------------------------------
// getWhoIs
// ---------------------------------------------------------------------------

/// Synapse `WhoisRestServlet`: self or admin, local only, and the
/// `devices: {"": {sessions: [{connections}]}}` document built from
/// `user_ips` (`handlers/admin.py:get_whois`).
#[tokio::test]
async fn whois_serves_the_user_ips_connections() {
    let ctx = test_ctx().await;
    seed_admin(&ctx, "@admin:example.org", "admin-token").await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    accounts::insert_user_ip(
        &ctx.database,
        "@alice:example.org",
        "alice-token",
        Some("DEV"),
        "1.2.3.4",
        "curl/7.31.0",
        1_411_996_332_123,
    )
    .await
    .unwrap();

    // Self-lookup works without admin.
    let response = get_who_is(
        &ctx,
        request(
            http::Method::GET,
            "/_matrix/client/v3/admin/whois/@alice:example.org",
            Some("alice-token"),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await,
        json!({
            "user_id": "@alice:example.org",
            "devices": {
                "": {
                    "sessions": [
                        {
                            "connections": [
                                {
                                    "ip": "1.2.3.4",
                                    "last_seen": 1_411_996_332_123_u64,
                                    "user_agent": "curl/7.31.0",
                                }
                            ]
                        }
                    ]
                }
            }
        })
    );

    // A non-admin cannot whois someone else; an admin can.
    let error = get_who_is(
        &ctx,
        request(
            http::Method::GET,
            "/_matrix/client/v3/admin/whois/@admin:example.org",
            Some("alice-token"),
            None,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
    assert_eq!(error_json(&error)["error"], "You are not a server admin");
    let response = get_who_is(
        &ctx,
        request(
            http::Method::GET,
            "/_matrix/client/v3/admin/whois/@alice:example.org",
            Some("admin-token"),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Remote targets are `400 "Can only whois a local user"`.
    let error = get_who_is(
        &ctx,
        request(
            http::Method::GET,
            "/_matrix/client/v3/admin/whois/@remote:elsewhere.example",
            Some("admin-token"),
            None,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    assert_eq!(error_json(&error)["error"], "Can only whois a local user");
}

// ---------------------------------------------------------------------------
// getWellknownSupport
// ---------------------------------------------------------------------------

/// support.yaml: 200 or `404 "No server support information available"`.
/// Unconfigured, this server answers the 404.
#[tokio::test]
async fn wellknown_support_is_404_when_unconfigured() {
    let ctx = test_ctx().await;
    let error = get_wellknown_support(
        &ctx,
        request(http::Method::GET, "/.well-known/matrix/support", None, None),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::NOT_FOUND);
    assert_eq!(
        error_json(&error)["error"],
        "No server support information available"
    );
}
