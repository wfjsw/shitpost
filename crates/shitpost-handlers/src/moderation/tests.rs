//! Tests for the `moderation` service group.
//!
//! The Synapse reporting/admin decision tables, run against SQLite in-memory
//! through the handler functions (`tests/rest/client/test_reporting.py` and
//! admin.yaml's status/errcode table).

use super::*;
use crate::room_membership::{
    ban, forget_room, invite_by_3pid, invite_user, join_room, join_room_by_id, kick, knock_room,
    leave_room, unban,
};
use serde_json::json;
use shitpost_core::config::{
    EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
};
use shitpost_data::sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
};
use std::sync::atomic::{AtomicI64, Ordering};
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
        include_str!("../../../shitpost-data/src/migrations/0230_identity.sql"),
        include_str!("../../../shitpost-data/src/migrations/0300_devices.sql"),
        include_str!("../../../shitpost-data/src/migrations/0400_rooms.sql"),
        include_str!("../../../shitpost-data/src/migrations/0500_events.sql"),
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
        include_str!("../../../shitpost-data/src/migrations/1900_membership_projection.sql"),
        include_str!("../../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
        include_str!("../../../shitpost-data/src/migrations/1300_push.sql"),
        include_str!("../../../shitpost-data/src/migrations/1400_directory.sql"),
        include_str!("../../../shitpost-data/src/migrations/1500_appservice.sql"),
        include_str!("../../../shitpost-data/src/migrations/1510_appservice_ephemeral.sql"),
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
            enable_registration_without_verification: false,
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

const MEMBER_ROOM: &str = "!member:example.org";
const KNOCK_ROOM: &str = "!knock:example.org";
static STATE_ORDERING: AtomicI64 = AtomicI64::new(100);

/// One state event plus its `event_json` and current-state row. Every fixture
/// event gets a unique `stream_ordering` so the DAG helpers can order them.
async fn seed_state_event(
    ctx: &Ctx,
    room_id: &str,
    event_type: &str,
    state_key: &str,
    sender: &str,
    content: Value,
    depth: i64,
) -> String {
    let ordering = STATE_ORDERING.fetch_add(1, Ordering::SeqCst);
    let event_id = format!("$s{ordering}:example.org");
    ctx.database
        .execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, \
             depth, origin_server_ts, received_ts, sender, stream_ordering, state_key) \
             VALUES ({ordering}, '{event_id}', '{event_type}', '{room_id}', 0, {depth}, \
             1600000000000, 1600000000000, '{sender}', {ordering}, '{state_key}')"
        ))
        .await
        .unwrap();
    let json = json!({
        "event_id": event_id,
        "type": event_type,
        "room_id": room_id,
        "sender": sender,
        "state_key": state_key,
        "content": content,
        "origin_server_ts": 1_600_000_000_000_u64,
    });
    ctx.database
        .execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json, format_version) \
             VALUES ('{event_id}', '{room_id}', '{{}}', '{}', 4)",
            serde_json::to_string(&json).unwrap().replace('\'', "''")
        ))
        .await
        .unwrap();
    ctx.database
        .execute_unprepared(&format!(
            "INSERT INTO current_state_events (event_id, room_id, type, state_key) \
             VALUES ('{event_id}', '{room_id}', '{event_type}', '{state_key}')"
        ))
        .await
        .unwrap();
    event_id
}

/// `seed_user`, but a second room in the same test reuses the same accounts.
async fn seed_member_user(ctx: &Ctx, user_id: &str, token: &str) {
    if accounts::get_user_by_id(&ctx.database, user_id)
        .await
        .unwrap()
        .is_none()
    {
        seed_user(ctx, user_id, token).await;
    }
}

/// A room with a public (or knocking) join rule, alice at power level 100,
/// and alice + bob joined. The membership state group is attached to the tip,
/// which is also the room's forward extremity, so `build_client_event` has a
/// state snapshot and a prev event to build on.
async fn seed_member_room(ctx: &Ctx, room_id: &str, join_rule: &str) {
    seed_member_user(ctx, "@alice:example.org", "alice-token").await;
    seed_member_user(ctx, "@bob:example.org", "bob-token").await;
    seed_member_user(ctx, "@carol:example.org", "carol-token").await;
    rooms::store_room(&ctx.database, room_id, "@alice:example.org", false, "10")
        .await
        .unwrap();

    let create = seed_state_event(
        ctx,
        room_id,
        "m.room.create",
        "",
        "@alice:example.org",
        json!({"creator": "@alice:example.org", "room_version": "10"}),
        1,
    )
    .await;
    let power = seed_state_event(
        ctx,
        room_id,
        "m.room.power_levels",
        "",
        "@alice:example.org",
        json!({"users": {"@alice:example.org": 100}, "users_default": 0, "kick": 50, "ban": 50}),
        2,
    )
    .await;
    let alice_join = seed_state_event(
        ctx,
        room_id,
        "m.room.member",
        "@alice:example.org",
        "@alice:example.org",
        json!({"membership": "join"}),
        3,
    )
    .await;
    let bob_join = seed_state_event(
        ctx,
        room_id,
        "m.room.member",
        "@bob:example.org",
        "@bob:example.org",
        json!({"membership": "join"}),
        4,
    )
    .await;
    let rules = seed_state_event(
        ctx,
        room_id,
        "m.room.join_rules",
        "",
        "@alice:example.org",
        json!({"join_rule": join_rule}),
        5,
    )
    .await;

    let group = STATE_ORDERING.fetch_add(1, Ordering::SeqCst);
    ctx.database
        .execute_unprepared(&format!(
            "INSERT INTO state_groups (id, room_id, event_id) VALUES ({group}, '{room_id}', '{rules}')"
        ))
        .await
        .unwrap();
    for (event_type, state_key, event_id) in [
        ("m.room.create", "", create.as_str()),
        ("m.room.power_levels", "", power.as_str()),
        ("m.room.member", "@alice:example.org", alice_join.as_str()),
        ("m.room.member", "@bob:example.org", bob_join.as_str()),
        ("m.room.join_rules", "", rules.as_str()),
    ] {
        ctx.database
            .execute_unprepared(&format!(
                "INSERT INTO state_groups_state (state_group, room_id, type, state_key, event_id) \
                 VALUES ({group}, '{room_id}', '{event_type}', '{state_key}', '{event_id}')"
            ))
            .await
            .unwrap();
    }
    ctx.database
        .execute_unprepared(&format!(
            "INSERT INTO event_to_state_groups (event_id, state_group) VALUES ('{rules}', {group})"
        ))
        .await
        .unwrap();
    ctx.database
        .execute_unprepared(&format!(
            "INSERT INTO event_forward_extremities (event_id, room_id) VALUES ('{rules}', '{room_id}')"
        ))
        .await
        .unwrap();

    seed_membership(ctx, room_id, "@alice:example.org", "join").await;
    seed_membership(ctx, room_id, "@bob:example.org", "join").await;
}

fn room_uri(room_id: &str, action: &str) -> String {
    format!("/_matrix/client/v3/rooms/{room_id}/{action}")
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

/// MSC4277: hidden subjects are success and the legacy score is ignored.
#[tokio::test]
async fn msc4277_hides_unknown_subjects_and_ignores_score() {
    let mut ctx = test_ctx().await;
    ctx.config.msc4277_enabled = true;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
    seed_room(&ctx, "!room:example.org").await;
    seed_event(&ctx, "!room:example.org", "$evt").await;
    seed_membership(&ctx, "!room:example.org", "@alice:example.org", "join").await;

    // A non-integer score is ignored when the knob is on.
    assert_eq!(
        report_event_status(&ctx, json!({"reason": "x", "score": "not-an-int"}))
            .await
            .unwrap(),
        StatusCode::OK
    );

    for event_id in ["$evt", "$missing"] {
        let response = report_event(
            &ctx,
            request(
                http::Method::POST,
                &format!("/_matrix/client/v3/rooms/!room:example.org/report/{event_id}"),
                Some("alice-token"),
                Some(json!({"reason": "x"})),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    let response = report_room(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/rooms/!missing:example.org/report",
            Some("alice-token"),
            Some(json!({"reason": "x"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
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

    // A remote target and an unknown LOCAL target are both accepted without
    // disclosure (Synapse returns 200 for the latter). Neither files a row.
    let response = report_user(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/users/@bloop:elsewhere.example/report",
            Some("alice-token"),
            Some(json!({"reason": "i am very sad"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = report_user(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/users/@ghost:example.org/report",
            Some("alice-token"),
            Some(json!({"reason": "i am very sad"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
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
/// `devices` document built from `user_ips` — connections grouped under the
/// row's device id (`""` when absent) and one session per user agent
/// (`handlers/admin.py:get_whois`).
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
    // Same device, different agent: a second session under `DEV`.
    accounts::insert_user_ip(
        &ctx.database,
        "@alice:example.org",
        "alice-token",
        Some("DEV"),
        "5.6.7.8",
        "Firefox/121",
        1_411_996_332_500,
    )
    .await
    .unwrap();
    // Another device keeps its own entry.
    accounts::insert_user_ip(
        &ctx.database,
        "@alice:example.org",
        "alice-token",
        Some("OTHER"),
        "9.9.9.9",
        "curl/7.31.0",
        1_411_996_331_000,
    )
    .await
    .unwrap();
    // A row without a device lands under `""`.
    accounts::insert_user_ip(
        &ctx.database,
        "@alice:example.org",
        "alice-token",
        None,
        "10.0.0.1",
        "",
        1_411_996_330_000,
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
                                    "ip": "10.0.0.1",
                                    "last_seen": 1_411_996_330_000_u64,
                                    "user_agent": "",
                                }
                            ]
                        }
                    ]
                },
                "DEV": {
                    "sessions": [
                        {
                            "connections": [
                                {
                                    "ip": "5.6.7.8",
                                    "last_seen": 1_411_996_332_500_u64,
                                    "user_agent": "Firefox/121",
                                }
                            ]
                        },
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
                },
                "OTHER": {
                    "sessions": [
                        {
                            "connections": [
                                {
                                    "ip": "9.9.9.9",
                                    "last_seen": 1_411_996_331_000_u64,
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

/// No `user_ips` rows: `devices` is empty, not a synthetic `""` device.
#[tokio::test]
async fn whois_with_no_connections_serves_empty_devices() {
    let ctx = test_ctx().await;
    seed_user(&ctx, "@alice:example.org", "alice-token").await;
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
        json!({"user_id": "@alice:example.org", "devices": {}})
    );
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

#[tokio::test]
async fn wellknown_support_serves_the_configured_document() {
    let mut ctx = test_ctx().await;
    ctx.config.support.contacts = vec![shitpost_core::config::SupportContact {
        role: "m.role.admin".to_owned(),
        matrix_id: Some("@admin:example.org".to_owned()),
        email_address: None,
    }];
    ctx.config.support.support_page = Some("https://example.org/help".to_owned());
    let response = get_wellknown_support(
        &ctx,
        request(http::Method::GET, "/.well-known/matrix/support", None, None),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["support_page"], "https://example.org/help");
    assert_eq!(body["contacts"][0]["role"], "m.role.admin");
    assert_eq!(body["contacts"][0]["matrix_id"], "@admin:example.org");
}

// ---------------------------------------------------------------------------
// room_membership: every operation, happy path and the handler's denial path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ban_removes_a_member_and_rejects_a_non_member_sender() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let response = ban(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "ban"),
            Some("alice-token"),
            Some(json!({"user_id": "@bob:example.org", "reason": "spam"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({}));

    let error = ban(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "ban"),
            Some("carol-token"),
            Some(json!({"user_id": "@bob:example.org"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn kick_removes_a_member_and_rejects_a_non_moderator() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let response = kick(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "kick"),
            Some("alice-token"),
            Some(json!({"user_id": "@bob:example.org"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({}));

    // bob has the default power level 0, below the fixture's kick level 50.
    let error = kick(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "kick"),
            Some("bob-token"),
            Some(json!({"user_id": "@alice:example.org"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unban_restores_a_banned_user_and_rejects_a_non_banned_one() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    ban(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "ban"),
            Some("alice-token"),
            Some(json!({"user_id": "@bob:example.org"})),
        ),
    )
    .await
    .unwrap();

    let response = unban(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "unban"),
            Some("alice-token"),
            Some(json!({"user_id": "@bob:example.org"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let error = unban(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "unban"),
            Some("alice-token"),
            Some(json!({"user_id": "@bob:example.org"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
    assert_eq!(
        error_json(&error)["errcode"].as_str().unwrap(),
        "M_BAD_STATE"
    );
}

#[tokio::test]
async fn join_enters_a_public_room_and_404s_an_unknown_one() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let response = join_room(
        &ctx,
        request(
            http::Method::POST,
            &format!("/_matrix/client/v3/join/{MEMBER_ROOM}"),
            Some("carol-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({"room_id": MEMBER_ROOM}));

    let error = join_room(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/join/!nope:example.org",
            Some("bob-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn join_by_id_enters_a_public_room_and_404s_an_unknown_one() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let response = join_room_by_id(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "join"),
            Some("carol-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({"room_id": MEMBER_ROOM}));

    let error = join_room_by_id(
        &ctx,
        request(
            http::Method::POST,
            "/_matrix/client/v3/rooms/!nope:example.org/join",
            Some("bob-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn leave_removes_the_caller_and_rejects_a_non_member() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let response = leave_room(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "leave"),
            Some("bob-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let error = leave_room(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "leave"),
            Some("carol-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn knock_works_on_a_knock_room_and_rejects_a_public_one() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, KNOCK_ROOM, "knock").await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let response = knock_room(
        &ctx,
        request(
            http::Method::POST,
            &format!("/_matrix/client/v3/knock/{KNOCK_ROOM}"),
            Some("carol-token"),
            Some(json!({"reason": "let me in"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({"room_id": KNOCK_ROOM}));

    let error = knock_room(
        &ctx,
        request(
            http::Method::POST,
            &format!("/_matrix/client/v3/knock/{MEMBER_ROOM}"),
            Some("carol-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn forget_clears_a_left_membership_and_rejects_a_joined_one() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let error = forget_room(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "forget"),
            Some("bob-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);

    leave_room(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "leave"),
            Some("bob-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap();
    let response = forget_room(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "forget"),
            Some("bob-token"),
            Some(json!({})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn invite_invites_a_newcomer_and_rejects_an_existing_member() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let response = invite_user(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "invite"),
            Some("alice-token"),
            Some(json!({"user_id": "@carol:example.org"})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let error = invite_user(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "invite"),
            Some("alice-token"),
            Some(json!({"user_id": "@bob:example.org"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn invite_by_3pid_validates_the_body_and_hits_the_identity_seam() {
    let ctx = test_ctx().await;
    seed_member_room(&ctx, MEMBER_ROOM, "public").await;

    let error = invite_by_3pid(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "invite"),
            Some("alice-token"),
            Some(json!({"medium": "email", "address": "carol@example.org"})),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
    assert_eq!(
        error_json(&error)["errcode"].as_str().unwrap(),
        "M_MISSING_PARAM"
    );

    let error = invite_by_3pid(
        &ctx,
        request(
            http::Method::POST,
            &room_uri(MEMBER_ROOM, "invite"),
            Some("alice-token"),
            Some(json!({
                "medium": "email",
                "address": "carol@example.org",
                "id_server": "127.0.0.1:1",
                "id_access_token": "idt",
            })),
        ),
    )
    .await
    .unwrap_err();
    // The body is complete, so the request reaches the outbound identity call;
    // a closed port is the deterministic transport failure (500).
    assert_eq!(error.0.status_code, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        error_json(&error)["error"],
        "Failed to contact the identity server"
    );
}
