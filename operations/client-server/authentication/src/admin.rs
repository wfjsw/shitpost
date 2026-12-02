//! Admin servlets for the `/ui/` console.
//!
//! These four routes are **not** in the generated catalog (the Matrix admin
//! spec stops at `/_matrix/client/v1/admin/lock|suspend` and `whois`), so the
//! router is mounted by merging it into the generated one from `main.rs`,
//! exactly like [`super::callback`]. Regenerating the catalog never touches
//! this file.
//!
//! Every route is guarded by `idp::permissions::is_server_admin` and answers
//! Matrix errors (`401 M_MISSING_TOKEN`, `403 M_FORBIDDEN`, `404 M_NOT_FOUND`,
//! `400 M_INVALID_PARAM`) so the console renders them verbatim. Data is read
//! and written through `repo::accounts` / `repo::identity`; there are no new
//! tables. Groups carry a `provider` (default `manual` for hand-made groups,
//! matching the IdP-provisioned rows).
//!
//! Bodies and query strings are parsed by hand: these routes are not served
//! by the generated `dispatch`, so ruma's `IncomingRequest` types (which need
//! the operation catalog) are not available.

use std::collections::HashMap;

use axum::{
    Router,
    extract::{Path, Request, State},
    response::Response,
    routing::{get, put},
};
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use serde_json::{Map, Value as JsonValue, json};
use shitpost_core::{ApiError, Permission, Session};
use shitpost_data::repo;
use shitpost_data::sea_orm::TransactionTrait;
use shitpost_handlers::auth::login;
use shitpost_http::error_response;
use shitpost_server::{Ctx, ServiceState};

/// Small admin requests; a group document is the largest body.
const MAX_BODY: usize = 64 * 1024;
/// Users per page (the UI's page size).
const PAGE: u64 = 50;
/// Longest accepted search term; longer terms are truncated.
const MAX_QUERY: usize = 128;
/// Highest accepted 1-based page.
const MAX_PAGE: u64 = 10_000;
/// Provider for groups created from the console.
const DEFAULT_PROVIDER: &str = "manual";
/// Every grantable permission, in display order.
const PERMISSIONS: [Permission; 7] = [
    Permission::ServerAdmin,
    Permission::CreateRooms,
    Permission::MediaUpload,
    Permission::RegistrationBypass,
    Permission::RateLimitLogin,
    Permission::RateLimitRegister,
    Permission::RateLimitMedia,
];

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_shitpost/admin/users", get(users))
        .route("/_shitpost/admin/groups", get(groups).put(put_group))
        .route(
            "/_shitpost/admin/groups/{group}/members/{userId}",
            put(add_member).delete(remove_member),
        )
}

// ---------------------------------------------------------------------------
// HTTP edge
// ---------------------------------------------------------------------------

async fn users(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    let query = query_pairs(request.uri().query());
    let page = match query.get("page") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(page) => page,
            Err(_) => {
                return error_response(ApiError::invalid_param("`page` must be an integer"));
            }
        },
        None => 1,
    };
    let q = query.get("q").cloned().unwrap_or_default();
    match users_page(state.ctx(), &request, &q, page).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn groups(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match groups_document(state.ctx(), &request).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn put_group(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match replace_group(state.ctx(), &request).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn add_member(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match member_change(state.ctx(), &request, &path, true).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn remove_member(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match member_change(state.ctx(), &request, &path, false).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn collect(
    state: ServiceState,
    request: Request,
) -> shitpost_core::Result<(ServiceState, HttpRequest<Bytes>)> {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|error| ApiError::internal_error(format!("cannot read body: {error}")))?;
    Ok((state, http::Request::from_parts(parts, body)))
}

fn json_response(status: StatusCode, body: &JsonValue) -> Response {
    let mut response = Response::new(axum::body::Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

/// Percent-decoded query pairs. `+` is a space (form encoding).
fn query_pairs(query: Option<&str>) -> HashMap<String, String> {
    let mut pairs = HashMap::new();
    let Some(query) = query else {
        return pairs;
    };
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.insert(percent_decode(key), percent_decode(value));
    }
    pairs
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => out.push(b' '),
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            byte => out.push(byte),
        }
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Resolve the caller and require the server-admin grant.
async fn admin(ctx: &Ctx, request: &HttpRequest<Bytes>) -> shitpost_core::Result<Session> {
    let session = login::authenticate(ctx, request).await?;
    if !shitpost_handlers::idp::permissions::is_server_admin(ctx, session.user_id.as_str()).await? {
        return Err(ApiError::forbidden(
            "Requesting user is not a server administrator.",
        ));
    }
    Ok(session)
}

async fn users_page(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    q: &str,
    page: u64,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let q: String = q.chars().take(MAX_QUERY).collect();
    if !(1..=MAX_PAGE).contains(&page) {
        return Err(ApiError::invalid_param(format!(
            "`page` must be between 1 and {MAX_PAGE}"
        )));
    }
    let offset = (page - 1).saturating_mul(PAGE);
    let (rows, total) = repo::accounts::admin_user_page(&ctx.database, &q, offset, PAGE).await?;
    let ids: Vec<String> = rows.iter().map(|row| row.name.clone()).collect();
    let groups = repo::identity::groups_for_users(&ctx.database, &ids).await?;
    let users: Vec<JsonValue> = rows
        .iter()
        .map(|row| {
            json!({
                "user_id": row.name,
                "admin": row.admin != 0,
                "locked": row.locked,
                "suspended": row.suspended,
                "deactivated": row.deactivated != 0,
                "created_ts": row.creation_ts,
                "groups": groups.get(&row.name).cloned().unwrap_or_default(),
            })
        })
        .collect();
    Ok(json!({
        "users": users,
        "page": page,
        "page_size": PAGE,
        "total": total,
        "has_more": offset.saturating_add(rows.len() as u64) < total,
    }))
}

async fn groups_document(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let groups = repo::identity::list_groups(&ctx.database).await?;
    let mut out = Vec::with_capacity(groups.len());
    for (provider, group_id, display_name) in groups {
        let permissions =
            repo::identity::group_permission_entries(&ctx.database, &provider, &group_id).await?;
        let members = repo::identity::group_members(&ctx.database, &provider, &group_id).await?;
        out.push(json!({
            "group_id": group_id,
            "provider": provider,
            "display_name": display_name,
            "permissions": permissions,
            "members": members,
        }));
    }
    Ok(json!({ "groups": out, "permissions": PERMISSIONS.map(Permission::as_str) }))
}

/// `PUT /_shitpost/admin/groups` — replace one group's permission set.
///
/// Body: `{"group": "...", "provider": "manual", "permissions": [...]}`. An
/// unknown spelling is `400 M_INVALID_PARAM`; the set is replaced inside one
/// transaction so a half-applied matrix is impossible.
async fn replace_group(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let body = body_object(request)?;
    let group_id = body
        .get("group")
        .and_then(JsonValue::as_str)
        .filter(|group| !group.is_empty())
        .ok_or_else(|| ApiError::invalid_param("`group` must be a non-empty string"))?;
    let provider = body
        .get("provider")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_PROVIDER);
    let permissions = body
        .get("permissions")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| ApiError::invalid_param("`permissions` must be an array"))?;

    let mut parsed = Vec::with_capacity(permissions.len());
    for permission in permissions {
        let spelling = permission
            .as_str()
            .ok_or_else(|| ApiError::invalid_param("permissions entries must be strings"))?;
        parsed
            .push(Permission::parse(spelling).ok_or_else(|| {
                ApiError::invalid_param(format!("Unknown permission {spelling}"))
            })?);
    }

    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    repo::identity::upsert_idp_group(&txn, provider, group_id, group_id).await?;
    repo::identity::clear_group_permissions(&txn, provider, group_id).await?;
    for permission in &parsed {
        repo::identity::grant_permission(&txn, provider, group_id, *permission).await?;
    }
    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    let permissions =
        repo::identity::group_permission_entries(&ctx.database, provider, group_id).await?;
    let members = repo::identity::group_members(&ctx.database, provider, group_id).await?;
    Ok(json!({
        "group_id": group_id,
        "provider": provider,
        "display_name": group_id,
        "permissions": permissions,
        "members": members,
    }))
}

/// `PUT`/`DELETE /_shitpost/admin/groups/{group}/members/{userId}`.
async fn member_change(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
    add: bool,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let group_id = path
        .get("group")
        .ok_or_else(|| ApiError::invalid_param("missing group"))?;
    let user_id = path
        .get("userId")
        .ok_or_else(|| ApiError::invalid_param("missing userId"))?;
    let provider = query_pairs(request.uri().query())
        .get("provider")
        .cloned()
        .unwrap_or_else(|| DEFAULT_PROVIDER.to_owned());

    if add {
        if repo::accounts::get_user_by_id(&ctx.database, user_id)
            .await?
            .is_none()
        {
            return Err(ApiError::not_found("User not found."));
        }
        repo::identity::upsert_idp_group(&ctx.database, &provider, group_id, group_id).await?;
        repo::identity::add_group_member(&ctx.database, &provider, group_id, user_id).await?;
    } else {
        repo::identity::remove_group_member(&ctx.database, &provider, group_id, user_id).await?;
    }
    Ok(json!({
        "group_id": group_id,
        "provider": provider,
        "user_id": user_id,
        "member": add,
    }))
}

fn body_object(request: &HttpRequest<Bytes>) -> shitpost_core::Result<Map<String, JsonValue>> {
    if request.body().is_empty() {
        return Err(ApiError::bad_json("Content not JSON."));
    }
    match serde_json::from_slice::<JsonValue>(request.body().as_ref()) {
        Ok(JsonValue::Object(map)) => Ok(map),
        Ok(_) => Err(ApiError::bad_json("Content not JSON.")),
        Err(_) => Err(ApiError::bad_json("Content not JSON.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::repo::{accounts, auth as auth_repo};
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};
    use shitpost_server::Ctx;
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
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect sqlite");
        for file in [
            include_str!("../../../../crates/shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../../../crates/shitpost-data/src/migrations/0200_auth.sql"),
            include_str!("../../../../crates/shitpost-data/src/migrations/0230_identity.sql"),
            include_str!("../../../../crates/shitpost-data/src/migrations/1500_appservice.sql"),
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

    fn http_req(
        method: http::Method,
        uri: &str,
        token: Option<&str>,
        body: Option<JsonValue>,
    ) -> HttpRequest<Bytes> {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        match body {
            Some(body) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(body.to_string()))
                .unwrap(),
            None => builder.body(Bytes::new()).unwrap(),
        }
    }

    fn status<T>(result: shitpost_core::Result<T>) -> StatusCode {
        match result {
            Ok(_) => StatusCode::OK,
            Err(error) => error.0.status_code,
        }
    }

    #[tokio::test]
    async fn users_requires_token_then_admin() {
        let ctx = test_ctx().await;
        seed_user(&ctx, "@bob:example.org", "bob-token").await;

        let tokenless = http_req(http::Method::GET, "/_shitpost/admin/users", None, None);
        assert_eq!(
            status(users_page(&ctx, &tokenless, "", 1).await),
            StatusCode::UNAUTHORIZED
        );

        let member = http_req(
            http::Method::GET,
            "/_shitpost/admin/users",
            Some("bob-token"),
            None,
        );
        assert_eq!(
            status(users_page(&ctx, &member, "", 1).await),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn users_page_walks_fifty_at_a_time() {
        let ctx = test_ctx().await;
        seed_admin(&ctx, "@alice:example.org", "alice-token").await;
        for index in 0..60 {
            seed_user(
                &ctx,
                &format!("@user{index:03}:example.org"),
                &format!("t{index}"),
            )
            .await;
        }
        let request = http_req(
            http::Method::GET,
            "/_shitpost/admin/users",
            Some("alice-token"),
            None,
        );

        let first = users_page(&ctx, &request, "", 1).await.unwrap();
        assert_eq!(first["users"].as_array().unwrap().len(), 50);
        assert_eq!(first["has_more"], true);
        assert_eq!(first["total"], 61);

        let second = users_page(&ctx, &request, "", 2).await.unwrap();
        assert_eq!(second["users"].as_array().unwrap().len(), 11);
        assert_eq!(second["has_more"], false);
        let ids: Vec<&str> = second["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|user| user["user_id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"@user059:example.org"));

        let filtered = users_page(&ctx, &request, "user00", 1).await.unwrap();
        assert_eq!(filtered["total"], 10);
    }

    #[tokio::test]
    async fn users_page_bounds_the_page_and_escapes_like_metacharacters() {
        let ctx = test_ctx().await;
        seed_admin(&ctx, "@alice:example.org", "alice-token").await;
        seed_user(&ctx, "@a%b:example.org", "t1").await;
        seed_user(&ctx, "@ab:example.org", "t2").await;
        let request = http_req(
            http::Method::GET,
            "/_shitpost/admin/users",
            Some("alice-token"),
            None,
        );

        // `%` is a literal, not a wildcard: only the MXID containing it matches.
        let escaped = users_page(&ctx, &request, "a%b", 1).await.unwrap();
        assert_eq!(escaped["total"], 1);
        assert_eq!(escaped["users"][0]["user_id"], "@a%b:example.org");

        for page in [0, MAX_PAGE + 1] {
            let error = users_page(&ctx, &request, "", page).await.unwrap_err();
            assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        }

        // A term past MAX_QUERY is truncated to its first MAX_QUERY chars: a
        // 300-char term behaves exactly like its 128-char prefix, and a match
        // that only starts after the cap is lost.
        let long = format!("{}alice", "x".repeat(300));
        let prefix: String = long.chars().take(MAX_QUERY).collect();
        let via_long = users_page(&ctx, &request, &long, 1).await.unwrap();
        let via_prefix = users_page(&ctx, &request, &prefix, 1).await.unwrap();
        assert_eq!(via_long["total"], via_prefix["total"]);
        assert_eq!(via_long["total"], 0);
    }

    #[tokio::test]
    async fn group_put_replaces_permissions_and_members_round_trip() {
        let ctx = test_ctx().await;
        seed_admin(&ctx, "@alice:example.org", "alice-token").await;
        seed_user(&ctx, "@bob:example.org", "bob-token").await;
        let request = http_req(
            http::Method::GET,
            "/_shitpost/admin/groups",
            Some("alice-token"),
            None,
        );

        let put = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups",
            Some("alice-token"),
            Some(json!({"group": "ops", "permissions": ["server_admin", "create_rooms"]})),
        );
        let document = replace_group(&ctx, &put).await.unwrap();
        assert_eq!(
            document["permissions"],
            json!(["create_rooms", "server_admin"])
        );

        let listed = groups_document(&ctx, &request).await.unwrap();
        let ops = listed["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|group| group["group_id"] == "ops")
            .expect("ops group listed");
        assert_eq!(ops["permissions"].as_array().unwrap().len(), 2);
        assert_eq!(ops["members"].as_array().unwrap().len(), 0);

        let add = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups/ops/members/@bob:example.org?provider=manual",
            Some("alice-token"),
            None,
        );
        let path: HashMap<String, String> = [
            ("group".to_owned(), "ops".to_owned()),
            ("userId".to_owned(), "@bob:example.org".to_owned()),
        ]
        .into();
        member_change(&ctx, &add, &path, true).await.unwrap();
        assert_eq!(
            repo::identity::group_members(&ctx.database, "manual", "ops")
                .await
                .unwrap(),
            vec!["@bob:example.org".to_owned()]
        );

        let remove = http_req(
            http::Method::DELETE,
            "/_shitpost/admin/groups/ops/members/@bob:example.org?provider=manual",
            Some("alice-token"),
            None,
        );
        member_change(&ctx, &remove, &path, false).await.unwrap();
        assert!(
            repo::identity::group_members(&ctx.database, "manual", "ops")
                .await
                .unwrap()
                .is_empty()
        );

        // A second PUT replaces the matrix instead of appending.
        let put = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups",
            Some("alice-token"),
            Some(json!({"group": "ops", "permissions": ["media_upload"]})),
        );
        replace_group(&ctx, &put).await.unwrap();
        assert_eq!(
            repo::identity::group_permission_entries(&ctx.database, "manual", "ops")
                .await
                .unwrap(),
            vec!["media_upload".to_owned()]
        );
    }

    #[tokio::test]
    async fn group_mutations_reject_non_admins_and_bad_spellings() {
        let ctx = test_ctx().await;
        seed_user(&ctx, "@bob:example.org", "bob-token").await;

        let put = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups",
            Some("bob-token"),
            Some(json!({"group": "ops", "permissions": []})),
        );
        assert_eq!(
            status(replace_group(&ctx, &put).await),
            StatusCode::FORBIDDEN
        );

        let add = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups/ops/members/@bob:example.org",
            Some("bob-token"),
            None,
        );
        let path: HashMap<String, String> = [
            ("group".to_owned(), "ops".to_owned()),
            ("userId".to_owned(), "@bob:example.org".to_owned()),
        ]
        .into();
        assert_eq!(
            status(member_change(&ctx, &add, &path, true).await),
            StatusCode::FORBIDDEN
        );

        seed_admin(&ctx, "@root:example.org", "root-token").await;
        let bad = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups",
            Some("root-token"),
            Some(json!({"group": "ops", "permissions": ["nope"]})),
        );
        assert_eq!(
            status(replace_group(&ctx, &bad).await),
            StatusCode::BAD_REQUEST
        );

        let missing = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups/ops/members/@ghost:example.org",
            Some("root-token"),
            None,
        );
        let ghost: HashMap<String, String> = [
            ("group".to_owned(), "ops".to_owned()),
            ("userId".to_owned(), "@ghost:example.org".to_owned()),
        ]
        .into();
        assert_eq!(
            status(member_change(&ctx, &missing, &ghost, true).await),
            StatusCode::NOT_FOUND
        );
    }
}
