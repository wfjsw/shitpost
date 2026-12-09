//! Admin servlets for the `/ui/` console.
//!
//! These four routes are **not** in the generated catalog (the Matrix admin
//! spec stops at `/_matrix/client/v1/admin/lock|suspend` and `whois`), so the
//! router is mounted by merging it into the generated one from `main.rs`,
//! exactly like [`crate::console::callback`]. Regenerating the catalog never
//! touches this file.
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

use crate::{Ctx, ServiceState};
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
use shitpost_handlers::authentication;
use shitpost_http::error_response;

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
        .route("/_shitpost/admin/users/{userId}", get(user_detail))
        .route("/_shitpost/admin/users/{userId}/admin", put(put_admin))
        .route(
            "/_shitpost/admin/users/{userId}/deactivated",
            put(put_deactivated),
        )
        .route(
            "/_shitpost/admin/users/{userId}/move",
            get(move_status).post(move_start),
        )
        .route(
            "/_shitpost/admin/users/{userId}/move/rollback",
            axum::routing::post(move_rollback),
        )
        .route(
            "/_shitpost/admin/users/{userId}/move/copy",
            axum::routing::post(move_copy),
        )
        .route(
            "/_shitpost/admin/users/{userId}/move/switch",
            axum::routing::post(move_switch),
        )
        .route(
            "/_shitpost/admin/users/{userId}/move/finish",
            axum::routing::post(move_finish),
        )
        .route(
            "/_shitpost/admin/users/{userId}/move/gc",
            axum::routing::post(move_gc),
        )
        .route("/_shitpost/admin/groups", get(groups).put(put_group))
        .route(
            "/_shitpost/admin/groups/{group}",
            axum::routing::delete(delete_group),
        )
        .route(
            "/_shitpost/admin/groups/{group}/members/{userId}",
            put(add_member).delete(remove_member),
        )
        .route("/_shitpost/admin/reports", get(reports))
        .route(
            "/_shitpost/admin/regions/{region}/promote",
            get(region_promotion_status).post(region_promote),
        )
        .route("/_shitpost/admin/media", get(media_list))
        .route("/_shitpost/admin/media/{mediaId}", put(media_change))
        .route(
            "/_shitpost/admin/registration-tokens",
            get(tokens).post(create_token),
        )
        .route(
            "/_shitpost/admin/registration-tokens/{token}",
            put(update_token).delete(delete_token),
        )
        .route("/_shitpost/admin/rooms/{roomId}", get(room_detail))
        .route(
            "/_shitpost/admin/rooms/{roomId}/messages",
            get(room_messages),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/send",
            axum::routing::post(room_send),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/state/{eventType}",
            put(room_state),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/state/{eventType}/{stateKey}",
            put(room_state_key),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/visibility",
            put(room_visibility),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/move",
            get(room_move_status).post(room_move_start),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/move/rollback",
            axum::routing::post(room_move_rollback),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/move/copy",
            axum::routing::post(room_move_copy),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/move/switch",
            axum::routing::post(room_move_switch),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/move/finish",
            axum::routing::post(room_move_finish),
        )
        .route(
            "/_shitpost/admin/rooms/{roomId}/move/repair",
            axum::routing::post(room_move_repair),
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

async fn region_promotion_status(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let source = path
            .get("region")
            .ok_or_else(|| ApiError::invalid_param("missing region"))?;
        shitpost_handlers::region_failover::status(state.ctx(), source).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn region_promote(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let source = path
            .get("region")
            .ok_or_else(|| ApiError::invalid_param("missing region"))?;
        let body: JsonValue = if request.body().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(request.body())
                .map_err(|error| ApiError::bad_json(error.to_string()))?
        };
        let target = body["target"]
            .as_str()
            .ok_or_else(|| ApiError::invalid_param("missing target"))?;
        let force = body["force"].as_bool().unwrap_or(false);
        shitpost_handlers::region_failover::promote(state.ctx(), source, target, force).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_move_status(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let room_id = path
            .get("roomId")
            .ok_or_else(|| ApiError::invalid_param("missing roomId"))?;
        shitpost_handlers::room_migration::status(state.ctx(), room_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_move_start(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let room_id = path
            .get("roomId")
            .ok_or_else(|| ApiError::invalid_param("missing roomId"))?;
        let body: JsonValue = serde_json::from_slice(request.body())
            .map_err(|error| ApiError::bad_json(error.to_string()))?;
        let target = body["target"]
            .as_str()
            .ok_or_else(|| ApiError::invalid_param("missing target"))?;
        shitpost_handlers::room_migration::start(state.ctx(), room_id, target).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::ACCEPTED, &body),
        Err(error) => error_response(error),
    }
}

async fn room_move_copy(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let room_id = path
            .get("roomId")
            .ok_or_else(|| ApiError::invalid_param("missing roomId"))?;
        shitpost_handlers::room_migration::copy(state.ctx(), room_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::ACCEPTED, &body),
        Err(error) => error_response(error),
    }
}

async fn room_move_switch(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let room_id = path
            .get("roomId")
            .ok_or_else(|| ApiError::invalid_param("missing roomId"))?;
        shitpost_handlers::room_migration::switch(state.ctx(), room_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_move_finish(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let room_id = path
            .get("roomId")
            .ok_or_else(|| ApiError::invalid_param("missing roomId"))?;
        shitpost_handlers::room_migration::finish(state.ctx(), room_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_move_repair(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let room_id = path
            .get("roomId")
            .ok_or_else(|| ApiError::invalid_param("missing roomId"))?;
        shitpost_handlers::room_migration::repair(state.ctx(), room_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_move_rollback(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let room_id = path
            .get("roomId")
            .ok_or_else(|| ApiError::invalid_param("missing roomId"))?;
        shitpost_handlers::room_migration::rollback(state.ctx(), room_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn move_start(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    let result = async {
        let session = admin(state.ctx(), &request).await?;
        let user_id = path
            .get("userId")
            .ok_or_else(|| ApiError::invalid_param("missing userId"))?;
        let body: JsonValue = if request.body().is_empty() {
            JsonValue::Null
        } else {
            serde_json::from_slice(request.body().as_ref())
                .map_err(|error| ApiError::bad_json(error.to_string()))?
        };
        let target = body["target"]
            .as_str()
            .ok_or_else(|| ApiError::invalid_param("missing target"))?;
        let force = body["force"].as_bool().unwrap_or(false);
        let value =
            shitpost_handlers::user_migration::start(state.ctx(), user_id, target, force).await?;
        let _ = session;
        Ok::<_, ApiError>(value)
    }
    .await;
    match result {
        Ok(body) => json_response(StatusCode::ACCEPTED, &body),
        Err(error) => error_response(error),
    }
}

async fn move_status(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let user_id = path
            .get("userId")
            .ok_or_else(|| ApiError::invalid_param("missing userId"))?;
        shitpost_handlers::user_migration::status(state.ctx(), user_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn move_gc(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let (rooms, media) = shitpost_handlers::cluster_gc::gc_once(state.ctx()).await?;
        Ok::<_, ApiError>(json!({"rooms": rooms, "media": media}))
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn move_rollback(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let user_id = path
            .get("userId")
            .ok_or_else(|| ApiError::invalid_param("missing userId"))?;
        shitpost_handlers::user_migration::rollback(state.ctx(), user_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn move_copy(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let user_id = path
            .get("userId")
            .ok_or_else(|| ApiError::invalid_param("missing userId"))?;
        shitpost_handlers::user_migration::copy_target(state.ctx(), user_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::ACCEPTED, &body),
        Err(error) => error_response(error),
    }
}

async fn move_switch(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let user_id = path
            .get("userId")
            .ok_or_else(|| ApiError::invalid_param("missing userId"))?;
        shitpost_handlers::user_migration::switch(state.ctx(), user_id).await
    }
    .await
    {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn move_finish(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match async {
        admin(state.ctx(), &request).await?;
        let user_id = path
            .get("userId")
            .ok_or_else(|| ApiError::invalid_param("missing userId"))?;
        shitpost_handlers::user_migration::finish(state.ctx(), user_id).await
    }
    .await
    {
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

    let mut parsed: Vec<String> = Vec::with_capacity(permissions.len());
    for permission in permissions {
        let spelling = permission
            .as_str()
            .ok_or_else(|| ApiError::invalid_param("permissions entries must be strings"))?;
        let spelling = spelling.trim();
        if spelling.is_empty()
            || !spelling
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(ApiError::invalid_param(format!(
                "Invalid permission {spelling}"
            )));
        }
        parsed.push(spelling.to_owned());
    }

    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    repo::identity::upsert_idp_group(&txn, provider, group_id, group_id).await?;
    repo::identity::clear_group_permissions(&txn, provider, group_id).await?;
    for permission in &parsed {
        repo::identity::grant_permission_spelling(&txn, provider, group_id, permission).await?;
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

// ---------------------------------------------------------------------------
// User detail / admin flag
// ---------------------------------------------------------------------------

fn path_value<'a>(path: &'a HashMap<String, String>, key: &str) -> shitpost_core::Result<&'a str> {
    path.get(key)
        .map(String::as_str)
        .ok_or_else(|| ApiError::invalid_param(format!("missing {key}")))
}

fn percent_encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

async fn user_detail(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match user_detail_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn user_detail_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let user_id = path_value(path, "userId")?;
    let row = repo::accounts::admin_user_row(&ctx.database, user_id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found."))?;
    let profile = repo::accounts::get_profileinfo(&ctx.database, user_id).await?;
    let parsed: shitpost_core::ruma::OwnedUserId = user_id
        .parse()
        .map_err(|_| ApiError::invalid_param("userId is not a Matrix user id"))?;
    let devices = repo::devices::get_devices_by_user(&ctx.database, &parsed)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let connections = repo::accounts::get_user_ip_and_agents(&ctx.database, user_id).await?;
    let external = repo::accounts::get_external_ids_by_user(&ctx.database, user_id).await?;
    let groups = repo::identity::groups_for_users(&ctx.database, &[user_id.to_owned()])
        .await?
        .remove(user_id)
        .unwrap_or_default();
    Ok(json!({
        "user_id": row.name,
        "admin": row.admin != 0,
        "locked": row.locked,
        "suspended": row.suspended,
        "deactivated": row.deactivated != 0,
        "created_ts": row.creation_ts,
        "display_name": profile.display_name,
        "avatar_url": profile.avatar_url,
        "groups": groups,
        "external_ids": external.into_iter().map(|(provider, id)| json!({"provider": provider, "external_id": id})).collect::<Vec<_>>(),
        "devices": devices.into_iter().map(|device| json!({
            "device_id": device.device_id,
            "display_name": device.display_name,
            "last_seen": device.last_seen,
            "ip": device.ip,
            "user_agent": device.user_agent,
        })).collect::<Vec<_>>(),
        "connections": connections.into_iter().map(|connection| json!({
            "ip": connection.ip,
            "last_seen": connection.last_seen,
            "user_agent": connection.user_agent,
        })).collect::<Vec<_>>(),
    }))
}

async fn put_admin(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match put_admin_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn put_admin_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let user_id = path_value(path, "userId")?;
    let admin_flag = body_object(request)?
        .get("admin")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| ApiError::invalid_param("`admin` must be a boolean"))?;
    if repo::accounts::get_user_by_id(&ctx.database, user_id)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found("User not found."));
    }
    repo::accounts::set_server_admin(&ctx.database, user_id, admin_flag).await?;
    Ok(json!({ "user_id": user_id, "admin": admin_flag }))
}

async fn put_deactivated(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match put_deactivated_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn put_deactivated_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    let session = admin(ctx, request).await?;
    let user_id = path_value(path, "userId")?;
    let deactivated = body_object(request)?
        .get("deactivated")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| ApiError::invalid_param("`deactivated` must be a boolean"))?;
    if user_id == session.user_id.as_str() && deactivated {
        return Err(ApiError::invalid_param(
            "An admin cannot deactivate themselves here.",
        ));
    }
    if repo::accounts::get_user_by_id(&ctx.database, user_id)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found("User not found."));
    }
    if deactivated {
        repo::identity::deactivate_users(&ctx.database, &[user_id.to_owned()]).await?;
    } else {
        repo::accounts::set_user_deactivated_status(&ctx.database, user_id, false).await?;
    }
    Ok(json!({ "user_id": user_id, "deactivated": deactivated }))
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

async fn reports(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match reports_inner(state.ctx(), &request).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn reports_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let query = query_pairs(request.uri().query());
    let kind = query.get("kind").map(String::as_str).unwrap_or("event");
    if !matches!(kind, "event" | "user" | "room") {
        return Err(ApiError::invalid_param(
            "`kind` must be event, user or room",
        ));
    }
    let page = page_of(&query)?;
    let offset = (page - 1).saturating_mul(PAGE);
    let (items, total) = repo::moderation::admin_reports(&ctx.database, kind, offset, PAGE)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(json!({
        "reports": items,
        "kind": kind,
        "page": page,
        "page_size": PAGE,
        "total": total,
        "has_more": offset.saturating_add(PAGE) < total,
    }))
}

fn page_of(query: &HashMap<String, String>) -> shitpost_core::Result<u64> {
    let page = match query.get("page") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ApiError::invalid_param("`page` must be an integer"))?,
        None => 1,
    };
    if !(1..=MAX_PAGE).contains(&page) {
        return Err(ApiError::invalid_param(format!(
            "`page` must be between 1 and {MAX_PAGE}"
        )));
    }
    Ok(page)
}

// ---------------------------------------------------------------------------
// Media quarantine
// ---------------------------------------------------------------------------

async fn media_list(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match media_list_inner(state.ctx(), &request).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn media_list_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let query = query_pairs(request.uri().query());
    let q: String = query
        .get("q")
        .map(|value| value.chars().take(MAX_QUERY).collect())
        .unwrap_or_default();
    let quarantined = match query.get("quarantined").map(String::as_str) {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => None,
    };
    let page = page_of(&query)?;
    let offset = (page - 1).saturating_mul(PAGE);
    let (items, total) =
        repo::media::admin_media_page(&ctx.database, &q, quarantined, offset, PAGE)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(json!({
        "media": items,
        "page": page,
        "page_size": PAGE,
        "total": total,
        "has_more": offset.saturating_add(PAGE) < total,
    }))
}

async fn media_change(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match media_change_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn media_change_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    let session = admin(ctx, request).await?;
    let media_id = path_value(path, "mediaId")?;
    let body = body_object(request)?;
    let quarantined = body
        .get("quarantined")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| ApiError::invalid_param("`quarantined` must be a boolean"))?;
    let safe = body.get("safe").and_then(JsonValue::as_bool);
    let changed = repo::media::admin_set_quarantine(
        &ctx.database,
        media_id,
        session.user_id.as_str(),
        quarantined,
        safe,
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if !changed {
        return Err(ApiError::not_found("Media not found."));
    }
    if let Some(cluster) = &ctx.cluster
        && let Some(placement) = cluster
            .media_placement(media_id)
            .await
            .map_err(|error| ApiError::internal_error(format!("media directory: {error}")))?
        && let Err(error) = cluster
            .update_media(
                media_id,
                placement.fence,
                &placement.region,
                placement.state,
            )
            .await
    {
        tracing::warn!(%error, %media_id, "media directory quarantine fence");
    }
    Ok(json!({ "media_id": media_id, "quarantined": quarantined, "safe": safe }))
}

// ---------------------------------------------------------------------------
// Registration tokens
// ---------------------------------------------------------------------------

async fn tokens(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match tokens_inner(state.ctx(), &request).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn tokens_inner(ctx: &Ctx, request: &HttpRequest<Bytes>) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let rows = repo::accounts::get_registration_tokens(&ctx.database).await?;
    let now = login::now_ms();
    let tokens: Vec<JsonValue> = rows
        .iter()
        .map(|row| {
            let token = row
                .get("token")
                .and_then(JsonValue::as_str)
                .unwrap_or_default();
            let uses_allowed = row.get("uses_allowed").and_then(JsonValue::as_i64);
            let pending = row.get("pending").and_then(JsonValue::as_i64).unwrap_or(0);
            let completed = row
                .get("completed")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0);
            let expiry = row
                .get("expiry_ts")
                .or_else(|| row.get("expiry_time"))
                .and_then(JsonValue::as_i64);
            let valid = uses_allowed.is_none_or(|allowed| completed + pending < allowed)
                && expiry.is_none_or(|expiry| expiry > now);
            json!({
                "token": token,
                "token_masked": mask_token(token),
                "uses_allowed": uses_allowed,
                "pending": pending,
                "completed": completed,
                "expiry_ts": expiry,
                "valid": valid,
            })
        })
        .collect();
    Ok(json!({ "tokens": tokens }))
}

/// Registration tokens are secrets; the list shows a stable prefix only.
fn mask_token(token: &str) -> String {
    let visible: String = token.chars().take(6).collect();
    format!("{visible}…")
}

async fn create_token(State(state): State<ServiceState>, request: Request) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match create_token_inner(state.ctx(), &request).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn create_token_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let body = body_object(request).unwrap_or_default();
    let length = body
        .get("length")
        .and_then(JsonValue::as_u64)
        .unwrap_or(16)
        .clamp(1, 64) as usize;
    let token = match body.get("token").and_then(JsonValue::as_str) {
        Some(token) if !token.is_empty() => token.chars().take(64).collect::<String>(),
        _ => login::random_token(&ctx.database, length)
            .await
            .map_err(login::db_err)?,
    };
    let uses_allowed = body
        .get("uses_allowed")
        .and_then(JsonValue::as_i64)
        .map(|value| value as i32);
    if uses_allowed.is_some_and(|uses| uses <= 0) {
        return Err(ApiError::invalid_param("`uses_allowed` must be positive"));
    }
    let expiry_ts = body.get("expiry_ts").and_then(JsonValue::as_i64);
    let created = repo::accounts::create_registration_token(
        &ctx.database,
        &token,
        length as i32,
        uses_allowed,
        expiry_ts,
    )
    .await?;
    if !created {
        return Err(ApiError::invalid_param("Token already exists."));
    }
    authentication::put_registration_token(ctx, &token, uses_allowed.map(i64::from), expiry_ts)
        .await?;
    Ok(json!({
        "token": token,
        "uses_allowed": uses_allowed,
        "expiry_ts": expiry_ts,
    }))
}

async fn update_token(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match update_token_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn update_token_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let token = path_value(path, "token")?;
    let body = body_object(request)?;
    let uses_allowed = body
        .get("uses_allowed")
        .and_then(JsonValue::as_i64)
        .map(|value| value as i32);
    let expiry_ts = body.get("expiry_ts").and_then(JsonValue::as_i64);
    let body =
        repo::accounts::update_registration_token(&ctx.database, token, 0, uses_allowed, expiry_ts)
            .await?;
    authentication::update_registration_token(ctx, token, uses_allowed.map(i64::from), expiry_ts)
        .await?;
    Ok(body)
}

async fn delete_token(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match delete_token_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn delete_token_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let token = path_value(path, "token")?;
    authentication::delete_registration_token(ctx, token).await?;
    if !repo::accounts::delete_registration_token(&ctx.database, token).await? {
        return Err(ApiError::not_found("Token not found."));
    }
    Ok(json!({ "deleted": true }))
}

// ---------------------------------------------------------------------------
// Group delete
// ---------------------------------------------------------------------------

async fn delete_group(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match delete_group_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn delete_group_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let group = path_value(path, "group")?;
    let provider = query_pairs(request.uri().query())
        .get("provider")
        .cloned()
        .unwrap_or_else(|| DEFAULT_PROVIDER.to_owned());
    repo::identity::delete_idp_group(&ctx.database, &provider, group).await?;
    Ok(json!({ "group_id": group, "provider": provider, "deleted": true }))
}

// ---------------------------------------------------------------------------
// Rooms: detail, timeline, state, send, visibility
// ---------------------------------------------------------------------------

async fn room_detail(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match room_detail_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_detail_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let room_id = path_value(path, "roomId")?;
    let room = repo::rooms::get_room_with_stats(&ctx.database, room_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
        .ok_or_else(|| ApiError::not_found("Room not found."))?;
    let state_ids = repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        shitpost_core::types::StateFilter::default(),
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let ids: Vec<String> = state_ids.values().map(ToString::to_string).collect();
    let bodies = repo::events::get_event_json_bodies(&ctx.database, &ids)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let mut state = Vec::new();
    for ((event_type, state_key), event_id) in &state_ids {
        let event_id = event_id.to_string();
        let content = bodies
            .get(&event_id)
            .and_then(|body| body.as_deref())
            .and_then(|body| serde_json::from_str::<JsonValue>(body).ok())
            .and_then(|event| event.get("content").cloned())
            .unwrap_or(JsonValue::Null);
        state.push(json!({
            "type": event_type,
            "state_key": state_key,
            "event_id": event_id,
            "content": content,
        }));
    }
    state.sort_by(|left, right| {
        left["type"]
            .as_str()
            .cmp(&right["type"].as_str())
            .then_with(|| left["state_key"].as_str().cmp(&right["state_key"].as_str()))
    });
    Ok(json!({
        "room_id": room.room_id,
        "is_public": room.is_public.unwrap_or(false),
        "creator": room.creator,
        "room_version": room.room_version,
        "name": room.name,
        "topic": room.topic,
        "canonical_alias": room.canonical_alias,
        "joined_members": room.joined_members,
        "invited_members": room.invited_members,
        "state": state,
    }))
}

async fn room_messages(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match room_messages_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_messages_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let room_id = path_value(path, "roomId")?;
    let query = query_pairs(request.uri().query());
    let page = page_of(&query)?;
    let limit = query
        .get("limit")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(PAGE)
        .clamp(1, 200);
    let offset = (page - 1).saturating_mul(limit);
    let ids = repo::events::admin_room_events(&ctx.database, room_id, offset, limit)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let bodies = repo::events::get_event_json_bodies(&ctx.database, &ids)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let events: Vec<JsonValue> = ids
        .iter()
        .filter_map(|id| bodies.get(id).and_then(|body| body.as_deref()))
        .filter_map(|body| serde_json::from_str::<JsonValue>(body).ok())
        .collect();
    Ok(json!({
        "events": events,
        "page": page,
        "page_size": limit,
        "has_more": ids.len() as u64 == limit,
    }))
}

fn authorization(request: &HttpRequest<Bytes>) -> Option<header::HeaderValue> {
    request.headers().get(header::AUTHORIZATION).cloned()
}

async fn response_json(response: Response) -> shitpost_core::Result<JsonValue> {
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
        .await
        .map_err(|error| ApiError::internal_error(format!("handler body: {error}")))?;
    let value: JsonValue = serde_json::from_slice(&body).unwrap_or(JsonValue::Null);
    if !status.is_success() {
        let message = value
            .get("error")
            .and_then(JsonValue::as_str)
            .unwrap_or("request failed");
        return Err(ApiError::new(
            status,
            shitpost_core::ruma::api::error::ErrorKind::Unknown,
            message,
        ));
    }
    Ok(value)
}

async fn room_send(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match room_send_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_send_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let room_id = path_value(path, "roomId")?;
    let content = body_object(request)?
        .remove("content")
        .unwrap_or_else(|| JsonValue::Object(body_object(request).unwrap_or_default()));
    let txn = login::random_token(&ctx.database, 8)
        .await
        .map_err(login::db_err)?;
    let uri = format!(
        "/_matrix/client/v3/rooms/{}/send/m.room.message/{}",
        percent_encode_segment(room_id),
        percent_encode_segment(&txn)
    );
    let mut builder = HttpRequest::builder().method(http::Method::PUT).uri(uri);
    if let Some(auth) = authorization(request) {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let forwarded = builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(Bytes::from(content.to_string()))
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let response = shitpost_handlers::room_events::send_message(ctx, forwarded).await?;
    response_json(response).await
}

async fn room_state(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match room_state_inner(state.ctx(), &request, &path, None).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_state_key(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    let key = path.get("stateKey").cloned();
    match room_state_inner(state.ctx(), &request, &path, key).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_state_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
    state_key: Option<String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let room_id = path_value(path, "roomId")?;
    let event_type = path_value(path, "eventType")?;
    let content = body_object(request)?
        .remove("content")
        .unwrap_or_else(|| json!({}));
    let uri = format!(
        "/_matrix/client/v3/rooms/{}/state/{}/{}",
        percent_encode_segment(room_id),
        percent_encode_segment(event_type),
        percent_encode_segment(state_key.as_deref().unwrap_or_default()),
    );
    let mut builder = HttpRequest::builder().method(http::Method::PUT).uri(uri);
    if let Some(auth) = authorization(request) {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let forwarded = builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(Bytes::from(content.to_string()))
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let response = shitpost_handlers::rooms::set_room_state_with_key(ctx, forwarded).await?;
    response_json(response).await
}

async fn room_visibility(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (state, request) = match collect(state, request).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match room_visibility_inner(state.ctx(), &request, &path).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(error) => error_response(error),
    }
}

async fn room_visibility_inner(
    ctx: &Ctx,
    request: &HttpRequest<Bytes>,
    path: &HashMap<String, String>,
) -> shitpost_core::Result<JsonValue> {
    admin(ctx, request).await?;
    let room_id = path_value(path, "roomId")?;
    let body = body_object(request)?;
    let public = match body.get("public").and_then(JsonValue::as_bool) {
        Some(public) => public,
        None => match body.get("visibility").and_then(JsonValue::as_str) {
            Some("public") => true,
            Some("private") => false,
            _ => return Err(ApiError::invalid_param("`public` must be a boolean")),
        },
    };
    let uri = format!(
        "/_matrix/client/v3/directory/list/room/{}",
        percent_encode_segment(room_id)
    );
    let mut builder = HttpRequest::builder().method(http::Method::PUT).uri(uri);
    if let Some(auth) = authorization(request) {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let forwarded = builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(Bytes::from(
            json!({ "visibility": if public { "public" } else { "private" } }).to_string(),
        ))
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let response =
        shitpost_handlers::directory::set_room_visibility_on_directory(ctx, forwarded).await?;
    response_json(response).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Ctx;
    use shitpost_core::config::{
        EphemeralConfig, IdpConfig, MediaConfig, RegistrationConfig, ThreepidConfig, TurnConfig,
    };
    use shitpost_data::repo::{accounts, auth as auth_repo};
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};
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
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../shitpost-data/src/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("migrations")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).unwrap();
            for statement in split_sql(&sql) {
                db.execute_unprepared(&statement)
                    .await
                    .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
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
        // A malformed spelling is rejected; an unknown but well-formed
        // spelling is kept for a future enforcement point.
        let bad = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups",
            Some("root-token"),
            Some(json!({"group": "ops", "permissions": ["Not Valid"]})),
        );
        assert_eq!(
            status(replace_group(&ctx, &bad).await),
            StatusCode::BAD_REQUEST
        );
        let custom = http_req(
            http::Method::PUT,
            "/_shitpost/admin/groups",
            Some("root-token"),
            Some(json!({"group": "ops", "permissions": ["custom_perm"]})),
        );
        let document = replace_group(&ctx, &custom).await.unwrap();
        assert_eq!(document["permissions"], json!(["custom_perm"]));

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
    #[tokio::test]
    async fn registration_tokens_round_trip() {
        let ctx = test_ctx().await;
        seed_admin(&ctx, "@root:example.org", "root-token").await;

        let create = http_req(
            http::Method::POST,
            "/_shitpost/admin/registration-tokens",
            Some("root-token"),
            Some(json!({"uses_allowed": 2})),
        );
        let created = create_token_inner(&ctx, &create).await.unwrap();
        let token = created["token"].as_str().unwrap().to_owned();
        assert_eq!(created["uses_allowed"], 2);

        let list = http_req(
            http::Method::GET,
            "/_shitpost/admin/registration-tokens",
            Some("root-token"),
            None,
        );
        let listed = tokens_inner(&ctx, &list).await.unwrap();
        assert_eq!(listed["tokens"].as_array().unwrap().len(), 1);
        assert_eq!(listed["tokens"][0]["valid"], true);
        assert_eq!(listed["tokens"][0]["token"], token);

        let path: HashMap<String, String> = [("token".to_owned(), token.clone())].into();
        let update = http_req(
            http::Method::PUT,
            &format!("/_shitpost/admin/registration-tokens/{token}"),
            Some("root-token"),
            Some(json!({"uses_allowed": null})),
        );
        let updated = update_token_inner(&ctx, &update, &path).await.unwrap();
        assert_eq!(updated["uses_allowed"], JsonValue::Null);

        let delete = http_req(
            http::Method::DELETE,
            &format!("/_shitpost/admin/registration-tokens/{token}"),
            Some("root-token"),
            None,
        );
        delete_token_inner(&ctx, &delete, &path).await.unwrap();
        let listed = tokens_inner(&ctx, &list).await.unwrap();
        assert!(listed["tokens"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn user_detail_and_admin_flag() {
        let ctx = test_ctx().await;
        seed_admin(&ctx, "@root:example.org", "root-token").await;
        seed_user(&ctx, "@bob:example.org", "bob-token").await;
        let path: HashMap<String, String> =
            [("userId".to_owned(), "@bob:example.org".to_owned())].into();
        let request = http_req(
            http::Method::GET,
            "/_shitpost/admin/users/@bob:example.org",
            Some("root-token"),
            None,
        );

        let detail = user_detail_inner(&ctx, &request, &path).await.unwrap();
        assert_eq!(detail["user_id"], "@bob:example.org");
        assert_eq!(detail["admin"], false);

        let promote = http_req(
            http::Method::PUT,
            "/_shitpost/admin/users/@bob:example.org/admin",
            Some("root-token"),
            Some(json!({"admin": true})),
        );
        let promoted = put_admin_inner(&ctx, &promote, &path).await.unwrap();
        assert_eq!(promoted["admin"], true);
        assert!(
            repo::accounts::is_server_admin(&ctx.database, "@bob:example.org")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn media_quarantine_flips_and_releases() {
        let ctx = test_ctx().await;
        seed_admin(&ctx, "@root:example.org", "root-token").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO local_media_repository (media_id, media_type, media_length, created_ts, user_id) \
                 VALUES ('m1', 'text/plain', 3, 1, '@bob:example.org')",
            )
            .await
            .unwrap();

        let path: HashMap<String, String> = [("mediaId".to_owned(), "m1".to_owned())].into();
        let quarantine = http_req(
            http::Method::PUT,
            "/_shitpost/admin/media/m1",
            Some("root-token"),
            Some(json!({"quarantined": true})),
        );
        media_change_inner(&ctx, &quarantine, &path).await.unwrap();
        let row = repo::media::get_local_media_row(&ctx.database, "m1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.quarantined_by.as_deref(), Some("@root:example.org"));

        let release = http_req(
            http::Method::PUT,
            "/_shitpost/admin/media/m1",
            Some("root-token"),
            Some(json!({"quarantined": false, "safe": true})),
        );
        media_change_inner(&ctx, &release, &path).await.unwrap();
        let row = repo::media::get_local_media_row(&ctx.database, "m1")
            .await
            .unwrap()
            .unwrap();
        assert!(row.quarantined_by.is_none());
        assert!(
            repo::media::get_local_media_row(&ctx.database, "m1")
                .await
                .unwrap()
                .unwrap()
                .safe_from_quarantine
        );

        let missing = http_req(
            http::Method::PUT,
            "/_shitpost/admin/media/nope",
            Some("root-token"),
            Some(json!({"quarantined": true})),
        );
        let missing_path: HashMap<String, String> =
            [("mediaId".to_owned(), "nope".to_owned())].into();
        assert_eq!(
            status(media_change_inner(&ctx, &missing, &missing_path).await),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn reports_listing_is_newest_first_and_kind_scoped() {
        let ctx = test_ctx().await;
        seed_admin(&ctx, "@root:example.org", "root-token").await;
        ctx.database
            .execute_unprepared(
                "INSERT INTO event_reports (id, received_ts, room_id, event_id, user_id, reason) \
                 VALUES (1, 10, '!r:example.org', '$e', '@bob:example.org', 'spam'), \
                        (2, 20, '!r:example.org', '$f', '@bob:example.org', 'worse')",
            )
            .await
            .unwrap();
        ctx.database
            .execute_unprepared(
                "INSERT INTO user_reports (id, received_ts, target_user_id, user_id, reason) \
                 VALUES (1, 30, '@spam:example.org', '@bob:example.org', 'bot')",
            )
            .await
            .unwrap();

        let request = http_req(
            http::Method::GET,
            "/_shitpost/admin/reports?kind=event&page=1",
            Some("root-token"),
            None,
        );
        let events = reports_inner(&ctx, &request).await.unwrap();
        assert_eq!(events["total"], 2);
        assert_eq!(events["reports"][0]["reason"], "worse");

        let request = http_req(
            http::Method::GET,
            "/_shitpost/admin/reports?kind=user&page=1",
            Some("root-token"),
            None,
        );
        let users = reports_inner(&ctx, &request).await.unwrap();
        assert_eq!(users["total"], 1);
        assert_eq!(users["reports"][0]["subject"], "@spam:example.org");
    }
}
