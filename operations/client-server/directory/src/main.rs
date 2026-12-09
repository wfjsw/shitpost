//! Generated from Matrix OpenAPI service `directory`.

use shitpost_client_server_directory::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};
// BEGIN HAND imports
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use http::StatusCode;
use ruma::directory::{Filter, RoomNetwork};
use shitpost_data::sea_orm::ConnectionTrait;
// END HAND imports

fn main() -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()?
        .block_on(run())
}
// BEGIN HAND helpers
async fn delayed_request(request: Request) -> shitpost_core::Result<http::Request<bytes::Bytes>> {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .map_err(|error| shitpost_core::ApiError::bad_json(format!("cannot read body: {error}")))?;
    Ok(http::Request::from_parts(parts, body))
}

fn delayed_response(result: shitpost_core::Result<Response>) -> Response {
    match result {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn delayed_update(State(state): State<ServiceState>, request: Request) -> Response {
    let request = match delayed_request(request).await {
        Ok(request) => request,
        Err(error) => return shitpost_http::error_response(error),
    };
    delayed_response(
        shitpost_handlers::delayed_events::update_delayed_event(state.ctx(), request).await,
    )
}

async fn delayed_get(State(state): State<ServiceState>, request: Request) -> Response {
    let request = match delayed_request(request).await {
        Ok(request) => request,
        Err(error) => return shitpost_http::error_response(error),
    };
    delayed_response(
        shitpost_handlers::delayed_events::get_delayed_event(state.ctx(), request).await,
    )
}
// END HAND helpers
// BEGIN HAND helpers2
async fn internal_user_snapshot(
    State(state): State<ServiceState>,
    Path(user_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    let page: serde_json::Value = match serde_json::from_slice(request.body()) {
        Ok(page) => page,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let table = page["table"].as_str().unwrap_or("");
    let after = page["after"].as_str().unwrap_or("");
    let limit = page["limit"].as_u64().unwrap_or(500);
    match shitpost_handlers::user_migration::source_snapshot(
        state.ctx(),
        &request,
        &user_id,
        table,
        after,
        limit,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_user_queue(
    State(state): State<ServiceState>,
    Path(user_id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    let limit = query
        .get("limit")
        .and_then(|value| value.parse().ok())
        .unwrap_or(500);
    match shitpost_handlers::user_migration::source_queue(state.ctx(), &request, &user_id, limit)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_user_ack(
    State(state): State<ServiceState>,
    Path(user_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match async {
        let value: serde_json::Value = serde_json::from_slice(request.body())
            .map_err(|error| shitpost_core::ApiError::bad_json(error.to_string()))?;
        let through = value["through"].as_i64().unwrap_or(0);
        shitpost_handlers::user_migration::source_ack(state.ctx(), &request, &user_id, through)
            .await
    }
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_activity(
    State(state): State<ServiceState>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match async {
        let session = shitpost_handlers::auth::login::authenticate(state.ctx(), &request).await?;
        let cluster = state
            .ctx()
            .cluster
            .as_ref()
            .ok_or_else(|| shitpost_core::ApiError::internal_error("no cluster"))?;
        shitpost_handlers::user_migration_copy::record_activity(
            state.ctx(),
            session.user_id.as_str(),
            cluster.self_region(),
        )
        .await
    }
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_user_delete(
    State(state): State<ServiceState>,
    Path(user_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match shitpost_handlers::user_migration::target_delete(state.ctx(), &request, &user_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_user_replay(
    State(state): State<ServiceState>,
    Path(user_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match shitpost_handlers::user_migration::target_replay(state.ctx(), &request, &user_id).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_move_queue(
    State(state): State<ServiceState>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 8 * 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match async {
        let session = shitpost_handlers::auth::login::authenticate(state.ctx(), &request).await?;
        let value: serde_json::Value = serde_json::from_slice(request.body())
            .map_err(|error| shitpost_core::ApiError::bad_json(error.to_string()))?;
        let request_id = value["request_id"]
            .as_str()
            .ok_or_else(|| shitpost_core::ApiError::invalid_param("missing request_id"))?;
        let method = value["method"].as_str().unwrap_or("POST");
        let path = value["path"].as_str().unwrap_or("/");
        let body = value["body"].as_str().unwrap_or("");
        let status = value["status"].as_i64().unwrap_or(0) as i32;
        let authorization = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        shitpost_handlers::user_migration::enqueue(
            state.ctx(),
            session.user_id.as_str(),
            request_id,
            method,
            path,
            body,
            status,
            authorization,
        )
        .await
    }
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_search_room(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 4 * 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match shitpost_handlers::directory::internal_search_room(state.ctx(), &request, &room_id).await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn federation_request(
    state: &ServiceState,
    request: axum::extract::Request,
) -> std::result::Result<(http::request::Parts, bytes::Bytes, String), Box<Response>> {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 20 * 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return Err(Box::new(shitpost_http::error_response(
                shitpost_core::ApiError::internal_error(error.to_string()),
            )));
        }
    };
    let auth_request = http::Request::from_parts(parts.clone(), body.clone());
    let origin = federation_authenticate(state, auth_request)
        .await
        .map_err(|error| Box::new(shitpost_http::error_response(error)))?;
    Ok((parts, body, origin))
}

/// Verify `X-Matrix` on a request that was already buffered.
///
/// Separate from [`federation_request`] so a handler can validate required
/// query or body parameters before authentication and answer `400
/// M_MISSING_PARAM` without a signed request.
async fn federation_authenticate(
    state: &ServiceState,
    request: http::Request<bytes::Bytes>,
) -> shitpost_core::Result<String> {
    shitpost_handlers::federation::authenticate(state.ctx(), &request).await
}

fn fed_err(error: shitpost_core::ApiError) -> Response {
    shitpost_http::error_response(error)
}

fn required_query<'a>(
    query: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> shitpost_core::Result<&'a str> {
    query
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| shitpost_core::ApiError::missing_param(name))
}

fn required_u32(value: &serde_json::Value, name: &str) -> shitpost_core::Result<u32> {
    match value.get(name) {
        None => Err(shitpost_core::ApiError::missing_param(name)),
        Some(value) => value
            .as_u64()
            .map(|value| value as u32)
            .ok_or_else(|| shitpost_core::ApiError::invalid_param(name)),
    }
}

fn repeated_query(uri: &http::Uri, name: &str) -> Vec<String> {
    uri.query()
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then(|| {
                percent_encoding::percent_decode_str(value)
                    .decode_utf8_lossy()
                    .into_owned()
            })
        })
        .collect()
}

async fn method_not_allowed() -> Response {
    fed_err(shitpost_core::ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        ruma::api::error::ErrorKind::Unrecognized,
        "Unrecognized method",
    ))
}

async fn federation_send(
    State(state): State<ServiceState>,
    Path(txn_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let mut value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    let indexes = parts
        .headers
        .get("x-shitpost-pdus")
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .filter_map(|part| part.parse::<usize>().ok())
                .collect::<Vec<_>>()
        });
    if let (Some(indexes), Some(pdus)) = (indexes, value["pdus"].as_array()) {
        value["pdus"] = serde_json::Value::Array(
            pdus.iter()
                .enumerate()
                .filter(|(index, _)| indexes.contains(index))
                .map(|(_, pdu)| pdu.clone())
                .collect(),
        );
    }
    match shitpost_handlers::federation::send(state.ctx(), &origin, &txn_id, &value).await {
        Ok((status, value)) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            Json(value),
        )
            .into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_state(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::state(
        state.ctx(),
        &room_id,
        query.get("event_id").map(String::as_str),
        &origin,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_state_ids(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::state_ids(
        state.ctx(),
        &room_id,
        query.get("event_id").map(String::as_str),
        &origin,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_event(
    State(state): State<ServiceState>,
    Path(event_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::event(state.ctx(), &event_id, &origin).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_event_auth(
    State(state): State<ServiceState>,
    Path((room_id, event_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::event_auth(state.ctx(), &room_id, &event_id, &origin).await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_backfill(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let v = repeated_query(request.uri(), "v");
    if v.is_empty() {
        return fed_err(shitpost_core::ApiError::missing_param("v"));
    }
    let limit = query
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::backfill(state.ctx(), &room_id, &v, limit, &origin).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_missing(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 20 * 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => {
            return fed_err(shitpost_core::ApiError::internal_error(error.to_string()));
        }
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    let limit = match required_u32(&value, "limit") {
        Ok(limit) => limit,
        Err(error) => return fed_err(error),
    };
    let min_depth = match required_u32(&value, "min_depth") {
        Ok(min_depth) => min_depth,
        Err(error) => return fed_err(error),
    };
    let state_dag = match value.get("state_dag") {
        None => return fed_err(shitpost_core::ApiError::missing_param("state_dag")),
        Some(serde_json::Value::Bool(state_dag)) => *state_dag,
        Some(_) => return fed_err(shitpost_core::ApiError::invalid_param("state_dag")),
    };
    let auth_request = http::Request::from_parts(parts, body);
    let origin = match federation_authenticate(&state, auth_request).await {
        Ok(origin) => origin,
        Err(error) => return fed_err(error),
    };
    let earliest = value["earliest_events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let latest = value["latest_events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    match shitpost_handlers::federation::get_missing_events(
        state.ctx(),
        &room_id,
        &earliest,
        &latest,
        limit,
        min_depth,
        state_dag,
        &origin,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_timestamp(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let ts = match required_query(&query, "ts") {
        Ok(ts) => match ts.parse::<i64>() {
            Ok(ts) => ts,
            Err(_) => return fed_err(shitpost_core::ApiError::invalid_param("ts")),
        },
        Err(error) => return fed_err(error),
    };
    let dir = match required_query(&query, "dir") {
        Ok("b") => "b",
        Ok("f") => "f",
        Ok(_) => return fed_err(shitpost_core::ApiError::invalid_param("dir")),
        Err(error) => return fed_err(error),
    };
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::timestamp_to_event(state.ctx(), &room_id, ts, dir, &origin)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_directory(
    State(state): State<ServiceState>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let alias = match required_query(&query, "room_alias") {
        Ok(alias) => alias,
        Err(error) => return fed_err(error),
    };
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    match shitpost_handlers::federation::query_directory(state.ctx(), alias).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_profile(
    State(state): State<ServiceState>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let user = match required_query(&query, "user_id") {
        Ok(user) => user,
        Err(error) => return fed_err(error),
    };
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    let field = query.get("field").map(String::as_str);
    match shitpost_handlers::federation::query_profile(state.ctx(), user, field).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_query_keys(
    State(state): State<ServiceState>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation::query_keys(state.ctx(), &value).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_claim_keys(
    State(state): State<ServiceState>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation::claim_keys(state.ctx(), &value).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_user_keys(
    State(state): State<ServiceState>,
    Path(user): Path<String>,
    request: axum::extract::Request,
) -> Response {
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    match shitpost_handlers::federation::user_keys(state.ctx(), &user).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_user_devices(
    State(state): State<ServiceState>,
    Path(user): Path<String>,
    request: axum::extract::Request,
) -> Response {
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    match shitpost_handlers::federation::user_devices(state.ctx(), &user).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_media(
    State(state): State<ServiceState>,
    Path(media_id): Path<String>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let (parts, _body, _origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let accept = parts
        .headers
        .get(http::header::ACCEPT)
        .and_then(|value| value.to_str().ok());
    let timeout = query.get("timeout_ms").and_then(|v| v.parse().ok());
    let result = if uri.path().contains("/thumbnail/") {
        shitpost_handlers::federation_media::thumbnail(
            state.ctx(),
            &media_id,
            query.get("width").map(String::as_str),
            query.get("height").map(String::as_str),
            query.get("method").map(String::as_str),
            query
                .get("animated")
                .is_some_and(|v| v == "true" || v == "1"),
            timeout,
            accept,
        )
        .await
    } else {
        shitpost_handlers::federation_media::download(state.ctx(), &media_id, timeout, accept).await
    };
    match result {
        Ok(response) => response,
        Err(error) => fed_err(error),
    }
}

async fn federation_openid(
    State(state): State<ServiceState>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let token = query.get("access_token").map(String::as_str).unwrap_or("");
    match shitpost_handlers::federation_openid::userinfo(state.ctx(), token).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

fn public_network(include_all: bool, third_party: Option<&str>) -> RoomNetwork {
    if include_all {
        RoomNetwork::All
    } else if let Some(instance) = third_party {
        RoomNetwork::ThirdParty(instance.to_owned())
    } else {
        RoomNetwork::Matrix
    }
}

async fn federation_public_rooms(
    State(state): State<ServiceState>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    let limit = query.get("limit").and_then(|v| v.parse().ok());
    let since = query.get("since").map(String::as_str);
    let include_all = query
        .get("include_all_networks")
        .is_some_and(|v| v == "true" || v == "1");
    let network = public_network(
        include_all,
        query.get("third_party_instance_id").map(String::as_str),
    );
    match shitpost_handlers::federation_public_rooms::get_public_rooms(
        state.ctx(),
        limit,
        since,
        network,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_public_rooms_post(
    State(state): State<ServiceState>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    let limit = value["limit"].as_u64().map(|v| v as u32);
    let since = value["since"].as_str();
    let include_all = value["include_all_networks"].as_bool().unwrap_or(false);
    let network = public_network(include_all, value["third_party_instance_id"].as_str());
    let filter: Option<Filter> = match value.get("filter") {
        Some(filter) => match serde_json::from_value(filter.clone()) {
            Ok(filter) => Some(filter),
            Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
        },
        None => None,
    };
    match shitpost_handlers::federation_public_rooms::query_public_rooms(
        state.ctx(),
        limit,
        since,
        filter.as_ref(),
        network,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_hierarchy(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let suggested_only = query
        .get("suggested_only")
        .is_some_and(|v| v == "true" || v == "1");
    match shitpost_handlers::federation_space::hierarchy(
        state.ctx(),
        &room_id,
        &origin,
        suggested_only,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_exchange_third_party_invite(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation_third_party::exchange_third_party_invite(
        state.ctx(),
        &room_id,
        &value,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_onbind(
    State(state): State<ServiceState>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation_third_party::on_bind(state.ctx(), &value).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_policy_sign(
    State(state): State<ServiceState>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let pdu: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation_policy::sign(state.ctx(), &origin, &pdu).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_make_join(
    State(state): State<ServiceState>,
    Path((room_id, user_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (parts, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let ver = repeated_query(&parts.uri, "ver");
    match shitpost_handlers::federation::make_join(state.ctx(), &room_id, &user_id, &ver, &origin)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_make_knock(
    State(state): State<ServiceState>,
    Path((room_id, user_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (parts, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let ver = repeated_query(&parts.uri, "ver");
    match shitpost_handlers::federation::make_knock(state.ctx(), &room_id, &user_id, &ver, &origin)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_make_leave(
    State(state): State<ServiceState>,
    Path((room_id, user_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::make_leave(state.ctx(), &room_id, &user_id, &origin).await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_send_join(
    State(state): State<ServiceState>,
    Path((room_id, event_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let omit_members = repeated_query(request.uri(), "omit_members")
        .first()
        .is_some_and(|value| value == "true" || value == "1");
    let timeline_limit = repeated_query(request.uri(), "timeline_limit")
        .first()
        .and_then(|value| value.parse::<u32>().ok());
    let (parts, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    let v1 = parts.uri.path().contains("/v1/");
    let result = if v1 {
        shitpost_handlers::federation::send_join_v1(state.ctx(), &room_id, &event_id, value).await
    } else {
        shitpost_handlers::federation::send_join(
            state.ctx(),
            &room_id,
            &event_id,
            value,
            omit_members,
            timeline_limit,
        )
        .await
    };
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_send_knock(
    State(state): State<ServiceState>,
    Path((room_id, event_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation::send_knock(state.ctx(), &room_id, &event_id, value).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_send_leave(
    State(state): State<ServiceState>,
    Path((room_id, event_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    let v1 = parts.uri.path().contains("/v1/");
    let result = if v1 {
        shitpost_handlers::federation::send_leave_v1(state.ctx(), &room_id, &event_id, value).await
    } else {
        shitpost_handlers::federation::send_leave(state.ctx(), &room_id, &event_id, value).await
    };
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_invite(
    State(state): State<ServiceState>,
    Path((room_id, event_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    let v2 = parts.uri.path().contains("/v2/");
    let result = if v2 {
        shitpost_handlers::federation::invite_v2(state.ctx(), &room_id, &event_id, value, &origin)
            .await
    } else {
        shitpost_handlers::federation::invite_v1(state.ctx(), &room_id, &event_id, value, &origin)
            .await
    };
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn health(State(state): State<ServiceState>) -> Response {
    match state.ctx().database.execute_unprepared("SELECT 1").await {
        Ok(_) => StatusCode::OK.into_response(),
        Err(error) => (StatusCode::SERVICE_UNAVAILABLE, error.to_string()).into_response(),
    }
}

async fn metrics(State(state): State<ServiceState>) -> Response {
    let region = state
        .ctx()
        .cluster
        .as_ref()
        .map(|cluster| cluster.self_region())
        .unwrap_or("local");
    let mut output = shitpost_handlers::metrics::outbox_metrics(state.ctx(), region).await;
    if let Some(cluster) = state.ctx().cluster.as_ref() {
        let healthy = cluster
            .directory()
            .healthy_regions()
            .await
            .unwrap_or_default();
        let regions: Vec<String> = cluster.config().region_urls.keys().cloned().collect();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or_default();
        let mut promotions = Vec::with_capacity(regions.len());
        for source in &regions {
            let journal = cluster
                .directory()
                .get_promotion(source)
                .await
                .ok()
                .flatten();
            let state = journal
                .as_ref()
                .and_then(|journal| journal["state"].as_str())
                .map(str::to_owned);
            let rpo = journal
                .as_ref()
                .and_then(|journal| journal["rpo_ms"].as_i64())
                .unwrap_or(0);
            let updated = journal
                .as_ref()
                .and_then(|journal| journal["updated_at"].as_i64())
                .unwrap_or(0);
            let age = if updated > 0 {
                (now - updated).max(0) / 1000
            } else {
                0
            };
            promotions.push((source.clone(), state, rpo, age));
        }
        output.push_str(&shitpost_handlers::metrics::cluster_metrics(
            &healthy,
            &regions,
            &promotions,
        ));
    }
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        output,
    )
        .into_response()
}

async fn internal_room_import(
    State(state): State<ServiceState>,
    Path((_room_id, action)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 64 * 1024 * 1024).await {
        Ok(body) => body,
        Err(error) => return fed_err(shitpost_core::ApiError::internal_error(error.to_string())),
    };
    let request = http::Request::from_parts(parts, body);
    let (room_id, fence, body) =
        match shitpost_handlers::room_migration::internal(state.ctx(), request, &action).await {
            Ok(value) => value,
            Err(error) => return fed_err(error),
        };
    let result = match action.as_str() {
        "start" => {
            shitpost_handlers::room_migration::import_start(state.ctx(), &room_id, fence, &body)
                .await
        }
        "restore" => {
            shitpost_handlers::room_migration::import_restore(state.ctx(), &room_id, fence, &body)
                .await
        }
        "finalize" => {
            shitpost_handlers::room_migration::import_finalize(state.ctx(), &room_id, fence, &body)
                .await
        }
        "abort" => {
            shitpost_handlers::room_migration::import_abort(state.ctx(), &room_id, fence, &body)
                .await
        }
        "repair-snapshot" => {
            shitpost_handlers::room_migration::import_repair_snapshot(
                state.ctx(),
                &room_id,
                fence,
                &body,
            )
            .await
        }
        "repair" => {
            shitpost_handlers::room_migration::import_repair(state.ctx(), &room_id, fence, &body)
                .await
        }
        _ => Err(shitpost_core::ApiError::not_found(
            "Unknown room import action",
        )),
    };
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn internal_region_promotion(
    State(state): State<ServiceState>,
    Path((source, action)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(body) => body,
        Err(error) => return fed_err(shitpost_core::ApiError::internal_error(error.to_string())),
    };
    let request = http::Request::from_parts(parts, body);
    let _body =
        match shitpost_handlers::region_failover::internal(state.ctx(), request, &source).await {
            Ok(body) => body,
            Err(error) => return fed_err(error),
        };
    let result = match action.as_str() {
        "prepare" => shitpost_handlers::region_failover::target_prepare(state.ctx(), &source).await,
        "promote" => shitpost_handlers::region_failover::target_promote(state.ctx(), &source).await,
        _ => Err(shitpost_core::ApiError::not_found(
            "Unknown promotion action",
        )),
    };
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn internal_push_rules(
    State(state): State<ServiceState>,
    Path(user_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(body) => body,
        Err(error) => return fed_err(shitpost_core::ApiError::internal_error(error.to_string())),
    };
    let request = http::Request::from_parts(parts, body);
    let Some(session) = (match shitpost_handlers::internal::session(state.ctx(), &request).await {
        Ok(session) => session,
        Err(error) => return fed_err(error),
    }) else {
        return fed_err(shitpost_core::ApiError::unknown_token(false));
    };
    if session.user_id.as_str() != user_id {
        return fed_err(shitpost_core::ApiError::unknown_token(false));
    }
    match shitpost_handlers::push::bulk::local_rule_state(state.ctx(), &user_id).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn internal_push_actions(
    State(state): State<ServiceState>,
    Path(user_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(body) => body,
        Err(error) => return fed_err(shitpost_core::ApiError::internal_error(error.to_string())),
    };
    let request = http::Request::from_parts(parts, body);
    let Some(session) = (match shitpost_handlers::internal::session(state.ctx(), &request).await {
        Ok(session) => session,
        Err(error) => return fed_err(error),
    }) else {
        return fed_err(shitpost_core::ApiError::unknown_token(false));
    };
    if session.user_id.as_str() != user_id {
        return fed_err(shitpost_core::ApiError::unknown_token(false));
    }
    let body: serde_json::Value = if request.body().is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_slice(request.body()) {
            Ok(body) => body,
            Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
        }
    };
    let since = body["since"].as_i64().unwrap_or(0);
    let rows = match shitpost_data::repo::push::get_push_actions_for_user(
        &state.ctx().database,
        &user_id,
        None,
        500,
        false,
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => return fed_err(shitpost_core::ApiError::internal_error(error.to_string())),
    };
    let mut actions = Vec::new();
    for row in rows {
        if row.stream_ordering <= since {
            continue;
        }
        let Some(stored) =
            (match shitpost_data::repo::events::get_event(&state.ctx().database, &row.event_id)
                .await
            {
                Ok(stored) => stored,
                Err(error) => {
                    return fed_err(shitpost_core::ApiError::internal_error(error.to_string()));
                }
            })
        else {
            continue;
        };
        let event = match shitpost_handlers::message::wire_stored(&stored, &Default::default()) {
            Ok(event) => event,
            Err(error) => {
                return fed_err(shitpost_core::ApiError::internal_error(error.to_string()));
            }
        };
        actions.push(serde_json::json!({"action": row, "event": event}));
    }
    Json(serde_json::json!({"actions": actions})).into_response()
}

// END HAND helpers2

async fn run() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_DIRECTORY_BIND", "127.0.0.1:18003")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    // BEGIN HAND startup
    tokio::spawn(shitpost_handlers::cluster_gc::spawn(state.shared()));
    tokio::spawn(shitpost_handlers::federation_outbox::spawn(state.shared()));
    tokio::spawn(shitpost_handlers::delayed_events::spawn(state.shared()));
    tokio::spawn(shitpost_handlers::region_failover::run(state.shared()));
    tokio::spawn(shitpost_handlers::auth::reaper::spawn(
        state.ctx().database.clone(),
        state.ctx().cluster.clone(),
    ));
    OperationServer::new(SERVICE).serve(state, router()).await
}

fn router() -> Router<ServiceState> {
    let router: Router<ServiceState> = routes()
        .route(
            "/_matrix/client/v1/delayed_events/{delayId}",
            get(delayed_get),
        )
        .route(
            "/_matrix/client/v1/delayed_events/{delayId}/{action}",
            post(delayed_update),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delayId}",
            get(delayed_get),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delayId}/{action}",
            post(delayed_update),
        )
        .route("/ready", get(health))
        .route("/metrics", get(metrics))
        .route(
            "/_internal/search/room/{room_id}",
            post(internal_search_room),
        )
        .route(
            "/_internal/room-import/{room_id}/{action}",
            post(internal_room_import),
        )
        .route(
            "/_internal/promotion/{source}/{action}",
            post(internal_region_promotion),
        )
        .route("/_internal/push_rules/{user_id}", post(internal_push_rules))
        .route(
            "/_internal/push_actions/{user_id}",
            post(internal_push_actions),
        )
        .route(
            "/_matrix/federation/v1/make_join/{room_id}/{user_id}",
            get(federation_make_join),
        )
        .route(
            "/_matrix/federation/v1/make_knock/{room_id}/{user_id}",
            get(federation_make_knock),
        )
        .route(
            "/_matrix/federation/v1/make_leave/{room_id}/{user_id}",
            get(federation_make_leave),
        )
        .route(
            "/_matrix/federation/v2/send_join/{room_id}/{event_id}",
            put(federation_send_join),
        )
        .route(
            "/_matrix/federation/v1/send_join/{room_id}/{event_id}",
            put(federation_send_join),
        )
        .route(
            "/_matrix/federation/v1/send_knock/{room_id}/{event_id}",
            put(federation_send_knock),
        )
        .route(
            "/_matrix/federation/v2/send_leave/{room_id}/{event_id}",
            put(federation_send_leave),
        )
        .route(
            "/_matrix/federation/v1/send_leave/{room_id}/{event_id}",
            put(federation_send_leave),
        )
        .route(
            "/_matrix/federation/v2/invite/{room_id}/{event_id}",
            put(federation_invite),
        )
        .route(
            "/_matrix/federation/v1/invite/{room_id}/{event_id}",
            put(federation_invite),
        )
        .route("/_matrix/federation/v1/send/{txn_id}", put(federation_send))
        .route(
            "/_matrix/federation/v1/state/{room_id}",
            get(federation_state),
        )
        .route(
            "/_matrix/federation/v1/state_ids/{room_id}",
            get(federation_state_ids),
        )
        .route(
            "/_matrix/federation/v1/event/{event_id}",
            get(federation_event),
        )
        .route(
            "/_matrix/federation/v1/event_auth/{room_id}/{event_id}",
            get(federation_event_auth),
        )
        .route(
            "/_matrix/federation/v1/backfill/{room_id}",
            get(federation_backfill),
        )
        .route(
            "/_matrix/federation/v1/get_missing_events/{room_id}",
            post(federation_missing),
        )
        .route(
            "/_matrix/federation/v1/timestamp_to_event/{room_id}",
            get(federation_timestamp),
        )
        .route(
            "/_matrix/federation/v1/query/directory",
            get(federation_directory),
        )
        .route(
            "/_matrix/federation/v1/query/profile",
            get(federation_profile),
        )
        .route(
            "/_matrix/federation/v1/query/keys",
            post(federation_query_keys),
        )
        .route(
            "/_matrix/federation/v1/user/keys/query",
            post(federation_query_keys),
        )
        .route(
            "/_matrix/federation/v1/user/keys/claim",
            post(federation_claim_keys),
        )
        .route(
            "/_matrix/federation/v1/user/keys/{user}",
            get(federation_user_keys),
        )
        .route(
            "/_matrix/federation/v1/user/devices/{user}",
            get(federation_user_devices),
        )
        .route(
            "/_matrix/federation/v1/media/download/{media_id}",
            get(federation_media),
        )
        .route(
            "/_matrix/federation/v1/media/thumbnail/{media_id}",
            get(federation_media),
        )
        .route(
            "/_matrix/federation/v1/publicRooms",
            get(federation_public_rooms).post(federation_public_rooms_post),
        )
        .route(
            "/_matrix/federation/v1/hierarchy/{room_id}",
            get(federation_hierarchy),
        )
        .route(
            "/_matrix/federation/v1/openid/userinfo",
            get(federation_openid),
        )
        .route(
            "/_matrix/federation/v1/exchange_third_party_invite/{room_id}",
            put(federation_exchange_third_party_invite),
        )
        .route("/_matrix/federation/v1/3pid/onbind", put(federation_onbind))
        .route("/_matrix/policy/v1/sign", post(federation_policy_sign))
        .route(
            "/_internal/users/{user_id}/snapshot",
            post(internal_user_snapshot),
        )
        .route(
            "/_internal/users/{user_id}/queue",
            get(internal_user_queue).post(internal_user_ack),
        )
        .route(
            "/_internal/users/{user_id}/queue/ack",
            post(internal_user_ack),
        )
        .route(
            "/_internal/users/{user_id}/delete",
            post(internal_user_delete),
        )
        .route(
            "/_internal/users/{user_id}/replay",
            post(internal_user_replay),
        )
        .route("/_internal/migration/queue", post(internal_move_queue))
        .route("/_internal/migration/activity", post(internal_activity))
        .method_not_allowed_fallback(method_not_allowed);
    // END HAND startup
    router
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use serde_json::Value;
    use shitpost_data::sea_orm::{ConnectOptions, Database};
    use tower::ServiceExt;

    async fn app() -> Router {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let database = Database::connect(options).await.unwrap();
        let ctx = Ctx::new(Config::default(), database).await.unwrap();
        router().with_state(ServiceState::new(SERVICE, ctx))
    }

    async fn dispatch(app: Router, request: http::Request<Body>) -> (StatusCode, Value) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (status, value)
    }

    async fn get(uri: &str) -> (StatusCode, Value) {
        let request = http::Request::builder()
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        dispatch(app().await, request).await
    }

    async fn post(uri: &str, body: Value) -> (StatusCode, Value) {
        let request = http::Request::builder()
            .method("POST")
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        dispatch(app().await, request).await
    }

    fn assert_missing(status: StatusCode, body: &Value, field: &str) {
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["errcode"], "M_MISSING_PARAM");
        assert_eq!(body["error"], field);
    }

    #[tokio::test]
    async fn backfill_requires_v() {
        let (status, body) = get("/_matrix/federation/v1/backfill/!room:example.org").await;
        assert_missing(status, &body, "v");

        let (status, body) = get("/_matrix/federation/v1/backfill/!room:example.org?limit=5").await;
        assert_missing(status, &body, "v");
    }

    #[tokio::test]
    async fn missing_events_requires_body_fields() {
        let uri = "/_matrix/federation/v1/get_missing_events/!room:example.org";
        let (status, body) = post(uri, serde_json::json!({})).await;
        assert_missing(status, &body, "limit");

        let (status, body) = post(uri, serde_json::json!({"limit": 5})).await;
        assert_missing(status, &body, "min_depth");

        let (status, body) = post(uri, serde_json::json!({"limit": 5, "min_depth": 0})).await;
        assert_missing(status, &body, "state_dag");
    }

    #[tokio::test]
    async fn missing_events_rejects_wrong_types() {
        let uri = "/_matrix/federation/v1/get_missing_events/!room:example.org";
        let (status, body) = post(
            uri,
            serde_json::json!({"limit": "five", "min_depth": 0, "state_dag": false}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["errcode"], "M_INVALID_PARAM");

        let (status, body) = post(
            uri,
            serde_json::json!({"limit": 5, "min_depth": 0, "state_dag": "yes"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["errcode"], "M_INVALID_PARAM");
    }

    #[tokio::test]
    async fn timestamp_requires_ts_and_dir() {
        let uri = "/_matrix/federation/v1/timestamp_to_event/!room:example.org";
        let (status, body) = get(uri).await;
        assert_missing(status, &body, "ts");

        let (status, body) = get(&format!("{uri}?ts=1")).await;
        assert_missing(status, &body, "dir");

        let (status, body) = get(&format!("{uri}?dir=b")).await;
        assert_missing(status, &body, "ts");
    }

    #[tokio::test]
    async fn timestamp_rejects_bad_dir() {
        let (status, body) =
            get("/_matrix/federation/v1/timestamp_to_event/!room:example.org?ts=1&dir=sideways")
                .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["errcode"], "M_INVALID_PARAM");
        assert_eq!(body["error"], "dir");
    }

    #[tokio::test]
    async fn directory_requires_room_alias() {
        let (status, body) = get("/_matrix/federation/v1/query/directory").await;
        assert_missing(status, &body, "room_alias");
    }

    #[tokio::test]
    async fn profile_requires_user_id() {
        let (status, body) = get("/_matrix/federation/v1/query/profile").await;
        assert_missing(status, &body, "user_id");
    }
}
