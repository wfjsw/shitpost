//! Generated from Matrix OpenAPI service `directory`.

use axum::{
    Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use http::StatusCode;
use shitpost_client_server_directory::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};

fn main() -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()?
        .block_on(run())
}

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
    let origin = shitpost_handlers::federation::authenticate(state.ctx(), &auth_request)
        .await
        .map_err(|error| Box::new(shitpost_http::error_response(error)))?;
    Ok((parts, body, origin))
}

fn fed_err(error: shitpost_core::ApiError) -> Response {
    shitpost_http::error_response(error)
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
    Path((_room_id, event_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match shitpost_handlers::federation::event_auth(state.ctx(), &event_id, &origin).await {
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
    let (_, _, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let from = query.get("from").map(String::as_str).unwrap_or("");
    let limit = query
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    match shitpost_handlers::federation::backfill(state.ctx(), &room_id, from, limit, &origin).await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_missing(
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
    let limit = value["limit"].as_u64().unwrap_or(10) as u32;
    match shitpost_handlers::federation::get_missing_events(
        state.ctx(),
        &room_id,
        &earliest,
        &latest,
        limit,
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
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    let ts = query.get("ts").and_then(|v| v.parse().ok()).unwrap_or(0);
    let dir = query.get("dir").map(String::as_str).unwrap_or("b");
    match shitpost_handlers::federation::timestamp_to_event(state.ctx(), &room_id, ts, dir).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_directory(
    State(state): State<ServiceState>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    let alias = query.get("room_alias").map(String::as_str).unwrap_or("");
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
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    let user = query.get("user_id").map(String::as_str).unwrap_or("");
    match shitpost_handlers::federation::query_profile(state.ctx(), user).await {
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
    let users = value["device_keys"]
        .as_object()
        .map(|users| users.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_else(|| {
            value["user_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        });
    match shitpost_handlers::federation::query_keys(state.ctx(), &users).await {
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
    Path((_origin, media_id)): Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    let thumbnail = query.contains_key("width") || query.contains_key("height");
    match shitpost_handlers::federation::media(state.ctx(), &media_id, thumbnail).await {
        Ok((kind, bytes)) => ([(axum::http::header::CONTENT_TYPE, kind)], bytes).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_make_join(
    State(state): State<ServiceState>,
    Path((room_id, user_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    match shitpost_handlers::federation::make_join(state.ctx(), &room_id, &user_id).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_make_knock(
    State(state): State<ServiceState>,
    Path((room_id, user_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    if let Err(response) = federation_request(&state, request).await {
        return *response;
    }
    match shitpost_handlers::federation::make_knock(state.ctx(), &room_id, &user_id).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_send_join(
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
    match shitpost_handlers::federation::send_join(state.ctx(), &room_id, &event_id, value).await {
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
    let (_, body, _) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation::send_leave(state.ctx(), &room_id, &event_id, value).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn federation_invite(
    State(state): State<ServiceState>,
    Path((room_id, event_id)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let (_, body, origin) = match federation_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return fed_err(shitpost_core::ApiError::bad_json(error.to_string())),
    };
    match shitpost_handlers::federation::invite(state.ctx(), &room_id, &event_id, value, &origin)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn metrics(State(state): State<ServiceState>) -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        shitpost_handlers::metrics::outbox_metrics(state.ctx()).await,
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
        _ => Err(shitpost_core::ApiError::not_found(
            "Unknown room import action",
        )),
    };
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => fed_err(error),
    }
}

async fn run() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_DIRECTORY_BIND", "127.0.0.1:18003")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    tokio::spawn(shitpost_handlers::cluster_gc::spawn(state.shared()));
    tokio::spawn(shitpost_handlers::federation_outbox::spawn(state.shared()));
    tokio::spawn(shitpost_handlers::auth::reaper::spawn(
        state.ctx().database.clone(),
        state.ctx().cluster.clone(),
    ));
    let router: Router<ServiceState> = routes()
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
            "/_matrix/federation/v1/make_join/{room_id}/{user_id}",
            get(federation_make_join),
        )
        .route(
            "/_matrix/federation/v1/make_knock/{room_id}/{user_id}",
            get(federation_make_knock),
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
            "/_matrix/federation/v1/media/download/{origin}/{media_id}",
            get(federation_media),
        )
        .route(
            "/_matrix/federation/v1/media/thumbnail/{origin}/{media_id}",
            get(federation_media),
        )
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
        .route("/_internal/migration/activity", post(internal_activity));
    OperationServer::new(SERVICE).serve(state, router).await
}
