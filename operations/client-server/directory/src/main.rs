//! Generated from Matrix OpenAPI service `directory`.

use axum::{
    Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::{get, post},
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

async fn run() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_DIRECTORY_BIND", "127.0.0.1:18003")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    tokio::spawn(shitpost_handlers::cluster_gc::spawn(state.shared()));
    tokio::spawn(shitpost_handlers::auth::reaper::spawn(
        state.ctx().database.clone(),
        state.ctx().cluster.clone(),
    ));
    let router: Router<ServiceState> = routes()
        .route(
            "/_internal/search/room/{room_id}",
            post(internal_search_room),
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
