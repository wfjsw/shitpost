//! Generated from Matrix OpenAPI service `sync`.

use shitpost_client_server_sync::{SERVICE, routes};
use shitpost_core::Config;
use shitpost_server::{Ctx, OperationServer, ServiceState};
// BEGIN HAND imports
use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
// END HAND imports

fn main() -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()?
        .block_on(run())
}
// BEGIN HAND helpers
async fn internal_sync_room(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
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
    let Some(user_id) = query.get("user_id") else {
        return shitpost_http::error_response(shitpost_core::ApiError::invalid_param(
            "missing user_id",
        ));
    };
    match shitpost_handlers::sync::internal_sync_room(
        state.ctx(),
        &request,
        &room_id,
        user_id,
        query.get("since").map(String::as_str),
        query.get("full_state") == Some(&"true".to_owned()),
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_projection(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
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
    let Some(user_id) = query.get("user_id") else {
        return shitpost_http::error_response(shitpost_core::ApiError::invalid_param(
            "missing user_id",
        ));
    };
    let after = query
        .get("after")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    match shitpost_handlers::sync::internal_projection(
        state.ctx(),
        &request,
        &room_id,
        user_id,
        after,
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn seed_projection(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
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
    match shitpost_handlers::sync::internal_seed_projection(state.ctx(), &request, &room_id).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn internal_wakeups(
    State(state): State<ServiceState>,
    Path(room_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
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
    let Some(user_id) = query.get("user_id") else {
        return shitpost_http::error_response(shitpost_core::ApiError::invalid_param(
            "missing user_id",
        ));
    };
    let after = query
        .get("after")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    match shitpost_handlers::sync::internal_wakeups(state.ctx(), &request, &room_id, user_id, after)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => shitpost_http::error_response(error),
    }
}

// END HAND helpers

async fn run() -> anyhow::Result<()> {
    shitpost_http::init_tracing()?;
    let config = Config::from_env("SHITPOST_SYNC_BIND", "127.0.0.1:18013")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
    // BEGIN HAND startup
    let router: Router<ServiceState> = routes()
        .route("/_internal/sync/room/{room_id}", get(internal_sync_room))
        .route("/_internal/wakeups/{room_id}", get(internal_wakeups))
        .route(
            "/_internal/projection/{room_id}",
            get(internal_projection).post(seed_projection),
        );
    // END HAND startup
    OperationServer::new(SERVICE).serve(state, router).await
}
