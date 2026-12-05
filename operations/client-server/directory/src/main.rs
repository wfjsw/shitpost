//! Generated from Matrix OpenAPI service `directory`.

use axum::{
    Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::post,
};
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
    let router: Router<ServiceState> = routes().route(
        "/_internal/search/room/{room_id}",
        post(internal_search_room),
    );
    OperationServer::new(SERVICE).serve(state, router).await
}
