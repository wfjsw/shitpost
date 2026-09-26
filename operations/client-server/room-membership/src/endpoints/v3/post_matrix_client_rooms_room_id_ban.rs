//! Generated from Matrix OpenAPI endpoint `POST /_matrix/client/v3/rooms/{roomId}/ban`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "POST";
const ROUTE_PATH: &str = "/_matrix/client/v3/rooms/{roomId}/ban";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["banning"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["ban"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/rooms/{roomId}/ban"];

/// Matrix API Playground:
/// [ban](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/ban)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_ban(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [ban](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/ban)
#[allow(clippy::unused_async)]
async fn handle_ban(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    state
        .handle(
            GeneratedEndpoint::new(
                OPERATION_0_SOURCE_CATEGORIES,
                OPERATION_0_OPERATION_IDS,
                METHOD,
                OPERATION_0_SPEC_PATHS,
                ROUTE_PATH,
                AUTH_REQUIRED,
            ),
            path,
            request,
        )
        .await
}
