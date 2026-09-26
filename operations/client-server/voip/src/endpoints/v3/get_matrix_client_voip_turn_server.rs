//! Generated from Matrix OpenAPI endpoint `GET /_matrix/client/v3/voip/turnServer`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "GET";
const ROUTE_PATH: &str = "/_matrix/client/v3/voip/turnServer";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["voip"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["getTurnServer"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/voip/turnServer"];

/// Matrix API Playground:
/// [getTurnServer](https://playground.matrix.org/#get-/_matrix/client/v3/voip/turnServer)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_get_turn_server(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [getTurnServer](https://playground.matrix.org/#get-/_matrix/client/v3/voip/turnServer)
#[allow(clippy::unused_async)]
async fn handle_get_turn_server(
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
