//! Generated from Matrix OpenAPI endpoint `GET /.well-known/matrix/client`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "GET";
const ROUTE_PATH: &str = "/.well-known/matrix/client";
const AUTH_REQUIRED: bool = false;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["wellknown"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["getWellknown"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/matrix/client"];

/// Matrix API Playground:
/// [getWellknown](https://playground.matrix.org/#get-/.well-known/matrix/client)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_get_wellknown(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [getWellknown](https://playground.matrix.org/#get-/.well-known/matrix/client)
#[allow(clippy::unused_async)]
async fn handle_get_wellknown(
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
