//! Generated from Matrix OpenAPI endpoint `PUT /_matrix/client/v3/sendToDevice/{eventType}/{txnId}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "PUT";
const ROUTE_PATH: &str = "/_matrix/client/v3/sendToDevice/{eventType}/{txnId}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["to_device"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["sendToDevice"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/sendToDevice/{eventType}/{txnId}"];

/// Matrix API Playground:
/// [sendToDevice](https://playground.matrix.org/#put-/_matrix/client/v3/sendToDevice/-eventType-/-txnId-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_send_to_device(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [sendToDevice](https://playground.matrix.org/#put-/_matrix/client/v3/sendToDevice/-eventType-/-txnId-)
#[allow(clippy::unused_async)]
async fn handle_send_to_device(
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
