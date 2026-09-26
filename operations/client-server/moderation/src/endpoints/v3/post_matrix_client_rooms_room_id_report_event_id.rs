//! Generated from Matrix OpenAPI endpoint `POST /_matrix/client/v3/rooms/{roomId}/report/{eventId}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "POST";
const ROUTE_PATH: &str = "/_matrix/client/v3/rooms/{roomId}/report/{eventId}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["report_content"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["reportEvent"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/rooms/{roomId}/report/{eventId}"];

/// Matrix API Playground:
/// [reportEvent](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/report/-eventId-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_report_event(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [reportEvent](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/report/-eventId-)
#[allow(clippy::unused_async)]
async fn handle_report_event(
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
