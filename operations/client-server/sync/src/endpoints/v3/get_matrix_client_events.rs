//! Generated from Matrix OpenAPI endpoint `GET /_matrix/client/v3/events`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "GET";
const ROUTE_PATH: &str = "/_matrix/client/v3/events";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["old_sync"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["getEvents"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/events"];

const OPERATION_1_SOURCE_CATEGORIES: &[&str] = &["peeking_events"];
const OPERATION_1_OPERATION_IDS: &[&str] = &["peekEvents"];
const OPERATION_1_SPEC_PATHS: &[&str] = &["/events"];

const TRIAGE_QUERY_PARAMETER: &str = "room_id";

/// Matrix API Playground:
/// [getEvents](https://playground.matrix.org/#get-/_matrix/client/v3/events)
/// [peekEvents](https://playground.matrix.org/#get-/_matrix/client/v3/events-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    if request_query_contains(&request, TRIAGE_QUERY_PARAMETER) {
        handle_peek_events(State(state), Path(path), request).await
    } else {
        handle_get_events(State(state), Path(path), request).await
    }
}

fn request_query_contains(request: &Request, name: &str) -> bool {
    let prefix = format!("{name}=");
    request.uri().query().is_some_and(|query| {
        query
            .split('&')
            .any(|pair| pair == name || pair.starts_with(&prefix))
    })
}

/// Matrix API Playground:
/// [getEvents](https://playground.matrix.org/#get-/_matrix/client/v3/events)
#[allow(clippy::unused_async)]
async fn handle_get_events(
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

/// Matrix API Playground:
/// [peekEvents](https://playground.matrix.org/#get-/_matrix/client/v3/events-)
#[allow(clippy::unused_async)]
async fn handle_peek_events(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    state
        .handle(
            GeneratedEndpoint::new(
                OPERATION_1_SOURCE_CATEGORIES,
                OPERATION_1_OPERATION_IDS,
                METHOD,
                OPERATION_1_SPEC_PATHS,
                ROUTE_PATH,
                AUTH_REQUIRED,
            ),
            path,
            request,
        )
        .await
}
