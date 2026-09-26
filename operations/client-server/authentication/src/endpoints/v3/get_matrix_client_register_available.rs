//! Generated from Matrix OpenAPI endpoint `GET /_matrix/client/v3/register/available`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "GET";
const ROUTE_PATH: &str = "/_matrix/client/v3/register/available";
const AUTH_REQUIRED: bool = false;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["registration"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["checkUsernameAvailability"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/register/available"];

/// Matrix API Playground:
/// [checkUsernameAvailability](https://playground.matrix.org/#get-/_matrix/client/v3/register/available)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_check_username_availability(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [checkUsernameAvailability](https://playground.matrix.org/#get-/_matrix/client/v3/register/available)
#[allow(clippy::unused_async)]
async fn handle_check_username_availability(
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
