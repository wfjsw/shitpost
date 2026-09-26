//! Generated from Matrix OpenAPI endpoint `POST /_matrix/client/v3/logout/all`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "POST";
const ROUTE_PATH: &str = "/_matrix/client/v3/logout/all";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["logout"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["logout_all"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/logout/all"];

/// Matrix API Playground:
/// [logout_all](https://playground.matrix.org/#post-/_matrix/client/v3/logout/all)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_logout_all(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [logout_all](https://playground.matrix.org/#post-/_matrix/client/v3/logout/all)
#[allow(clippy::unused_async)]
async fn handle_logout_all(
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
