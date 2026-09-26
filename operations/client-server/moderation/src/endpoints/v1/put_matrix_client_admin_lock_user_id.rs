//! Generated from Matrix OpenAPI endpoint `PUT /_matrix/client/v1/admin/lock/{userId}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "PUT";
const ROUTE_PATH: &str = "/_matrix/client/v1/admin/lock/{userId}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["admin"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["setAdminLockUser"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/v1/admin/lock/{userId}"];

/// Matrix API Playground:
/// [setAdminLockUser](https://playground.matrix.org/#put-/_matrix/client/v1/admin/lock/-userId-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_set_admin_lock_user(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [setAdminLockUser](https://playground.matrix.org/#put-/_matrix/client/v1/admin/lock/-userId-)
#[allow(clippy::unused_async)]
async fn handle_set_admin_lock_user(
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
