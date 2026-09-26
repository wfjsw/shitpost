//! Generated from Matrix OpenAPI endpoint `DELETE /_matrix/client/v3/room_keys/version/{version}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "DELETE";
const ROUTE_PATH: &str = "/_matrix/client/v3/room_keys/version/{version}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["key_backup"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["deleteRoomKeysVersion"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/room_keys/version/{version}"];

/// Matrix API Playground:
/// [deleteRoomKeysVersion](https://playground.matrix.org/#delete-/_matrix/client/v3/room_keys/version/-version-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_delete_room_keys_version(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [deleteRoomKeysVersion](https://playground.matrix.org/#delete-/_matrix/client/v3/room_keys/version/-version-)
#[allow(clippy::unused_async)]
async fn handle_delete_room_keys_version(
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
