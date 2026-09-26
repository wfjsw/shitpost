//! Generated from Matrix OpenAPI endpoint `DELETE /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "DELETE";
const ROUTE_PATH: &str = "/_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["key_backup"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["deleteRoomKeyBySessionId"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/room_keys/keys/{roomId}/{sessionId}"];

/// Matrix API Playground:
/// [deleteRoomKeyBySessionId](https://playground.matrix.org/#delete-/_matrix/client/v3/room_keys/keys/-roomId-/-sessionId-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_delete_room_key_by_session_id(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [deleteRoomKeyBySessionId](https://playground.matrix.org/#delete-/_matrix/client/v3/room_keys/keys/-roomId-/-sessionId-)
#[allow(clippy::unused_async)]
async fn handle_delete_room_key_by_session_id(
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
