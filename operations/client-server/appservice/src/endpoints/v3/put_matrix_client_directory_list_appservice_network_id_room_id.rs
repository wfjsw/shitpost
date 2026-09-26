//! Generated from Matrix OpenAPI endpoint `PUT /_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "PUT";
const ROUTE_PATH: &str = "/_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["appservice_room_directory"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["updateAppserviceRoomDirectoryVisibility"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/directory/list/appservice/{networkId}/{roomId}"];

/// Matrix API Playground:
/// [updateAppserviceRoomDirectoryVisibility](https://playground.matrix.org/#put-/_matrix/client/v3/directory/list/appservice/-networkId-/-roomId-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_update_appservice_room_directory_visibility(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [updateAppserviceRoomDirectoryVisibility](https://playground.matrix.org/#put-/_matrix/client/v3/directory/list/appservice/-networkId-/-roomId-)
#[allow(clippy::unused_async)]
async fn handle_update_appservice_room_directory_visibility(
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
