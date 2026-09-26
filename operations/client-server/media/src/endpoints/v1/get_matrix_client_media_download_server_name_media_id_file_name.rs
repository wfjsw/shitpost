//! Generated from Matrix OpenAPI endpoint `GET /_matrix/client/v1/media/download/{serverName}/{mediaId}/{fileName}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "GET";
const ROUTE_PATH: &str = "/_matrix/client/v1/media/download/{serverName}/{mediaId}/{fileName}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["authed-content-repo"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["getContentOverrideNameAuthed"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/media/download/{serverName}/{mediaId}/{fileName}"];

/// Matrix API Playground:
/// [getContentOverrideNameAuthed](https://playground.matrix.org/#get-/_matrix/client/v1/media/download/-serverName-/-mediaId-/-fileName-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_get_content_override_name_authed(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [getContentOverrideNameAuthed](https://playground.matrix.org/#get-/_matrix/client/v1/media/download/-serverName-/-mediaId-/-fileName-)
#[allow(clippy::unused_async)]
async fn handle_get_content_override_name_authed(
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
