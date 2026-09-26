//! Generated from Matrix OpenAPI endpoint `PUT /_matrix/media/v3/upload/{serverName}/{mediaId}`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "PUT";
const ROUTE_PATH: &str = "/_matrix/media/v3/upload/{serverName}/{mediaId}";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["content-repo"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["uploadContentToMXC"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/media/v3/upload/{serverName}/{mediaId}"];

/// Matrix API Playground:
/// [uploadContentToMXC](https://playground.matrix.org/#put-/_matrix/media/v3/upload/-serverName-/-mediaId-)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_upload_content_to_mxc(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [uploadContentToMXC](https://playground.matrix.org/#put-/_matrix/media/v3/upload/-serverName-/-mediaId-)
#[allow(clippy::unused_async)]
async fn handle_upload_content_to_mxc(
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
