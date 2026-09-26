//! Generated from Matrix OpenAPI endpoint `POST /_matrix/media/v3/upload`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "POST";
const ROUTE_PATH: &str = "/_matrix/media/v3/upload";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["content-repo"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["uploadContent"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/media/v3/upload"];

/// Matrix API Playground:
/// [uploadContent](https://playground.matrix.org/#post-/_matrix/media/v3/upload)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_upload_content(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [uploadContent](https://playground.matrix.org/#post-/_matrix/media/v3/upload)
#[allow(clippy::unused_async)]
async fn handle_upload_content(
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
