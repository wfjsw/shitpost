//! Generated from Matrix OpenAPI endpoint `GET /_matrix/client/v1/register/m.login.registration_token/validity`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "GET";
const ROUTE_PATH: &str = "/_matrix/client/v1/register/m.login.registration_token/validity";
const AUTH_REQUIRED: bool = false;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["registration_tokens"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["registrationTokenValidity"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/register/m.login.registration_token/validity"];

/// Matrix API Playground:
/// [registrationTokenValidity](https://playground.matrix.org/#get-/_matrix/client/v1/register/m.login.registration_token/validity)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_registration_token_validity(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [registrationTokenValidity](https://playground.matrix.org/#get-/_matrix/client/v1/register/m.login.registration_token/validity)
#[allow(clippy::unused_async)]
async fn handle_registration_token_validity(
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
