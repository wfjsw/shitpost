//! Generated from Matrix OpenAPI endpoint `POST /_matrix/client/v3/account/password/msisdn/requestToken`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "POST";
const ROUTE_PATH: &str = "/_matrix/client/v3/account/password/msisdn/requestToken";
const AUTH_REQUIRED: bool = false;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["password_management"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["requestTokenToResetPasswordMSISDN"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/account/password/msisdn/requestToken"];

/// Matrix API Playground:
/// [requestTokenToResetPasswordMSISDN](https://playground.matrix.org/#post-/_matrix/client/v3/account/password/msisdn/requestToken)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_request_token_to_reset_password_msisdn(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [requestTokenToResetPasswordMSISDN](https://playground.matrix.org/#post-/_matrix/client/v3/account/password/msisdn/requestToken)
#[allow(clippy::unused_async)]
async fn handle_request_token_to_reset_password_msisdn(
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
