//! Generated from Matrix OpenAPI endpoint `GET /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled`.

use std::collections::HashMap;

use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "GET";
const ROUTE_PATH: &str = "/_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["pushrules"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["isPushRuleEnabled"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/pushrules/global/{kind}/{ruleId}/enabled"];

/// Matrix API Playground:
/// [isPushRuleEnabled](https://playground.matrix.org/#get-/_matrix/client/v3/pushrules/global/-kind-/-ruleId-/enabled)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    handle_is_push_rule_enabled(State(state), Path(path), request).await
}

/// Matrix API Playground:
/// [isPushRuleEnabled](https://playground.matrix.org/#get-/_matrix/client/v3/pushrules/global/-kind-/-ruleId-/enabled)
#[allow(clippy::unused_async)]
async fn handle_is_push_rule_enabled(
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
