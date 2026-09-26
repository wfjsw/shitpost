//! Generated from Matrix OpenAPI endpoint `POST /_matrix/client/v3/rooms/{roomId}/invite`.

use std::collections::HashMap;

use axum::{
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    response::Response,
};
use serde_json::Value;
use shitpost_server::{GeneratedEndpoint, ServiceState};

const METHOD: &str = "POST";
const ROUTE_PATH: &str = "/_matrix/client/v3/rooms/{roomId}/invite";
const AUTH_REQUIRED: bool = true;

const OPERATION_0_SOURCE_CATEGORIES: &[&str] = &["inviting"];
const OPERATION_0_OPERATION_IDS: &[&str] = &["inviteUser"];
const OPERATION_0_SPEC_PATHS: &[&str] = &["/rooms/{roomId}/invite"];

const OPERATION_1_SOURCE_CATEGORIES: &[&str] = &["third_party_membership"];
const OPERATION_1_OPERATION_IDS: &[&str] = &["inviteBy3PID"];
const OPERATION_1_SPEC_PATHS: &[&str] = &["/rooms/{roomId}/invite"];

const TRIAGE_BODY_FIELDS: &[&str] = &["user_id"];

/// Matrix API Playground:
/// [inviteUser](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite-)
/// [inviteBy3PID](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite)
#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    mut request: Request,
) -> Response {
    if request_body_contains_fields(&mut request, TRIAGE_BODY_FIELDS).await {
        handle_invite_user(State(state), Path(path), request).await
    } else {
        handle_invite_by3_pid(State(state), Path(path), request).await
    }
}

async fn request_body_contains_fields(request: &mut Request, fields: &[&str]) -> bool {
    let (parts, body) = std::mem::replace(request, Request::new(Body::empty())).into_parts();
    let bytes = match to_bytes(body, 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => {
            *request = Request::from_parts(parts, Body::empty());
            return false;
        }
    };

    let result = serde_json::from_slice::<Value>(&bytes)
        .map(|value| {
            fields
                .iter()
                .all(|field| value.get(field).is_some_and(|field| !field.is_null()))
        })
        .unwrap_or(false);
    *request = Request::from_parts(parts, Body::from(bytes));
    result
}

/// Matrix API Playground:
/// [inviteUser](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite-)
#[allow(clippy::unused_async)]
async fn handle_invite_user(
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

/// Matrix API Playground:
/// [inviteBy3PID](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite)
#[allow(clippy::unused_async)]
async fn handle_invite_by3_pid(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    state
        .handle(
            GeneratedEndpoint::new(
                OPERATION_1_SOURCE_CATEGORIES,
                OPERATION_1_OPERATION_IDS,
                METHOD,
                OPERATION_1_SPEC_PATHS,
                ROUTE_PATH,
                AUTH_REQUIRED,
            ),
            path,
            request,
        )
        .await
}
