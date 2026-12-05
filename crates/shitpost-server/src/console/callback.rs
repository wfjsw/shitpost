//! The SSO callback legs.
//!
//! `/_matrix/client/v3/login/sso/callback/{idpId}` is not in the generated
//! catalog (the spec stop-point is the redirect), so it is mounted here by
//! merging a router into the generated one. The generated `routes()` and the
//! regeneration workflow are untouched: this is an extra route table next to
//! it, not an edit of it.
//!
//! OIDC returns on GET with a query string; SAML returns on a POSTed form
//! carrying a (signed, base64) assertion.

use std::collections::HashMap;

use crate::ServiceState;
use axum::{
    Router,
    extract::{Path, Request, State},
    response::Response,
    routing::get,
};
use shitpost_core::ApiError;
use shitpost_http::error_response;

/// Assertions and their certificate chains are larger than a redirect query;
/// still bounded so an unauthenticated POST cannot exhaust memory.
const MAX_BODY: usize = 512 * 1024;

pub fn routes() -> Router<ServiceState> {
    Router::new().route(
        "/_matrix/client/v3/login/sso/callback/{idpId}",
        get(callback).post(callback),
    )
}

async fn callback(
    State(state): State<ServiceState>,
    Path(_path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(body) => body,
        Err(error) => {
            return error_response(ApiError::internal_error(format!(
                "cannot read callback body: {error}"
            )));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match shitpost_handlers::authentication::sso_callback(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => error_response(error),
    }
}
