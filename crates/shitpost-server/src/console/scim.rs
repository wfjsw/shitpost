//! SCIM 2.0 routes, merged next to the admin and SSO callbacks.
//!
//! One wildcard forwards `/scim/v2…` to the provisioning handler; the bearer
//! token is checked there. Not part of the Matrix catalog, so the generator
//! never sees it.

use crate::ServiceState;
use axum::{
    Router,
    extract::{Request, State},
    response::Response,
    routing::any,
};
use shitpost_core::ApiError;
use shitpost_http::error_response;

const MAX_BODY: usize = 256 * 1024;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/scim/v2", any(scim))
        .route("/scim/v2/{*rest}", any(scim))
}

async fn scim(State(state): State<ServiceState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(body) => body,
        Err(error) => {
            return error_response(ApiError::new(
                http::StatusCode::PAYLOAD_TOO_LARGE,
                shitpost_core::ruma::api::error::ErrorKind::TooLarge,
                format!("cannot read SCIM body: {error}"),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    shitpost_handlers::idp::scim::handle(state.ctx(), request).await
}
