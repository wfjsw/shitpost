//! Routes generated from Matrix OpenAPI service `authentication`.

use axum::{Router, routing};
use shitpost_server::ServiceState;
// BEGIN HAND imports
use axum::extract::{Request, State};
use axum::response::Response;
// END HAND imports

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_matrix/client/v1/auth_metadata", routing::get(endpoints::v1::get_matrix_client_auth_metadata::handle))
        .route("/_matrix/client/v1/login/get_token", routing::post(endpoints::v1::post_matrix_client_login_get_token::handle))
        .route("/_matrix/client/v1/register/m.login.registration_token/validity", routing::get(endpoints::v1::get_matrix_client_register_m_login_registration_token_validity::handle))
        .route("/_matrix/client/v3/login", routing::get(endpoints::v3::get_matrix_client_login::handle).post(endpoints::v3::post_matrix_client_login::handle))
        .route("/_matrix/client/v3/login/sso/redirect", routing::get(endpoints::v3::get_matrix_client_login_sso_redirect::handle))
        .route("/_matrix/client/v3/login/sso/redirect/{idpId}", routing::get(endpoints::v3::get_matrix_client_login_sso_redirect_idp_id::handle))
        .route("/_matrix/client/v3/logout", routing::post(endpoints::v3::post_matrix_client_logout::handle))
        .route("/_matrix/client/v3/logout/all", routing::post(endpoints::v3::post_matrix_client_logout_all::handle))
        .route("/_matrix/client/v3/refresh", routing::post(endpoints::v3::post_matrix_client_refresh::handle))
        .route("/_matrix/client/v3/register", routing::post(endpoints::v3::post_matrix_client_register::handle))
        .route("/_matrix/client/v3/register/available", routing::get(endpoints::v3::get_matrix_client_register_available::handle))
        .route("/_matrix/client/v3/register/email/requestToken", routing::post(endpoints::v3::post_matrix_client_register_email_request_token::handle))
        .route("/_matrix/client/v3/register/msisdn/requestToken", routing::post(endpoints::v3::post_matrix_client_register_msisdn_request_token::handle))
        .route("/_matrix/client/v3/user/{userId}/openid/request_token", routing::post(endpoints::v3::post_matrix_client_user_user_id_openid_request_token::handle))
// BEGIN HAND routes
.route("/_matrix/client/v3/register/email/submitToken", routing::post(submit_token))
.route("/_matrix/client/v3/register/msisdn/submitToken", routing::post(submit_token))
.route("/_matrix/client/v1/auth/{stagetype}/fallback/web", routing::get(fallback_web).post(fallback_web))
.route("/_matrix/client/v3/auth/{stagetype}/fallback/web", routing::get(fallback_web).post(fallback_web))
    // END HAND routes
}
// BEGIN HAND helpers
/// `submitToken` is not modelled by ruma; it goes straight to the handler
/// rather than through dispatch's operation-id table.
async fn submit_token(State(state): State<ServiceState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1 << 20).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(format!(
                "cannot read request body: {error}"
            )));
        }
    };
    let request = axum::http::Request::from_parts(parts, body);
    match shitpost_handlers::threepid::submit_token(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

/// `auth/{stagetype}/fallback/web` is likewise outside ruma's catalogue.
async fn fallback_web(State(state): State<ServiceState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, 1 << 20).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(format!(
                "cannot read request body: {error}"
            )));
        }
    };
    let request = axum::http::Request::from_parts(parts, body);
    match shitpost_handlers::auth::fallback::handle(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}
// END HAND helpers
