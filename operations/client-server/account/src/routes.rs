//! Routes generated from Matrix OpenAPI service `account`.

use axum::{Router, routing};
use shitpost_server::ServiceState;
// BEGIN HAND imports
use axum::extract::{Request, State};
use axum::response::Response;
// END HAND imports

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_matrix/client/v3/account/3pid", routing::get(endpoints::v3::get_matrix_client_account_3pid::handle).post(endpoints::v3::post_matrix_client_account_3pid::handle))
        .route("/_matrix/client/v3/account/3pid/add", routing::post(endpoints::v3::post_matrix_client_account_3pid_add::handle))
        .route("/_matrix/client/v3/account/3pid/bind", routing::post(endpoints::v3::post_matrix_client_account_3pid_bind::handle))
        .route("/_matrix/client/v3/account/3pid/delete", routing::post(endpoints::v3::post_matrix_client_account_3pid_delete::handle))
        .route("/_matrix/client/v3/account/3pid/email/requestToken", routing::post(endpoints::v3::post_matrix_client_account_3pid_email_request_token::handle))
        .route("/_matrix/client/v3/account/3pid/msisdn/requestToken", routing::post(endpoints::v3::post_matrix_client_account_3pid_msisdn_request_token::handle))
        .route("/_matrix/client/v3/account/3pid/unbind", routing::post(endpoints::v3::post_matrix_client_account_3pid_unbind::handle))
        .route("/_matrix/client/v3/account/deactivate", routing::post(endpoints::v3::post_matrix_client_account_deactivate::handle))
        .route("/_matrix/client/v3/account/password", routing::post(endpoints::v3::post_matrix_client_account_password::handle))
        .route("/_matrix/client/v3/account/password/email/requestToken", routing::post(endpoints::v3::post_matrix_client_account_password_email_request_token::handle))
        .route("/_matrix/client/v3/account/password/msisdn/requestToken", routing::post(endpoints::v3::post_matrix_client_account_password_msisdn_request_token::handle))
        .route("/_matrix/client/v3/account/whoami", routing::get(endpoints::v3::get_matrix_client_account_whoami::handle))
        .route("/_matrix/client/v3/delete_devices", routing::post(endpoints::v3::post_matrix_client_delete_devices::handle))
        .route("/_matrix/client/v3/devices", routing::get(endpoints::v3::get_matrix_client_devices::handle))
        .route("/_matrix/client/v3/devices/{deviceId}", routing::get(endpoints::v3::get_matrix_client_devices_device_id::handle).put(endpoints::v3::put_matrix_client_devices_device_id::handle).delete(endpoints::v3::delete_matrix_client_devices_device_id::handle))
        .route("/_matrix/client/v3/user/{userId}/account_data/{type}", routing::get(endpoints::v3::get_matrix_client_user_user_id_account_data_type::handle).put(endpoints::v3::put_matrix_client_user_user_id_account_data_type::handle))
        .route("/_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}", routing::get(endpoints::v3::get_matrix_client_user_user_id_rooms_room_id_account_data_type::handle).put(endpoints::v3::put_matrix_client_user_user_id_rooms_room_id_account_data_type::handle))
// BEGIN HAND routes
.route("/_matrix/client/v3/account/3pid/email/submitToken", routing::post(submit_token))
.route("/_matrix/client/v3/account/3pid/msisdn/submitToken", routing::post(submit_token))
.route("/_matrix/client/v3/account/password/email/submitToken", routing::post(submit_token))
.route("/_matrix/client/v3/account/password/msisdn/submitToken", routing::post(submit_token))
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
// END HAND helpers
