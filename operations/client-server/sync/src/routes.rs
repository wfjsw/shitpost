//! Routes generated from Matrix OpenAPI service `sync`.
// BEGIN HAND docs
//! plus the hand-written MSC4186 sliding sync endpoints.
// END HAND docs

use axum::{Router, routing};
use shitpost_server::ServiceState;
// BEGIN HAND imports
use axum::{extract::State, response::Response};
// END HAND imports

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_matrix/client/v3/events", routing::get(endpoints::v3::get_matrix_client_events::handle))
        .route("/_matrix/client/v3/events/{eventId}", routing::get(endpoints::v3::get_matrix_client_events_event_id::handle))
        .route("/_matrix/client/v3/initialSync", routing::get(endpoints::v3::get_matrix_client_initial_sync::handle))
        .route("/_matrix/client/v3/notifications", routing::get(endpoints::v3::get_matrix_client_notifications::handle))
        .route("/_matrix/client/v3/presence/{userId}/status", routing::get(endpoints::v3::get_matrix_client_presence_user_id_status::handle).put(endpoints::v3::put_matrix_client_presence_user_id_status::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/read_markers", routing::post(endpoints::v3::post_matrix_client_rooms_room_id_read_markers::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/receipt/{receiptType}/{eventId}", routing::post(endpoints::v3::post_matrix_client_rooms_room_id_receipt_receipt_type_event_id::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/typing/{userId}", routing::put(endpoints::v3::put_matrix_client_rooms_room_id_typing_user_id::handle))
        .route("/_matrix/client/v3/sendToDevice/{eventType}/{txnId}", routing::put(endpoints::v3::put_matrix_client_send_to_device_event_type_txn_id::handle))
        .route("/_matrix/client/v3/sync", routing::get(endpoints::v3::get_matrix_client_sync::handle))
        .route("/_matrix/client/v3/user/{userId}/filter", routing::post(endpoints::v3::post_matrix_client_user_user_id_filter::handle))
        .route("/_matrix/client/v3/user/{userId}/filter/{filterId}", routing::get(endpoints::v3::get_matrix_client_user_user_id_filter_filter_id::handle))
// BEGIN HAND routes
.route("/_matrix/client/v4/sync", routing::post(post_sync))
.route(
"/_matrix/client/unstable/org.matrix.simplified_msc3575/sync",
routing::post(post_sync),
)
    // END HAND routes
}
// BEGIN HAND helpers
/// Axum adapter for [`shitpost_handlers::sliding_sync::sync`].
async fn post_sync(State(state): State<ServiceState>, request: axum::extract::Request) -> Response {
    let (parts, body) = request.into_parts();
    let limit = state.ctx().config.media.max_upload_size as usize;
    let body = match axum::body::to_bytes(body, limit).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(
                error.to_string(),
            ));
        }
    };
    let request = http::Request::from_parts(parts, body);
    match shitpost_handlers::sliding_sync::sync(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}
// END HAND helpers
