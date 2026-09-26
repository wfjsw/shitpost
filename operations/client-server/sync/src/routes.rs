//! Routes generated from Matrix OpenAPI service `sync`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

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
}
