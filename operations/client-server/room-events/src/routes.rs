//! Routes generated from Matrix OpenAPI service `room-events`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_matrix/client/v1/rooms/{roomId}/relations/{eventId}", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_relations_event_id::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_relations_event_id_rel_type::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}/{eventType}", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_relations_event_id_rel_type_event_type::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/threads", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_threads::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/timestamp_to_event", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_timestamp_to_event::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/context/{eventId}", routing::get(endpoints::v3::get_matrix_client_rooms_room_id_context_event_id::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/initialSync", routing::get(endpoints::v3::get_matrix_client_rooms_room_id_initial_sync::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/messages", routing::get(endpoints::v3::get_matrix_client_rooms_room_id_messages::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/redact/{eventId}/{txnId}", routing::put(endpoints::v3::put_matrix_client_rooms_room_id_redact_event_id_txn_id::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}", routing::put(endpoints::v3::put_matrix_client_rooms_room_id_send_event_type_txn_id::handle))
        .route("/_matrix/client/v3/user/{userId}/rooms/{roomId}/tags", routing::get(endpoints::v3::get_matrix_client_user_user_id_rooms_room_id_tags::handle))
        .route("/_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag}", routing::put(endpoints::v3::put_matrix_client_user_user_id_rooms_room_id_tags_tag::handle).delete(endpoints::v3::delete_matrix_client_user_user_id_rooms_room_id_tags_tag::handle))
}
