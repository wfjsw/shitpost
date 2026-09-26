//! Routes generated from Matrix OpenAPI service `rooms`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v1/room_summary/{roomIdOrAlias}",
            routing::get(endpoints::v1::get_matrix_client_room_summary_room_id_or_alias::handle),
        )
        .route(
            "/_matrix/client/v3/createRoom",
            routing::post(endpoints::v3::post_matrix_client_create_room::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/event/{eventId}",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_event_event_id::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/joined_members",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_joined_members::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/members",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_members::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/state",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_state::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}",
            routing::put(
                endpoints::v3::put_matrix_client_rooms_room_id_state_event_type_state_key::handle,
            )
            .get(endpoints::v3::get_matrix_client_rooms_room_id_state_event_type_state_key::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/upgrade",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_upgrade::handle),
        )
}
