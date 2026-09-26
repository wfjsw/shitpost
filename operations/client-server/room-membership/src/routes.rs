//! Routes generated from Matrix OpenAPI service `room-membership`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v1/mutual_rooms",
            routing::get(endpoints::v1::get_matrix_client_mutual_rooms::handle),
        )
        .route(
            "/_matrix/client/v3/join/{roomIdOrAlias}",
            routing::post(endpoints::v3::post_matrix_client_join_room_id_or_alias::handle),
        )
        .route(
            "/_matrix/client/v3/joined_rooms",
            routing::get(endpoints::v3::get_matrix_client_joined_rooms::handle),
        )
        .route(
            "/_matrix/client/v3/knock/{roomIdOrAlias}",
            routing::post(endpoints::v3::post_matrix_client_knock_room_id_or_alias::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/ban",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_ban::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/forget",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_forget::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/invite",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_invite::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/join",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_join::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/kick",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_kick::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/leave",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_leave::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/unban",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_unban::handle),
        )
}
