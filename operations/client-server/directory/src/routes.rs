//! Routes generated from Matrix OpenAPI service `directory`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v1/rooms/{roomId}/hierarchy",
            routing::get(endpoints::v1::get_matrix_client_rooms_room_id_hierarchy::handle),
        )
        .route(
            "/_matrix/client/v3/directory/list/room/{roomId}",
            routing::get(endpoints::v3::get_matrix_client_directory_list_room_room_id::handle)
                .put(endpoints::v3::put_matrix_client_directory_list_room_room_id::handle),
        )
        .route(
            "/_matrix/client/v3/directory/room/{roomAlias}",
            routing::get(endpoints::v3::get_matrix_client_directory_room_room_alias::handle)
                .put(endpoints::v3::put_matrix_client_directory_room_room_alias::handle)
                .delete(endpoints::v3::delete_matrix_client_directory_room_room_alias::handle),
        )
        .route(
            "/_matrix/client/v3/publicRooms",
            routing::get(endpoints::v3::get_matrix_client_public_rooms::handle)
                .post(endpoints::v3::post_matrix_client_public_rooms::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/aliases",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_aliases::handle),
        )
        .route(
            "/_matrix/client/v3/search",
            routing::post(endpoints::v3::post_matrix_client_search::handle),
        )
        .route(
            "/_matrix/client/v3/user_directory/search",
            routing::post(endpoints::v3::post_matrix_client_user_directory_search::handle),
        )
}
