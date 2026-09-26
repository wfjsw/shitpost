//! Routes generated from Matrix OpenAPI service `keys`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v3/keys/changes",
            routing::get(endpoints::v3::get_matrix_client_keys_changes::handle),
        )
        .route(
            "/_matrix/client/v3/keys/claim",
            routing::post(endpoints::v3::post_matrix_client_keys_claim::handle),
        )
        .route(
            "/_matrix/client/v3/keys/device_signing/upload",
            routing::post(endpoints::v3::post_matrix_client_keys_device_signing_upload::handle),
        )
        .route(
            "/_matrix/client/v3/keys/query",
            routing::post(endpoints::v3::post_matrix_client_keys_query::handle),
        )
        .route(
            "/_matrix/client/v3/keys/signatures/upload",
            routing::post(endpoints::v3::post_matrix_client_keys_signatures_upload::handle),
        )
        .route(
            "/_matrix/client/v3/keys/upload",
            routing::post(endpoints::v3::post_matrix_client_keys_upload::handle),
        )
        .route(
            "/_matrix/client/v3/room_keys/keys",
            routing::get(endpoints::v3::get_matrix_client_room_keys_keys::handle)
                .put(endpoints::v3::put_matrix_client_room_keys_keys::handle)
                .delete(endpoints::v3::delete_matrix_client_room_keys_keys::handle),
        )
        .route(
            "/_matrix/client/v3/room_keys/keys/{roomId}",
            routing::get(endpoints::v3::get_matrix_client_room_keys_keys_room_id::handle)
                .put(endpoints::v3::put_matrix_client_room_keys_keys_room_id::handle)
                .delete(endpoints::v3::delete_matrix_client_room_keys_keys_room_id::handle),
        )
        .route(
            "/_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}",
            routing::get(
                endpoints::v3::get_matrix_client_room_keys_keys_room_id_session_id::handle,
            )
            .put(endpoints::v3::put_matrix_client_room_keys_keys_room_id_session_id::handle)
            .delete(endpoints::v3::delete_matrix_client_room_keys_keys_room_id_session_id::handle),
        )
        .route(
            "/_matrix/client/v3/room_keys/version",
            routing::get(endpoints::v3::get_matrix_client_room_keys_version::handle)
                .post(endpoints::v3::post_matrix_client_room_keys_version::handle),
        )
        .route(
            "/_matrix/client/v3/room_keys/version/{version}",
            routing::get(endpoints::v3::get_matrix_client_room_keys_version_version::handle)
                .put(endpoints::v3::put_matrix_client_room_keys_version_version::handle)
                .delete(endpoints::v3::delete_matrix_client_room_keys_version_version::handle),
        )
}
