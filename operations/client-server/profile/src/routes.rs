//! Routes generated from Matrix OpenAPI service `profile`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v3/profile/{userId}",
            routing::get(endpoints::v3::get_matrix_client_profile_user_id::handle),
        )
        .route(
            "/_matrix/client/v3/profile/{userId}/{keyName}",
            routing::get(endpoints::v3::get_matrix_client_profile_user_id_key_name::handle)
                .put(endpoints::v3::put_matrix_client_profile_user_id_key_name::handle)
                .delete(endpoints::v3::delete_matrix_client_profile_user_id_key_name::handle),
        )
}
