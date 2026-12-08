//! Routes generated from Matrix OpenAPI service `profile`.
//!
//! The v3 routes are the stable v1.16 profile-field surface; the MSC4133
//! unstable alias serves the same three field operations under its MSC name.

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
            "/_matrix/client/unstable/uk.tcpip.msc4133/profile/{userId}",
            routing::get(endpoints::v3::get_matrix_client_profile_user_id::handle),
        )
        .route(
            "/_matrix/client/v3/profile/{userId}/{keyName}",
            routing::get(endpoints::v3::get_matrix_client_profile_user_id_key_name::handle)
                .put(endpoints::v3::put_matrix_client_profile_user_id_key_name::handle)
                .delete(endpoints::v3::delete_matrix_client_profile_user_id_key_name::handle),
        )
        .route(
            "/_matrix/client/unstable/uk.tcpip.msc4133/profile/{userId}/{keyName}",
            routing::get(endpoints::v3::get_matrix_client_profile_user_id_key_name::handle)
                .put(endpoints::v3::put_matrix_client_profile_user_id_key_name::handle)
                .delete(endpoints::v3::delete_matrix_client_profile_user_id_key_name::handle),
        )
}
