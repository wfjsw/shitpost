//! Routes generated from Matrix OpenAPI service `third-party`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v3/thirdparty/location",
            routing::get(endpoints::v3::get_matrix_client_thirdparty_location::handle),
        )
        .route(
            "/_matrix/client/v3/thirdparty/location/{protocol}",
            routing::get(endpoints::v3::get_matrix_client_thirdparty_location_protocol::handle),
        )
        .route(
            "/_matrix/client/v3/thirdparty/protocol/{protocol}",
            routing::get(endpoints::v3::get_matrix_client_thirdparty_protocol_protocol::handle),
        )
        .route(
            "/_matrix/client/v3/thirdparty/protocols",
            routing::get(endpoints::v3::get_matrix_client_thirdparty_protocols::handle),
        )
        .route(
            "/_matrix/client/v3/thirdparty/user",
            routing::get(endpoints::v3::get_matrix_client_thirdparty_user::handle),
        )
        .route(
            "/_matrix/client/v3/thirdparty/user/{protocol}",
            routing::get(endpoints::v3::get_matrix_client_thirdparty_user_protocol::handle),
        )
}
