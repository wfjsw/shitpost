//! Routes generated from Matrix OpenAPI service `discovery`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/.well-known/matrix/client",
            routing::get(endpoints::unversioned::get_well_known_matrix_client::handle),
        )
        .route(
            "/.well-known/matrix/policy_server",
            routing::get(endpoints::unversioned::get_well_known_matrix_policy_server::handle),
        )
        .route(
            "/_matrix/client/v3/capabilities",
            routing::get(endpoints::v3::get_matrix_client_capabilities::handle),
        )
        .route(
            "/_matrix/client/versions",
            routing::get(endpoints::unversioned::get_matrix_client_versions::handle),
        )
}
