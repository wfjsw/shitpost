//! Routes generated from Matrix OpenAPI service `voip`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new().route(
        "/_matrix/client/v3/voip/turnServer",
        routing::get(endpoints::v3::get_matrix_client_voip_turn_server::handle),
    )
}
