//! Routes generated from Matrix OpenAPI service `appservice`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_matrix/client/v1/appservice/{appserviceId}/ping", routing::post(endpoints::v1::post_matrix_client_appservice_appservice_id_ping::handle))
        .route("/_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}", routing::put(endpoints::v3::put_matrix_client_directory_list_appservice_network_id_room_id::handle))
}
