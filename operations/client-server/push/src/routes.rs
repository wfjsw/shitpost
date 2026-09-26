//! Routes generated from Matrix OpenAPI service `push`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v3/pushers",
            routing::get(endpoints::v3::get_matrix_client_pushers::handle),
        )
        .route(
            "/_matrix/client/v3/pushers/set",
            routing::post(endpoints::v3::post_matrix_client_pushers_set::handle),
        )
        .route(
            "/_matrix/client/v3/pushrules/",
            routing::get(endpoints::v3::get_matrix_client_pushrules::handle),
        )
        .route(
            "/_matrix/client/v3/pushrules/global/",
            routing::get(endpoints::v3::get_matrix_client_pushrules_global::handle),
        )
        .route(
            "/_matrix/client/v3/pushrules/global/{kind}/{ruleId}",
            routing::get(endpoints::v3::get_matrix_client_pushrules_global_kind_rule_id::handle)
                .put(endpoints::v3::put_matrix_client_pushrules_global_kind_rule_id::handle)
                .delete(endpoints::v3::delete_matrix_client_pushrules_global_kind_rule_id::handle),
        )
        .route(
            "/_matrix/client/v3/pushrules/global/{kind}/{ruleId}/actions",
            routing::get(
                endpoints::v3::get_matrix_client_pushrules_global_kind_rule_id_actions::handle,
            )
            .put(endpoints::v3::put_matrix_client_pushrules_global_kind_rule_id_actions::handle),
        )
        .route(
            "/_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled",
            routing::get(
                endpoints::v3::get_matrix_client_pushrules_global_kind_rule_id_enabled::handle,
            )
            .put(endpoints::v3::put_matrix_client_pushrules_global_kind_rule_id_enabled::handle),
        )
}
