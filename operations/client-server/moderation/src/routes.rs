//! Routes generated from Matrix OpenAPI service `moderation`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/.well-known/matrix/support",
            routing::get(endpoints::unversioned::get_well_known_matrix_support::handle),
        )
        .route(
            "/_matrix/client/v1/admin/lock/{userId}",
            routing::get(endpoints::v1::get_matrix_client_admin_lock_user_id::handle)
                .put(endpoints::v1::put_matrix_client_admin_lock_user_id::handle),
        )
        .route(
            "/_matrix/client/v1/admin/suspend/{userId}",
            routing::get(endpoints::v1::get_matrix_client_admin_suspend_user_id::handle)
                .put(endpoints::v1::put_matrix_client_admin_suspend_user_id::handle),
        )
        .route(
            "/_matrix/client/v3/admin/whois/{userId}",
            routing::get(endpoints::v3::get_matrix_client_admin_whois_user_id::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/report",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_report::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/report/{eventId}",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_report_event_id::handle),
        )
        .route(
            "/_matrix/client/v3/users/{userId}/report",
            routing::post(endpoints::v3::post_matrix_client_users_user_id_report::handle),
        )
}
