//! Routes generated from Matrix OpenAPI service `keys`.

use axum::{Router, routing};
use shitpost_server::ServiceState;
// BEGIN HAND imports
use axum::extract::{Request, State};
use axum::response::Response;
// END HAND imports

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
        // BEGIN HAND routes
        .route(
            DEHYDRATED,
            routing::put(put_dehydrated_device)
                .get(get_dehydrated_device)
                .delete(delete_dehydrated_device),
        )
        .route(
            DEHYDRATED_UNSTABLE,
            routing::put(put_dehydrated_device)
                .get(get_dehydrated_device)
                .delete(delete_dehydrated_device),
        )
        .route(
            DEHYDRATED_EVENTS,
            routing::get(get_dehydrated_events).post(get_dehydrated_events),
        )
        .route(
            DEHYDRATED_EVENTS_UNSTABLE,
            routing::get(get_dehydrated_events).post(get_dehydrated_events),
        )
    // END HAND routes
}
// BEGIN HAND helpers
// MSC3814 dehydrated devices. The endpoints are hand-written (not in the
// generated OpenAPI service) and called straight through this adapter.
const DEHYDRATED: &str = "/_matrix/client/v3/dehydrated_device";
const DEHYDRATED_UNSTABLE: &str =
    "/_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device";
const DEHYDRATED_EVENTS: &str = "/_matrix/client/v3/dehydrated_device/{deviceId}/events";
const DEHYDRATED_EVENTS_UNSTABLE: &str =
    "/_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device/{deviceId}/events";

async fn into_handler_request(request: Request) -> axum::http::Request<axum::body::Bytes> {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    axum::http::Request::from_parts(parts, body)
}

async fn put_dehydrated_device(State(state): State<ServiceState>, request: Request) -> Response {
    let request = into_handler_request(request).await;
    match shitpost_handlers::dehydrated_devices::put_dehydrated_device(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn get_dehydrated_device(State(state): State<ServiceState>, request: Request) -> Response {
    let request = into_handler_request(request).await;
    match shitpost_handlers::dehydrated_devices::get_dehydrated_device(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn delete_dehydrated_device(State(state): State<ServiceState>, request: Request) -> Response {
    let request = into_handler_request(request).await;
    match shitpost_handlers::dehydrated_devices::delete_dehydrated_device(state.ctx(), request)
        .await
    {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn get_dehydrated_events(State(state): State<ServiceState>, request: Request) -> Response {
    let request = into_handler_request(request).await;
    match shitpost_handlers::dehydrated_devices::get_events(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}
// END HAND helpers
