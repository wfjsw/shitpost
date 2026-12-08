//! Routes generated from Matrix OpenAPI service `rooms`.

use axum::{Router, routing};
use shitpost_server::ServiceState;
// BEGIN HAND imports
use axum::extract::{Path, Request, State};
use axum::response::Response;
// END HAND imports

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v1/room_summary/{roomIdOrAlias}",
            routing::get(endpoints::v1::get_matrix_client_room_summary_room_id_or_alias::handle),
        )
        .route(
            "/_matrix/client/v3/createRoom",
            routing::post(endpoints::v3::post_matrix_client_create_room::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/event/{eventId}",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_event_event_id::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/joined_members",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_joined_members::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/members",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_members::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/state",
            routing::get(endpoints::v3::get_matrix_client_rooms_room_id_state::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}",
            routing::put(
                endpoints::v3::put_matrix_client_rooms_room_id_state_event_type_state_key::handle,
            )
            .get(endpoints::v3::get_matrix_client_rooms_room_id_state_event_type_state_key::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/upgrade",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_upgrade::handle),
        )
        // BEGIN HAND routes
        .route(
            "/_matrix/client/v3/rooms/{roomId}/state/{eventType}",
            routing::put(put_state_no_key).get(get_state_no_key),
        )
        .route(
            "/_matrix/client/v1/rooms/{roomId}/batch_send",
            routing::post(post_batch_send).put(post_batch_send),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc2716/rooms/{roomId}/batch_send",
            routing::post(post_batch_send).put(post_batch_send),
        )
    // END HAND routes
}
// BEGIN HAND helpers
async fn put_state_no_key(
    State(state): State<ServiceState>,
    Path(mut path): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    path.insert("stateKey".to_owned(), String::new());
    endpoints::v3::put_matrix_client_rooms_room_id_state_event_type_state_key::handle(
        State(state),
        Path(path),
        request,
    )
    .await
}

async fn get_state_no_key(
    State(state): State<ServiceState>,
    Path(mut path): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    path.insert("stateKey".to_owned(), String::new());
    endpoints::v3::get_matrix_client_rooms_room_id_state_event_type_state_key::handle(
        State(state),
        Path(path),
        request,
    )
    .await
}

/// MSC2716 batch send (stable v1 and unstable path share one handler).
async fn post_batch_send(State(state): State<ServiceState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(body) => body,
        Err(error) => {
            return shitpost_http::error_response(shitpost_core::ApiError::bad_json(format!(
                "cannot read request body: {error}"
            )));
        }
    };
    let request = axum::http::Request::from_parts(parts, body);
    match shitpost_handlers::batch_send::batch_send(state.ctx(), request).await {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}
// END HAND helpers
