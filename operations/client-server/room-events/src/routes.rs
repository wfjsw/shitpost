//! Routes generated from Matrix OpenAPI service `room-events`.
// BEGIN HAND docs
//!
//! MSC4140's schedule endpoint and its internal placement hop are
//! hand-written here; both call [`shitpost_handlers::delayed_events`] through
//! a plain axum adapter. Management/GET live on the directory service because
//! they have no room id and are routed by access-token home.
// END HAND docs

use axum::{Router, routing};
use shitpost_server::ServiceState;
// BEGIN HAND imports
use axum::extract::{Request, State};
use axum::response::Response;
use bytes::Bytes;
use shitpost_core::{ApiError, Result};
// END HAND imports

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_matrix/client/v1/rooms/{roomId}/relations/{eventId}", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_relations_event_id::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_relations_event_id_rel_type::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}/{eventType}", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_relations_event_id_rel_type_event_type::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/threads", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_threads::handle))
        .route("/_matrix/client/v1/rooms/{roomId}/timestamp_to_event", routing::get(endpoints::v1::get_matrix_client_rooms_room_id_timestamp_to_event::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/context/{eventId}", routing::get(endpoints::v3::get_matrix_client_rooms_room_id_context_event_id::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/initialSync", routing::get(endpoints::v3::get_matrix_client_rooms_room_id_initial_sync::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/messages", routing::get(endpoints::v3::get_matrix_client_rooms_room_id_messages::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/redact/{eventId}/{txnId}", routing::put(endpoints::v3::put_matrix_client_rooms_room_id_redact_event_id_txn_id::handle))
        .route("/_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}", routing::put(endpoints::v3::put_matrix_client_rooms_room_id_send_event_type_txn_id::handle))
        .route("/_matrix/client/v3/user/{userId}/rooms/{roomId}/tags", routing::get(endpoints::v3::get_matrix_client_user_user_id_rooms_room_id_tags::handle))
        .route("/_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag}", routing::put(endpoints::v3::put_matrix_client_user_user_id_rooms_room_id_tags_tag::handle).delete(endpoints::v3::delete_matrix_client_user_user_id_rooms_room_id_tags_tag::handle))
// BEGIN HAND routes
.route("/_matrix/client/v3/rooms/{roomId}/delayed_event/{eventType}/{txnId}", routing::put(put_delayed_event))
.route("/_matrix/client/unstable/org.matrix.msc4140/rooms/{roomId}/delayed_event/{eventType}/{txnId}", routing::put(put_delayed_event))
.route("/_internal/rooms/{roomId}/delayed-events/send", routing::post(internal_send))
    // END HAND routes
}
// BEGIN HAND helpers
async fn body_request(request: Request) -> Result<http::Request<Bytes>> {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 16 * 1024 * 1024)
        .await
        .map_err(|error| ApiError::bad_json(format!("cannot read request body: {error}")))?;
    Ok(http::Request::from_parts(parts, body))
}

fn respond(result: Result<Response>) -> Response {
    match result {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn put_delayed_event(State(state): State<ServiceState>, request: Request) -> Response {
    let request = match body_request(request).await {
        Ok(request) => request,
        Err(error) => return shitpost_http::error_response(error),
    };
    respond(shitpost_handlers::delayed_events::send_delayed_event(state.ctx(), request).await)
}

async fn internal_send(State(state): State<ServiceState>, request: Request) -> Response {
    let request = match body_request(request).await {
        Ok(request) => request,
        Err(error) => return shitpost_http::error_response(error),
    };
    respond(shitpost_handlers::delayed_events::internal_send(state.ctx(), request).await)
}
// END HAND helpers
