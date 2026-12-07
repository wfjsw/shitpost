//! Routes generated from Matrix OpenAPI service `room-membership`.

use axum::{
    Router,
    extract::{Request, State},
    response::Response,
    routing,
};
use bytes::Bytes;
use http::Request as HttpRequest;
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/_matrix/client/v1/mutual_rooms",
            routing::get(endpoints::v1::get_matrix_client_mutual_rooms::handle),
        )
        .route(
            "/_matrix/client/v3/join/{roomIdOrAlias}",
            routing::post(endpoints::v3::post_matrix_client_join_room_id_or_alias::handle),
        )
        .route(
            "/_matrix/client/v3/joined_rooms",
            routing::get(endpoints::v3::get_matrix_client_joined_rooms::handle),
        )
        .route(
            "/_matrix/client/v3/knock/{roomIdOrAlias}",
            routing::post(endpoints::v3::post_matrix_client_knock_room_id_or_alias::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/ban",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_ban::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/forget",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_forget::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/invite",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_invite::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/join",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_join::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/kick",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_kick::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/leave",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_leave::handle),
        )
        .route(
            "/_matrix/client/v3/rooms/{roomId}/unban",
            routing::post(endpoints::v3::post_matrix_client_rooms_room_id_unban::handle),
        )
        // MSC4306 thread subscriptions: stable v1 and the unstable alias.
        .route(
            "/_matrix/client/v1/rooms/{roomId}/thread/{eventId}/subscription",
            routing::get(get_subscription)
                .put(put_subscription)
                .delete(delete_subscription),
        )
        .route(
            "/_matrix/client/unstable/io.element.msc4306/rooms/{roomId}/thread/{eventId}/subscription",
            routing::get(get_subscription)
                .put(put_subscription)
                .delete(delete_subscription),
        )
}

/// Hand-written adapter: normalise axum's body into the handler contract's
/// `HttpRequest<Bytes>`. The error path renders through the shared Matrix
/// error body.
#[allow(clippy::result_large_err)]
async fn prepare(request: Request) -> Result<HttpRequest<Bytes>, Response> {
    let (parts, body) = request.into_parts();
    match axum::body::to_bytes(body, usize::MAX).await {
        Ok(body) => Ok(HttpRequest::from_parts(parts, body)),
        Err(error) => Err(shitpost_http::error_response(
            shitpost_core::ApiError::bad_json(format!("cannot read request body: {error}")),
        )),
    }
}

async fn get_subscription(State(state): State<ServiceState>, request: Request) -> Response {
    let request = match prepare(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match shitpost_handlers::thread_subscriptions::get_thread_subscription(state.ctx(), request)
        .await
    {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn put_subscription(State(state): State<ServiceState>, request: Request) -> Response {
    let request = match prepare(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match shitpost_handlers::thread_subscriptions::put_thread_subscription(state.ctx(), request)
        .await
    {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}

async fn delete_subscription(State(state): State<ServiceState>, request: Request) -> Response {
    let request = match prepare(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match shitpost_handlers::thread_subscriptions::delete_thread_subscription(state.ctx(), request)
        .await
    {
        Ok(response) => response,
        Err(error) => shitpost_http::error_response(error),
    }
}
