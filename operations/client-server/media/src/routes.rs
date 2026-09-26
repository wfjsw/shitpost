//! Routes generated from Matrix OpenAPI service `media`.

use axum::{Router, routing};
use shitpost_server::ServiceState;

use super::endpoints;

pub fn routes() -> Router<ServiceState> {
    Router::new()
        .route("/_matrix/client/v1/media/config", routing::get(endpoints::v1::get_matrix_client_media_config::handle))
        .route("/_matrix/client/v1/media/download/{serverName}/{mediaId}", routing::get(endpoints::v1::get_matrix_client_media_download_server_name_media_id::handle))
        .route("/_matrix/client/v1/media/download/{serverName}/{mediaId}/{fileName}", routing::get(endpoints::v1::get_matrix_client_media_download_server_name_media_id_file_name::handle))
        .route("/_matrix/client/v1/media/preview_url", routing::get(endpoints::v1::get_matrix_client_media_preview_url::handle))
        .route("/_matrix/client/v1/media/thumbnail/{serverName}/{mediaId}", routing::get(endpoints::v1::get_matrix_client_media_thumbnail_server_name_media_id::handle))
        .route("/_matrix/media/v1/create", routing::post(endpoints::v1::post_matrix_media_create::handle))
        .route("/_matrix/media/v3/config", routing::get(endpoints::v3::get_matrix_media_config::handle))
        .route("/_matrix/media/v3/download/{serverName}/{mediaId}", routing::get(endpoints::v3::get_matrix_media_download_server_name_media_id::handle))
        .route("/_matrix/media/v3/download/{serverName}/{mediaId}/{fileName}", routing::get(endpoints::v3::get_matrix_media_download_server_name_media_id_file_name::handle))
        .route("/_matrix/media/v3/preview_url", routing::get(endpoints::v3::get_matrix_media_preview_url::handle))
        .route("/_matrix/media/v3/thumbnail/{serverName}/{mediaId}", routing::get(endpoints::v3::get_matrix_media_thumbnail_server_name_media_id::handle))
        .route("/_matrix/media/v3/upload", routing::post(endpoints::v3::post_matrix_media_upload::handle))
        .route("/_matrix/media/v3/upload/{serverName}/{mediaId}", routing::put(endpoints::v3::put_matrix_media_upload_server_name_media_id::handle))
}
