//! `media` service group. One function per operationId.
//!
//! Synapse's cut: `rest/media/{config,create,download,thumbnail,upload}.py`
//! and `rest/client/media.py` (the MSC3916 authenticated variants) over
//! `media/media_repository.py`. The servlets parse and authorise; the
//! repository writes metadata through `repo::media` and bytes through the
//! media filesystem (`media/storage.rs`). Nothing here is process state: a
//! media row is a pure function of the SQL row plus the file at
//! `<media_store_path>/local_content/...`, so any process in the pool can
//! answer any request.
//!
//! Seams (docs/design/RESOLVED.md "network-seams"): a remote `mxc://` is
//! fetched over federation into `remote_media_cache*` and the byte store
//! (`federation_media`); a local `mxc://` never leaves the local tables. URL
//! previews are `404` when `url_preview_enabled` is false, and a real fetch
//! through `media/preview.rs` otherwise.

use std::time::Duration;

use axum::response::Response;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode, header};
use ruma::api::client::authenticated_media::{
    get_content as get_content_authed_api,
    get_content_as_filename as get_content_as_filename_authed_api,
    get_content_thumbnail as get_content_thumbnail_authed_api,
    get_media_config as get_media_config_authed_api,
    get_media_preview as get_media_preview_authed_api,
};
use ruma::api::client::media::{
    create_content, create_content_async, create_mxc_uri, get_content, get_content_as_filename,
    get_content_thumbnail, get_media_config, get_media_preview,
};
use ruma::api::error::{Error as RumaError, ErrorBody, ErrorKind, RetryAfter};
use ruma::api::{IncomingRequest, IncomingRequestExt, OutgoingResponseExt};
use ruma::http_headers::{ContentDisposition, ContentDispositionType};
use ruma::{MilliSecondsSinceUnixEpoch, OwnedMxcUri, UInt};
use serde_json::json;
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Permission, Result};
use shitpost_data::repo::{auth::now_ms, media as media_repo, streams};
use shitpost_data::sea_orm::{ConnectionTrait, DbErr, TransactionTrait};
use shitpost_ephemeral::RateLimit;

use crate::Ctx;

pub mod background;
mod preview;
mod storage;
pub mod store;
#[cfg(test)]
mod tests;
pub(crate) mod thumbnail;

/// Synapse `media/_base.py`: the maximum `timeout_ms` a download will wait for
/// a pending upload before answering `504 M_NOT_YET_UPLOADED`. The default
/// comes from ruma's request type (`default_download_timeout`, 20s).
const MAXIMUM_ALLOWED_MAX_TIMEOUT_MS: u64 = 60_000;

/// Synapse `rest/media/upload_resource.py` `_UPLOAD_MEDIA_LOCK_NAME`.
const UPLOAD_MEDIA_LOCK_NAME: &str = "upload_media";

/// The `Content-Security-Policy` Synapse serves media under
/// (`download_resource.py`): a sandbox so an HTML upload cannot run script
/// against this origin.
const MEDIA_CSP: &str = "sandbox; default-src 'none'; script-src 'none'; \
     plugin-types application/pdf; style-src 'unsafe-inline'; \
     media-src 'self'; object-src 'self';";

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------

/// `GET /_matrix/client/v1/media/config` — getConfigAuthed
///
/// Synapse: `rest/client/media.py` `MediaConfigResource`.
pub async fn get_config_authed(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _session = authed_session(ctx, &request).await?;
    let _request = parse_request::<get_media_config_authed_api::v1::Request>(request, 0)?;
    let response = get_media_config_authed_api::v1::Response::new(upload_size(ctx));
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/client/v1/media/download/{serverName}/{mediaId}` — getContentAuthed
///
/// Synapse: `rest/client/media.py` `DownloadResource` (`allow_authenticated` is
/// implicit — this endpoint exists precisely to serve authenticated media).
pub async fn get_content_authed(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _session = authed_session(ctx, &request).await?;
    let raw = request.uri().clone();
    let accept = accept_header(&request);
    let redirect = allow_redirect(raw.query().unwrap_or_default());
    let request = parse_request::<get_content_authed_api::v1::Request>(request, 2)?;
    if redirect {
        return redirect_to_download(&raw);
    }
    serve_local_media(
        ctx,
        &request.server_name,
        &request.media_id,
        None,
        accept.as_deref(),
        request.timeout_ms,
        true,
    )
    .await
}

/// `GET /_matrix/client/v1/media/download/{serverName}/{mediaId}/{fileName}` — getContentOverrideNameAuthed
///
/// Synapse: `rest/client/media.py` `DownloadResource` with `file_name`.
pub async fn get_content_override_name_authed(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let _session = authed_session(ctx, &request).await?;
    let raw = request.uri().clone();
    let accept = accept_header(&request);
    let redirect = allow_redirect(raw.query().unwrap_or_default());
    let request = parse_request::<get_content_as_filename_authed_api::v1::Request>(request, 3)?;
    if redirect {
        return redirect_to_download(&raw);
    }
    serve_local_media(
        ctx,
        &request.server_name,
        &request.media_id,
        Some(request.filename.as_str()),
        accept.as_deref(),
        request.timeout_ms,
        true,
    )
    .await
}

/// `GET /_matrix/client/v1/media/preview_url` — getUrlPreviewAuthed
///
/// Synapse: `rest/client/media.py` `PreviewURLServlet`.
pub async fn get_url_preview_authed(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request).await?;
    let request = parse_request::<get_media_preview_authed_api::v1::Request>(request, 0)?;
    preview::respond(ctx, &session, &request.url, request.ts).await
}

/// `GET /_matrix/client/v1/media/thumbnail/{serverName}/{mediaId}` — getContentThumbnailAuthed
///
/// Synapse: `rest/client/media.py` `ThumbnailResource`.
pub async fn get_content_thumbnail_authed(
    ctx: &Ctx,
    request: HttpRequest<Bytes>,
) -> Result<Response> {
    let _session = authed_session(ctx, &request).await?;
    let accept = accept_header(&request);
    let request = parse_request::<get_content_thumbnail_authed_api::v1::Request>(request, 2)?;
    serve_thumbnail(
        ctx,
        &request.server_name,
        &request.media_id,
        request.width,
        request.height,
        request.method,
        request.animated.unwrap_or(false),
        accept.as_deref(),
        request.timeout_ms,
        true,
    )
    .await
}

/// `POST /_matrix/media/v1/create` — createContent
///
/// Synapse: `rest/media/create_resource.py` `CreateResource`. Mints an empty
/// media id that `uploadContentToMXC` later fills; the id expires
/// `unused_expiration_time` after creation if never filled.
pub async fn create_content(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request).await?;
    crate::idp::permissions::require(ctx, session.user_id.as_str(), Permission::MediaUpload)
        .await?;
    let _request = parse_request::<create_mxc_uri::v1::Request>(request, 0)?;

    // Synapse rate-limits id creation (`rc_media_create`) before the pending
    // cap, so a script cannot even churn ids. Redis leaky bucket; with no
    // Redis configured the check is skipped rather than invented in memory.
    let media = &ctx.config.media;
    if ctx.temp.is_available() {
        let outcome = ctx
            .temp
            .rate_limit(
                &format!("media_create:{}", session.user_id),
                RateLimit {
                    burst_count: media.rc_media_create.burst_count,
                    rate_hz: media.rc_media_create.per_second,
                },
                1,
                true,
            )
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if !outcome.allowed {
            return Err(limit_exceeded(outcome.retry_after));
        }
    }

    // Pending-upload cap: `429 M_LIMIT_EXCEEDED` with `retry_after_ms` set to
    // when the oldest pending id expires (Synapse `LimitExceededError`).
    let unused_ms = duration_ms(media.unused_expiration_time);
    let (pending, first_expiration_ts) =
        media_repo::count_pending_media(&ctx.database, session.user_id.as_str(), unused_ms)
            .await
            .map_err(db_error)?;
    if i64::from(media.max_pending_media_uploads) <= pending {
        let retry_after_ms = (first_expiration_ts - now_ms()).max(0);
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorKind::LimitExceeded({
                let mut data = ruma::api::error::LimitExceededErrorData::new();
                data.retry_after = Some(RetryAfter::Delay(Duration::from_millis(
                    retry_after_ms.try_into().unwrap_or(u64::MAX),
                )));
                data
            }),
            "Too Many Requests",
        ));
    }

    let media_id = random_media_id();
    media_repo::store_local_media_id(
        &ctx.database,
        &media_id,
        now_ms(),
        session.user_id.as_str(),
        media.enable_authenticated_media,
    )
    .await
    .map_err(db_error)?;
    update_media_placement(ctx, &media_id).await?;

    let unused_expires_at = now_ms() + unused_ms;
    let mut response = create_mxc_uri::v1::Response::new(mxc_uri(ctx, &media_id)?);
    response.unused_expires_at = Some(ms(unused_expires_at));
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/media/v3/config` — getConfig
///
/// Synapse: `rest/media/config_resource.py` `MediaConfigResource`.
#[allow(deprecated)]
pub async fn get_config(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let _session = authed_session(ctx, &request).await?;
    let _request = parse_request::<get_media_config::v3::Request>(request, 0)?;
    let response = get_media_config::v3::Response::new(upload_size(ctx));
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `GET /_matrix/media/v3/download/{serverName}/{mediaId}` — getContent
///
/// Synapse: `rest/media/download_resource.py` `DownloadResource`. The legacy
/// endpoint serves unauthenticated clients, so media marked
/// `authenticated` is a 404 here (MSC3916 frozen unauth access).
#[allow(deprecated)]
pub async fn get_content(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let raw = request.uri().clone();
    let accept = accept_header(&request);
    let request = parse_request::<get_content::v3::Request>(request, 2)?;
    if !request.allow_remote && request.server_name != ctx.config.server_name {
        return Err(media_missing());
    }
    if request.allow_redirect {
        return redirect_to_download(&raw);
    }
    serve_local_media(
        ctx,
        &request.server_name,
        &request.media_id,
        None,
        accept.as_deref(),
        request.timeout_ms,
        false,
    )
    .await
}

/// `GET /_matrix/media/v3/download/{serverName}/{mediaId}/{fileName}` — getContentOverrideName
///
/// Synapse: `rest/media/download_resource.py` with `file_name`.
#[allow(deprecated)]
pub async fn get_content_override_name(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let raw = request.uri().clone();
    let accept = accept_header(&request);
    let request = parse_request::<get_content_as_filename::v3::Request>(request, 3)?;
    if !request.allow_remote && request.server_name != ctx.config.server_name {
        return Err(media_missing());
    }
    if request.allow_redirect {
        return redirect_to_download(&raw);
    }
    serve_local_media(
        ctx,
        &request.server_name,
        &request.media_id,
        Some(request.filename.as_str()),
        accept.as_deref(),
        request.timeout_ms,
        false,
    )
    .await
}

/// `GET /_matrix/media/v3/preview_url` — getUrlPreview
///
/// Synapse: `rest/media/preview_url_resource.py` `PreviewUrlResource`.
#[allow(deprecated)]
pub async fn get_url_preview(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request).await?;
    let request = parse_request::<get_media_preview::v3::Request>(request, 0)?;
    preview::respond(ctx, &session, &request.url, request.ts).await
}

/// `GET /_matrix/media/v3/thumbnail/{serverName}/{mediaId}` — getContentThumbnail
///
/// Synapse: `rest/media/thumbnail_resource.py` `ThumbnailResource`.
#[allow(deprecated)]
pub async fn get_content_thumbnail(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let accept = accept_header(&request);
    let request = parse_request::<get_content_thumbnail::v3::Request>(request, 2)?;
    if !request.allow_remote && request.server_name != ctx.config.server_name {
        return Err(media_missing());
    }
    serve_thumbnail(
        ctx,
        &request.server_name,
        &request.media_id,
        request.width,
        request.height,
        request.method,
        request.animated.unwrap_or(false),
        accept.as_deref(),
        request.timeout_ms,
        false,
    )
    .await
}

/// `POST /_matrix/media/v3/upload` — uploadContent
///
/// Synapse: `rest/media/upload_resource.py` `UploadServlet` over
/// `MediaRepository.create_or_update_content`.
pub async fn upload_content(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request).await?;
    crate::idp::permissions::require(ctx, session.user_id.as_str(), Permission::MediaUpload)
        .await?;
    let request = parse_request::<create_content::v3::Request>(request, 0)?;
    let content_type = request.content_type.as_deref();
    let media_id = store_content(
        ctx,
        &session,
        None,
        content_type,
        request.filename.as_deref(),
        &request.file,
    )
    .await?;
    let response = create_content::v3::Response::new(mxc_uri(ctx, &media_id)?);
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// `PUT /_matrix/media/v3/upload/{serverName}/{mediaId}` — uploadContentToMXC
///
/// Synapse: `rest/media/upload_resource.py` `AsyncUploadServlet`. The media id
/// comes from `createContent`; this fills it in. Concurrent PUTs on the same
/// id serialise on a `worker_locks` row (`_UPLOAD_MEDIA_LOCK_NAME`) — a DB
/// lock, never a process-local Linearizer — and the loser gets
/// `409 M_CANNOT_OVERWRITE_MEDIA`.
pub async fn upload_content_to_mxc(ctx: &Ctx, request: HttpRequest<Bytes>) -> Result<Response> {
    let session = authed_session(ctx, &request).await?;
    crate::idp::permissions::require(ctx, session.user_id.as_str(), Permission::MediaUpload)
        .await?;
    let request = parse_request::<create_content_async::v3::Request>(request, 2)?;

    if request.server_name != ctx.config.server_name {
        return Err(ApiError::not_found("Non-local server name specified"));
    }

    // One transaction: the advisory lock row, the verify, and the content
    // fill. Two processes PUTting the same id cannot both pass `verify_can_upload`
    // — the row lock on `worker_locks` serialises them, and the second sees
    // `media_length IS NOT NULL` and answers 409. A crash after commit leaves
    // the lock row to expire (LOCK_TIMEOUT_MS), which is only scheduling.
    let lock_token = random_media_id();
    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let acquired = streams::worker_locks::try_acquire_lock(
        &txn,
        UPLOAD_MEDIA_LOCK_NAME,
        request.media_id.as_str(),
        "media",
        &lock_token,
        now_ms(),
    )
    .await
    .map_err(db_error)?;
    if !acquired {
        return Err(cannot_overwrite_media());
    }

    verify_can_upload(ctx, &txn, &request.media_id, &session).await?;

    let content_type = request.content_type.as_deref();
    store_content_in(
        ctx,
        &txn,
        &session,
        Some(request.media_id.as_str()),
        true,
        content_type,
        request.filename.as_deref(),
        &request.file,
    )
    .await?;

    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;

    // Release best-effort; if this never runs the lock expires.
    if let Ok(release) = ctx.database.begin().await {
        let _ = streams::worker_locks::release_lock(
            &release,
            UPLOAD_MEDIA_LOCK_NAME,
            request.media_id.as_str(),
            &lock_token,
        )
        .await;
        let _ = release.commit().await;
    }

    json_response(StatusCode::OK, json!({}))
}

// ---------------------------------------------------------------------------
// serve paths
// ---------------------------------------------------------------------------

/// Serve local media bytes for `getContent*` and `getContent*Authed`.
///
/// Synapse `MediaRepository.get_local_media` + `get_local_media_info`. The
/// serve path refreshes `last_access_ts` on every hit — the durable substitute
/// for Synapse's in-memory `recently_accessed` set and its 30s flush loop.
#[allow(clippy::too_many_arguments)]
async fn serve_local_media(
    ctx: &Ctx,
    server_name: &ruma::ServerName,
    media_id: &str,
    name_override: Option<&str>,
    accept: Option<&str>,
    timeout: Duration,
    allow_authenticated: bool,
) -> Result<Response> {
    if server_name != ctx.config.server_name {
        return serve_remote_media(
            ctx,
            server_name.as_str(),
            media_id,
            name_override,
            accept,
            timeout,
            allow_authenticated,
        )
        .await;
    }

    let media_info = local_media_info(ctx, server_name, media_id, timeout).await?;
    authenticated_gate(ctx, &media_info, allow_authenticated)?;

    media_repo::update_cached_last_access_time(
        &ctx.database,
        &[media_id.to_owned()],
        &[],
        now_ms(),
    )
    .await
    .map_err(db_error)?;

    let media_type = media_info
        .media_type
        .clone()
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let served_type =
        negotiated_type(accept, &media_type).ok_or_else(|| not_acceptable(&media_type))?;
    let upload_name = name_override
        .map(str::to_owned)
        .or_else(|| media_info.upload_name.clone());

    let object = match media_info.sha256.as_deref() {
        Some(sha) => ctx.objects.get(&store::content_key(sha)).await?,
        None => None,
    };
    let file = match object {
        Some(bytes) => bytes,
        None => {
            let path = storage::local_media_path(&ctx.config.media.media_store_path, media_id)?;
            bytes::Bytes::from(
                storage::read_file(&path)
                    .map_err(|error| ApiError::internal_error(error.to_string()))?
                    .ok_or_else(media_missing)?,
            )
        }
    };
    let inline = inline_safe(&served_type);
    let mut response =
        respond_with_media(file.to_vec(), &served_type, upload_name.as_deref(), inline)?;
    response
        .headers_mut()
        .insert(header::VARY, header::HeaderValue::from_static("Accept"));
    Ok(response)
}

/// Serve a stored or on-demand thumbnail (`getContentThumbnail*`).
///
/// Synapse `ThumbnailProvider.respond_local_thumbnail` /
/// `select_or_generate_local_thumbnail`.
#[allow(clippy::too_many_arguments)]
async fn serve_thumbnail(
    ctx: &Ctx,
    server_name: &ruma::ServerName,
    media_id: &str,
    width: UInt,
    height: UInt,
    method: Option<ruma::api::client::media::get_content_thumbnail::v3::Method>,
    animated: bool,
    accept: Option<&str>,
    timeout: Duration,
    allow_authenticated: bool,
) -> Result<Response> {
    // A zero dimension is a client error, not an invisible thumbnail. The
    // check sits before the remote branch so both arms answer the same way.
    let desired_width = u32::try_from(i64::from(width)).unwrap_or(0);
    let desired_height = u32::try_from(i64::from(height)).unwrap_or(0);
    if desired_width == 0 || desired_height == 0 {
        return Err(ApiError::invalid_param(
            "Width and height must be positive integers",
        ));
    }

    if server_name != ctx.config.server_name {
        return serve_remote_thumbnail(
            ctx,
            server_name.as_str(),
            media_id,
            width,
            height,
            method,
            animated,
            timeout,
            allow_authenticated,
        )
        .await;
    }

    let media_info = local_media_info(ctx, server_name, media_id, timeout).await?;
    authenticated_gate(ctx, &media_info, allow_authenticated)?;

    media_repo::update_cached_last_access_time(
        &ctx.database,
        &[media_id.to_owned()],
        &[],
        now_ms(),
    )
    .await
    .map_err(db_error)?;

    let desired_method = method
        .map(|m| m.to_string().to_lowercase())
        .unwrap_or_else(|| "scale".to_owned());
    // Synapse requests `image/webp` for animated thumbnails and `image/png`
    // otherwise. There is no transcoding on the local path: the stored or
    // generated type must itself be acceptable, or the answer is `406`.
    let desired_type = if animated { "image/webp" } else { "image/png" }.to_owned();

    let stored = media_repo::get_local_media_thumbnails(&ctx.database, media_id)
        .await
        .map_err(db_error)?;
    let candidates: Vec<_> = stored
        .iter()
        .map(thumbnail::ThumbnailCandidate::from_info)
        .collect();
    let picked = thumbnail::select_thumbnail(
        desired_width,
        desired_height,
        &desired_method,
        &desired_type,
        &candidates,
    )
    .cloned();

    if let Some(info) = picked
        && let Some(served_type) = thumbnail_type_allowed(accept, &info.thumbnail_type)
    {
        let key = store::thumbnail_key(media_id, info.width, info.height, &info.method);
        if let Some(bytes) = ctx.objects.get(&key).await? {
            return respond_with_thumbnail(bytes.to_vec(), media_id, &served_type);
        }
        let path = storage::local_thumbnail_path(
            &ctx.config.media.media_store_path,
            media_id,
            info.width,
            info.height,
            &info.thumbnail_type,
            &info.method,
        )?;
        if let Some(bytes) = storage::read_file(&path)
            .map_err(|error| ApiError::internal_error(error.to_string()))?
        {
            return respond_with_thumbnail(bytes, media_id, &served_type);
        }
        // Row without a file: fall through and regenerate, as Synapse does
        // after a partial disk cleanup.
    }

    // Nothing stored can be served as an acceptable type; the generator's one
    // type has to fit.
    thumbnail_type_allowed(accept, &desired_type).ok_or_else(|| not_acceptable(&desired_type))?;

    // On-demand generation (Synapse `generate_local_exact_thumbnail`). The
    // source is the stored content; pixels in, pixels out.
    let info = local_media_info(ctx, server_name, media_id, Duration::ZERO).await?;
    let Some(sha) = info.sha256.as_deref() else {
        return Err(media_missing());
    };
    let source = match ctx.objects.get(&store::content_key(sha)).await? {
        Some(source) => source,
        None => {
            let path = storage::local_media_path(&ctx.config.media.media_store_path, media_id)?;
            bytes::Bytes::from(
                storage::read_file(&path)
                    .map_err(|error| ApiError::internal_error(error.to_string()))?
                    .ok_or_else(media_missing)?,
            )
        }
    };
    let generated = match thumbnail::generate(
        &source,
        desired_width,
        desired_height,
        &desired_method,
        &desired_type,
    ) {
        Ok(generated) => generated,
        Err(thumbnail::ThumbnailFailure::Undecodable) => return Err(cannot_thumbnail()),
        Err(thumbnail::ThumbnailFailure::TooLarge) => {
            let status = if server_name != ctx.config.server_name {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::PAYLOAD_TOO_LARGE
            };
            return Err(too_large_to_thumbnail(status));
        }
    };

    let length = i32::try_from(generated.len()).unwrap_or(i32::MAX);
    let key = store::thumbnail_key(media_id, desired_width, desired_height, &desired_method);
    ctx.objects.put(&key, &generated).await?;
    media_repo::store_local_thumbnail(
        &ctx.database,
        media_id,
        desired_width as i32,
        desired_height as i32,
        &desired_type,
        &desired_method,
        length,
    )
    .await
    .map_err(db_error)?;

    respond_with_thumbnail(generated, media_id, &desired_type)
}

/// Serve (and cache) a download from another server over federation.
async fn serve_remote_media(
    ctx: &Ctx,
    server_name: &str,
    media_id: &str,
    name_override: Option<&str>,
    accept: Option<&str>,
    timeout: Duration,
    allow_authenticated: bool,
) -> Result<Response> {
    let part = crate::federation_media::remote_download(
        ctx,
        server_name,
        media_id,
        accept,
        timeout,
        allow_authenticated,
    )
    .await?;
    let upload_name = name_override.map(str::to_owned).or(part.upload_name);
    let served_type = negotiated_type(accept, &part.content_type)
        .ok_or_else(|| not_acceptable(&part.content_type))?;
    let inline = inline_safe(&served_type);
    let mut response = respond_with_media(
        part.bytes.to_vec(),
        &served_type,
        upload_name.as_deref(),
        inline,
    )?;
    response
        .headers_mut()
        .insert(header::VARY, header::HeaderValue::from_static("Accept"));
    Ok(response)
}

/// Serve (and cache) a thumbnail from another server over federation.
#[allow(clippy::too_many_arguments)]
async fn serve_remote_thumbnail(
    ctx: &Ctx,
    server_name: &str,
    media_id: &str,
    width: UInt,
    height: UInt,
    method: Option<ruma::api::client::media::get_content_thumbnail::v3::Method>,
    animated: bool,
    timeout: Duration,
    allow_authenticated: bool,
) -> Result<Response> {
    let desired_width = u32::try_from(i64::from(width)).unwrap_or(0);
    let desired_height = u32::try_from(i64::from(height)).unwrap_or(0);
    let desired_method = method
        .map(|value| value.to_string().to_lowercase())
        .unwrap_or_else(|| "scale".to_owned());
    let part = crate::federation_media::remote_thumbnail(
        ctx,
        server_name,
        media_id,
        desired_width,
        desired_height,
        &desired_method,
        animated,
        timeout,
        allow_authenticated,
    )
    .await?;
    let name = thumbnail_filename(media_id, &part.content_type);
    let mut response =
        respond_with_media(part.bytes.to_vec(), &part.content_type, Some(&name), true)?;
    response
        .headers_mut()
        .insert(header::VARY, header::HeaderValue::from_static("Accept"));
    Ok(response)
}

/// An indexed media row is served by its placement owner. Unindexed legacy
/// rows remain readable, but a stale region never answers a moved row.
pub(crate) async fn require_media_home(ctx: &Ctx, media_id: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let placement = cluster
        .directory()
        .get_media(media_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    if let Some(placement) = placement
        && placement.region != cluster.self_region()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ruma::api::error::ErrorKind::Unknown,
            "stale media placement",
        ));
    }
    Ok(())
}

/// Synapse `get_local_media_info`: the metadata gate every serve path passes
/// through. Unknown, quarantined, and expired-without-content rows are 404;
/// a still-pending row waits up to `timeout` and then answers
/// `504 M_NOT_YET_UPLOADED`.
async fn local_media_info(
    ctx: &Ctx,
    server_name: &ruma::ServerName,
    media_id: &str,
    timeout: Duration,
) -> Result<shitpost_core::types::LocalMedia> {
    // Local rows only: callers route another server's media through the
    // federation fetch paths (`serve_remote_media` / `serve_remote_thumbnail`)
    // before getting here.
    if server_name != ctx.config.server_name {
        return Err(ApiError::not_found("Not local media"));
    }
    require_media_home(ctx, media_id).await?;

    let wait_until = now_ms() + i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX);
    let cap = i64::try_from(Duration::from_millis(MAXIMUM_ALLOWED_MAX_TIMEOUT_MS).as_millis())
        .unwrap_or(i64::MAX);
    let wait_until = wait_until.min(now_ms() + cap);

    loop {
        let media_info = media_repo::get_local_media(&ctx.database, media_id)
            .await
            .map_err(db_error)?
            .ok_or_else(media_missing)?;

        if media_info.quarantined_by.is_some() {
            return Err(media_missing());
        }
        if media_info.media_length.is_some() {
            return Ok(media_info);
        }

        // Pending: still valid until `unused_expiration_time` after creation.
        let expired_ms = now_ms() - duration_ms(ctx.config.media.unused_expiration_time);
        if media_info.created_ts.unwrap_or(0) < expired_ms {
            return Err(media_missing());
        }

        if now_ms() >= wait_until {
            return Err(not_yet_uploaded());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Synapse `get_local_media`'s MSC3916 gate: when authenticated media is on,
/// the legacy unauthenticated endpoints must not serve rows written with
/// `authenticated = true`.
pub(crate) fn authenticated_gate(
    ctx: &Ctx,
    media_info: &shitpost_core::types::LocalMedia,
    allow_authenticated: bool,
) -> Result<()> {
    if ctx.config.media.enable_authenticated_media
        && !allow_authenticated
        && media_info.authenticated
    {
        return Err(media_missing());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// upload paths
// ---------------------------------------------------------------------------

/// Synapse `verify_can_upload` — the gates on filling a `createContent` id.
async fn verify_can_upload(
    ctx: &Ctx,
    txn: &impl ConnectionTrait,
    media_id: &str,
    session: &Session,
) -> Result<()> {
    let media = media_repo::get_local_media(txn, media_id)
        .await
        .map_err(db_error)?
        .ok_or_else(|| ApiError::not_found("Unknown media ID"))?;

    if media.user_id.as_deref() != Some(session.user_id.as_str()) {
        return Err(ApiError::forbidden(
            "Only the creator of the media ID can upload to it",
        ));
    }
    if media.media_length.is_some() {
        return Err(cannot_overwrite_media());
    }
    let expired_ms = now_ms() - duration_ms(ctx.config.media.unused_expiration_time);
    if media.created_ts.unwrap_or(0) < expired_ms {
        return Err(ApiError::not_found("Media ID has expired"));
    }
    Ok(())
}

/// Synapse `create_or_update_content` for local media: size and volume limits,
/// sha256, hash-quarantine, the metadata row, then the configured thumbnails.
/// With `media_id = None` a fresh id is minted (`uploadContent`); with one, the
/// pending row is filled (`uploadContentToMXC`) inside the caller's
/// transaction.
async fn store_content(
    ctx: &Ctx,
    session: &Session,
    media_id: Option<&str>,
    content_type: Option<&str>,
    upload_name: Option<&str>,
    file: &[u8],
) -> Result<String> {
    let txn = ctx
        .database
        .begin()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let id = store_content_in(
        ctx,
        &txn,
        session,
        media_id,
        media_id.is_some(),
        content_type,
        upload_name,
        file,
    )
    .await?;
    txn.commit()
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip(ctx), level = "debug")]
async fn update_media_placement(ctx: &Ctx, media_id: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let placement = match cluster
        .directory()
        .get_media(media_id)
        .await
        .map_err(|error| ApiError::internal_error(format!("media directory: {error}")))?
    {
        Some(placement) => placement,
        None => cluster
            .directory()
            .create_media(media_id, cluster.self_region())
            .await
            .map_err(|error| ApiError::internal_error(format!("media directory: {error}")))?,
    };
    let updated = cluster
        .directory()
        .update_media(
            media_id,
            placement.fence,
            cluster.self_region(),
            shitpost_cluster::directory::PlacementState::Settled,
        )
        .await
        .map_err(|error| ApiError::internal_error(format!("media directory: {error}")))?;
    if updated.region != cluster.self_region() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ruma::api::error::ErrorKind::Unknown,
            "stale media placement",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn store_content_in(
    ctx: &Ctx,
    txn: &impl ConnectionTrait,
    session: &Session,
    media_id: Option<&str>,
    row_exists: bool,
    content_type: Option<&str>,
    upload_name: Option<&str>,
    file: &[u8],
) -> Result<String> {
    let media = &ctx.config.media;

    // `upload_resource.py` `_get_file_metadata`: Content-Length is checked
    // before a byte is stored, and the body is the final authority.
    let content_length = i32::try_from(file.len()).map_err(|_| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorKind::TooLarge,
            "Upload request body is too large",
        )
    })?;
    if u64::try_from(file.len()).unwrap_or(u64::MAX) > media.max_upload_size {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorKind::TooLarge,
            "Upload request body is too large",
        ));
    }

    let media_type = content_type
        .filter(|value| !value.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned();
    // The row keeps at most 255 bytes of the client-supplied name (a
    // byte-truncated name stops on a char boundary).
    let upload_name = upload_name.map(cap_filename);
    let upload_name = upload_name.as_deref();
    let sha256 = sha256_hex(file);

    // Per-user volume limits (Synapse `media_upload_limits`). Each entry is a
    // window; Synapse sorts larger windows first and only re-queries the DB
    // while a previous window is still under its cap.
    let mut uploaded: Option<i64> = None;
    for limit in &media.media_upload_limits {
        let since = now_ms() - i64::try_from(limit.time_period.as_millis()).unwrap_or(0);
        if uploaded.is_none() || uploaded.unwrap_or(0) + i64::from(content_length) > limit.max_bytes
        {
            uploaded = Some(
                media_repo::get_media_uploaded_size_for_user(txn, session.user_id.as_str(), since)
                    .await
                    .map_err(db_error)?,
            );
        }
        if uploaded.unwrap_or(0) + i64::from(content_length) > limit.max_bytes {
            return Err(user_limit_exceeded(limit));
        }
    }

    // Hash quarantine: content matching quarantined media is quarantined on
    // upload. Synapse writes `quarantined_by = "system"` on the row and does
    // not append a `quarantined_media_changes` stream row here (issue #19672);
    // we match that — the stream tracks deliberate quarantine actions.
    let should_quarantine = media_repo::get_is_hash_quarantined(txn, &sha256)
        .await
        .map_err(db_error)?;

    let media_id = match media_id {
        Some(id) => id.to_owned(),
        None => random_media_id(),
    };
    update_media_placement(ctx, &media_id).await?;

    // Bytes first: a crash between object and row leaves an orphan the next
    // upload or GC replaces, not a row without bytes.
    ctx.objects.put(&store::content_key(&sha256), file).await?;

    let quarantined_by = should_quarantine.then_some("system");
    if row_exists {
        // `uploadContentToMXC`: fill the pending row `verify_can_upload`
        // already approved. `update_local_media` errors when the row has
        // vanished under us, which is the same 409.
        media_repo::update_local_media(
            txn,
            &media_id,
            &media_type,
            upload_name,
            content_length,
            session.user_id.as_str(),
            &sha256,
            None,
            quarantined_by,
        )
        .await
        .map_err(db_error)?;
    } else {
        // `uploadContent`: a fresh row for a freshly minted id.
        media_repo::store_local_media(
            txn,
            &media_id,
            &media_type,
            now_ms(),
            upload_name,
            content_length,
            session.user_id.as_str(),
            None,
            Some(&sha256),
            quarantined_by,
            media.enable_authenticated_media,
        )
        .await
        .map_err(db_error)?;
    }

    // Thumbnails are best-effort; Synapse logs and continues on failure.
    if let Err(error) = generate_upload_thumbnails(ctx, txn, &media_id, &media_type, file).await {
        tracing::info!(%error, media_id, "failed to generate thumbnails");
    }

    Ok(media_id)
}

/// Generate the configured `thumbnail_sizes` for freshly uploaded bytes.
/// Synapse `_generate_thumbnails` — failures here never fail the upload.
async fn generate_upload_thumbnails(
    ctx: &Ctx,
    txn: &impl ConnectionTrait,
    media_id: &str,
    media_type: &str,
    source: &[u8],
) -> Result<()> {
    for size in &ctx.config.media.thumbnail_sizes {
        let generated = match thumbnail::generate(
            source,
            size.width,
            size.height,
            size.method.as_str(),
            "image/png",
        ) {
            Ok(generated) => generated,
            Err(_) => continue,
        };
        let length = i32::try_from(generated.len()).unwrap_or(i32::MAX);
        let key = store::thumbnail_key(media_id, size.width, size.height, size.method.as_str());
        ctx.objects.put(&key, &generated).await?;
        media_repo::store_local_thumbnail(
            txn,
            media_id,
            i32::try_from(size.width).unwrap_or(0),
            i32::try_from(size.height).unwrap_or(0),
            "image/png",
            size.method.as_str(),
            length,
        )
        .await
        .map_err(db_error)?;
    }
    let _ = media_type;
    Ok(())
}

// ---------------------------------------------------------------------------
// shared plumbing
// ---------------------------------------------------------------------------

/// Synapse `MediaConfigResource`'s `m.upload.size`.
fn upload_size(ctx: &Ctx) -> UInt {
    UInt::try_from(ctx.config.media.max_upload_size).unwrap_or(UInt::MAX)
}

/// `mxc://<server_name>/<media_id>`.
fn mxc_uri(ctx: &Ctx, media_id: &str) -> Result<OwnedMxcUri> {
    format!("mxc://{}/{}", ctx.config.server_name, media_id)
        .try_into()
        .map_err(|error| ApiError::internal_error(format!("cannot build mxc URI: {error}")))
}

/// Synapse `random_string(24)`: 24 characters of `[A-Za-z0-9]`. Unguessable
/// — the id is a capability on the legacy unauthenticated endpoints.
pub(crate) fn random_media_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = [0u8; 24];
    if getrandom::fill(&mut bytes).is_err() {
        // A platform without a CSPRNG cannot mint media ids; fall back to
        // the clock rather than a predictable counter and let the caller
        // treat collisions as insert failures.
        let now = now_ms() as u64;
        for (index, slot) in bytes.iter_mut().enumerate() {
            *slot = (now.rotate_left(index as u32) & 0xff) as u8;
        }
    }
    bytes
        .iter()
        .map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()] as char)
        .collect()
}

/// SHA-256 of `bytes`, lowercase hex (Synapse's hash-quarantine key).
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The `Accept` header of a download request, if it is valid text.
fn accept_header(request: &HttpRequest<Bytes>) -> Option<String> {
    request
        .headers()
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// The one representation a local download may be served as. There is no
/// transcoding: the stored type wins when `accept` allows it, raw bytes can
/// always be labelled `application/octet-stream`, and anything else is a
/// `None` (a `406`). No `Accept` header serves the stored type.
fn negotiated_type(accept: Option<&str>, media_type: &str) -> Option<String> {
    let ranges = crate::federation_media::accept_ranges(accept);
    if ranges.is_empty() || crate::federation_media::acceptable(&ranges, media_type) {
        return Some(media_type.to_owned());
    }
    crate::federation_media::acceptable(&ranges, "application/octet-stream")
        .then(|| "application/octet-stream".to_owned())
}

/// `406` — the client's `Accept` covers neither the stored type nor raw bytes.
fn not_acceptable(media_type: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_ACCEPTABLE,
        ErrorKind::Unknown,
        format!("Cannot serve {media_type}"),
    )
}

/// The stored/generated type when `accept` allows it. Thumbnails are always
/// images, so unlike a download there is no `application/octet-stream`
/// relabel and no transcoding: the one type on offer either fits or is a
/// `406`. No `Accept` header offers the type.
fn thumbnail_type_allowed(accept: Option<&str>, media_type: &str) -> Option<String> {
    let ranges = crate::federation_media::accept_ranges(accept);
    (ranges.is_empty() || crate::federation_media::acceptable(&ranges, media_type))
        .then(|| media_type.to_owned())
}

/// A local thumbnail response: inline, named, and negotiated (`Vary:
/// Accept`). Thumbnails always carry a filename even though they are not
/// downloads; it is derived from the media id and the served type.
fn respond_with_thumbnail(file: Vec<u8>, media_id: &str, media_type: &str) -> Result<Response> {
    let name = thumbnail_filename(media_id, media_type);
    let mut response = respond_with_media(file, media_type, Some(&name), true)?;
    response
        .headers_mut()
        .insert(header::VARY, header::HeaderValue::from_static("Accept"));
    Ok(response)
}

/// The filename a thumbnail is served under: the media id plus the extension
/// of the served type (everything else falls back to `.bin`).
fn thumbnail_filename(media_id: &str, media_type: &str) -> String {
    let essence = media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let extension = match essence.as_str() {
        "image/png" => "png",
        "image/jpeg" | "image/jpg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/apng" => "apng",
        "image/avif" => "avif",
        _ => "bin",
    };
    format!("{media_id}.{extension}")
}

/// Synapse `INLINE_CONTENT_TYPES` (`media/_base.py`): the media types a browser
/// may display instead of downloading. Only the type and subtype matter; any
/// parameters are ignored.
fn inline_safe(media_type: &str) -> bool {
    let essence = media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence.starts_with("image/")
        || essence.starts_with("text/")
        || essence.starts_with("audio/")
        || essence.starts_with("video/")
        || essence == "application/pdf"
}

/// `allow_redirect=true` from a raw query. ruma's authenticated-media request
/// types predate the MSC3860 parameter, so it is read off the URI there.
fn allow_redirect(query: &str) -> bool {
    query.split('&').any(|pair| pair == "allow_redirect=true")
}

/// `allow_redirect=true` (MSC3860) answers before any bytes are read: a `307`
/// back to the same download path with `allow_redirect=false`, so the client
/// fetches the bytes itself.
fn redirect_to_download(uri: &http::Uri) -> Result<Response> {
    let mut pairs: Vec<&str> = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("allow_redirect="))
        .collect();
    pairs.push("allow_redirect=false");
    let location = format!("{}?{}", uri.path(), pairs.join("&"));
    http::Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, location)
        .body(axum::body::Body::empty())
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// Serve bytes with Synapse's content headers: `Content-Type`,
/// `Content-Disposition`, CORP, and the sandbox CSP
/// (`_base.respond_with_responder` + `download_resource.py` headers).
///
/// `inline` is the disposition decision: thumbnails are always `inline`,
/// downloads use [`inline_safe`] on their media type.
#[allow(deprecated)]
fn respond_with_media(
    file: Vec<u8>,
    media_type: &str,
    upload_name: Option<&str>,
    inline: bool,
) -> Result<Response> {
    let disposition = ContentDisposition::new(if inline {
        ContentDispositionType::Inline
    } else {
        ContentDispositionType::Attachment
    })
    .with_filename(upload_name.map(str::to_owned));
    let response = get_content::v3::Response::new(file, media_type.to_owned(), disposition);
    let response = response.try_into_http_response::<Vec<u8>>()?;
    Ok(with_media_headers(response).map(axum::body::Body::from))
}

/// Synapse's sandbox headers around every media response.
fn with_media_headers(response: http::Response<Vec<u8>>) -> http::Response<Vec<u8>> {
    let (mut parts, body) = response.into_parts();
    parts.headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        header::HeaderValue::from_static(MEDIA_CSP),
    );
    parts.headers.insert(
        header::HeaderName::from_static("x-content-security-policy"),
        header::HeaderValue::from_static("sandbox;"),
    );
    parts.headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("no-referrer"),
    );
    http::Response::from_parts(parts, body)
}

/// A JSON response with `Access-Control-Allow-Origin` (every media endpoint
/// answers CORS in Synapse).
fn json_response(status: StatusCode, body: serde_json::Value) -> Result<Response> {
    let mut response = http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(axum::body::Body::from(body.to_string()))
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::HeaderValue::from_static("GET, POST, PUT, OPTIONS"),
    );
    Ok(response)
}

/// Percent-decode one path segment (ruma's `path_args` must be decoded).
pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

/// Parse `request` into ruma's request type, passing the trailing `arg_count`
/// path segments as the path arguments (the generated route table already
/// matched the pattern).
fn parse_request<T: IncomingRequest>(request: HttpRequest<Bytes>, arg_count: usize) -> Result<T> {
    let segments: Vec<String> = request
        .uri()
        .path()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(percent_decode)
        .collect();
    let args: Vec<&str> = segments
        .iter()
        .skip(segments.len().saturating_sub(arg_count))
        .map(String::as_str)
        .collect();
    let (parts, body) = request.into_parts();
    Ok(T::try_from_http_request(
        http::Request::from_parts(parts, body.as_ref()),
        &args,
    )?)
}

/// The caller behind the verified access token (Synapse `get_user_by_req`).
/// Media guests are allowed: Synapse passes `allow_guest=True` on every media
/// servlet.
async fn authed_session(ctx: &Ctx, request: &HttpRequest<Bytes>) -> Result<Session> {
    crate::auth::login::authenticate(ctx, request).await
}

/// `504 M_NOT_YET_UPLOADED` — Synapse `respond_not_yet_uploaded`.
fn not_yet_uploaded() -> ApiError {
    ApiError::new(
        StatusCode::GATEWAY_TIMEOUT,
        ErrorKind::NotYetUploaded,
        "Media has not been uploaded yet",
    )
}

/// `409 M_CANNOT_OVERWRITE_MEDIA` — Synapse's async-upload lock loser and
/// `verify_can_upload`'s "already has content".
fn cannot_overwrite_media() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ErrorKind::CannotOverwriteMedia,
        "Media ID already has content",
    )
}

/// Synapse's `NotFoundError` response (`_base.respond_404`): plain 404 with
/// `M_NOT_FOUND`.
fn media_missing() -> ApiError {
    ApiError::not_found("Not found")
}

/// `400 M_UNKNOWN` — the bytes are not something the thumbnailer can decode.
fn cannot_thumbnail() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorKind::Unknown,
        "Cannot generate thumbnails for this file",
    )
}

/// `M_TOO_LARGE` for content the thumbnailer refuses to decode: `413` for
/// local content, `502` for remote content.
fn too_large_to_thumbnail(status: StatusCode) -> ApiError {
    ApiError::new(
        status,
        ErrorKind::TooLarge,
        "Content is too large to thumbnail",
    )
}

/// `403` `M_LIMIT_EXCEEDED` with `info_uri` / `can_upgrade` — Synapse
/// `UserLimitExceededError`. Ruma's standard body has nowhere to put the two
/// extra fields, so the body is the spec's JSON directly.
fn user_limit_exceeded(limit: &shitpost_core::config::MediaUploadLimit) -> ApiError {
    let mut body = json!({
        "errcode": "M_LIMIT_EXCEEDED",
        "error": "Media upload limit exceeded",
        "can_upgrade": limit.can_upgrade,
    });
    if let Some(info_uri) = &limit.info_uri {
        body["info_uri"] = json!(info_uri);
    }
    ApiError(RumaError::new(StatusCode::FORBIDDEN, ErrorBody::Json(body)))
}

/// `429 M_LIMIT_EXCEEDED` for the rate limiter.
fn limit_exceeded(retry_after: Option<Duration>) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        ErrorKind::LimitExceeded({
            let mut data = ruma::api::error::LimitExceededErrorData::new();
            data.retry_after = retry_after.map(RetryAfter::Delay);
            data
        }),
        "Too Many Requests",
    )
}

/// Map a repository error onto the one error type.
fn db_error(error: DbErr) -> ApiError {
    match &error {
        DbErr::RecordNotFound(message) => ApiError::not_found(message.clone()),
        DbErr::RecordNotUpdated => cannot_overwrite_media(),
        other => ApiError::internal_error(other.to_string()),
    }
}

/// Truncate an upload filename to 255 bytes on a UTF-8 boundary.
fn cap_filename(name: &str) -> String {
    const MAX: usize = 255;
    let mut end = name.len().min(MAX);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_owned()
}

fn duration_ms(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn ms(timestamp: i64) -> MilliSecondsSinceUnixEpoch {
    MilliSecondsSinceUnixEpoch(UInt::try_from(timestamp.max(0) as u64).unwrap_or(UInt::MAX))
}
