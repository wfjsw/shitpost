//! Inbound federation media (`GET /_matrix/federation/v1/media/...`) and the
//! outbound client used to fill the remote media cache.
//!
//! The specification paths carry no origin: a server asks *this* server for a
//! media id, so a local row is served first. A miss falls back to a cached
//! remote row with that id (the C/S read path fetched it from its origin). The
//! coordinator owns the route; this module owns the payload.
//!
//! The success body is RFC 2046 `multipart/mixed` with exactly two parts: an
//! empty JSON metadata object, then the bytes with their own `Content-Type`
//! (and `Content-Disposition` when the media has an upload name). See the
//! Server-Server API, "Content Repository". A `Location` header in the second
//! part is a redirect to fetch instead of caching.
//!
//! Errors follow the same section: unknown/quarantined/expired media is `404`;
//! content above `max_upload_size` is `502 M_TOO_LARGE`; a still-pending upload
//! that outlasts `timeout_ms` is `504 M_NOT_YET_UPLOADED`. Thumbnail geometry
//! is required and must be an integer (`400`).

use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{StatusCode, header};
use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView};
use ruma::api::error::ErrorKind;
use ruma::http_headers::{ContentDisposition, ContentDispositionType};
use shitpost_cluster::federation::FederationVerifier;
use shitpost_cluster::signer::FederationSigner;
use shitpost_core::types::{LocalMedia, ThumbnailInfo};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{auth::now_ms, media as media_repo};
use shitpost_data::sea_orm::DbErr;

use crate::Ctx;
use crate::media::sha256_hex;
use crate::media::store::{content_key, thumbnail_key};

/// Synapse `media/_base.py` `DEFAULT_MAX_TIMEOUT_MS`.
const DEFAULT_TIMEOUT_MS: u64 = 20_000;

/// Synapse `media/_base.py` `MAXIMUM_ALLOWED_MAX_TIMEOUT_MS`.
const MAXIMUM_ALLOWED_MAX_TIMEOUT_MS: u64 = 60_000;

/// Synapse `Thumbnailer.MAX_PIXELS`: refuse to decode absurdly large images.
const MAX_PIXELS: u64 = 1024 * 1024 * 35;

/// The bytes part of the multipart body plus the headers that describe it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaPart {
    pub content_type: String,
    pub content_disposition: Option<String>,
    pub bytes: Bytes,
}

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------

/// `GET /_matrix/federation/v1/media/download/{mediaId}` — getFederationMedia
///
/// Synapse: `rest/media/download_resource.py` `FederationDownloadResource`
/// (multipart body built by
/// `media/media_repository.py` `_get_multipart_response`).
pub async fn download(
    ctx: &Ctx,
    media_id: &str,
    timeout_ms: Option<u64>,
    accept: Option<&str>,
) -> Result<Response> {
    multipart_response(download_part(ctx, media_id, timeout_ms).await?, accept)
}

/// `GET /_matrix/federation/v1/media/thumbnail/{mediaId}` — getFederationMediaThumbnail
///
/// Synapse: `rest/media/thumbnail_resource.py` `ThumbnailResource` with the
/// federation multipart wrapper.
#[allow(clippy::too_many_arguments)]
pub async fn thumbnail(
    ctx: &Ctx,
    media_id: &str,
    width: Option<&str>,
    height: Option<&str>,
    method: Option<&str>,
    animated: bool,
    timeout_ms: Option<u64>,
    accept: Option<&str>,
) -> Result<Response> {
    multipart_response(
        thumbnail_part(ctx, media_id, width, height, method, animated, timeout_ms).await?,
        accept,
    )
}

// ---------------------------------------------------------------------------
// payloads
// ---------------------------------------------------------------------------

/// The download payload: the row is read once, the size is checked before
/// any bytes are loaded, and the bytes are loaded exactly once. Federation
/// paths carry no origin, so a miss falls back to any cached remote row with
/// this id.
pub async fn download_part(
    ctx: &Ctx,
    media_id: &str,
    timeout_ms: Option<u64>,
) -> Result<MediaPart> {
    let info = match local_media_info(ctx, media_id, timeout_ms).await {
        Ok(info) => info,
        Err(error) if error.0.status_code == StatusCode::NOT_FOUND => {
            return match remote_cached_download(ctx, media_id).await? {
                Some(part) => Ok(part),
                None => Err(error),
            };
        }
        Err(error) => return Err(error),
    };
    ensure_servable(
        ctx,
        info.media_length,
        StatusCode::BAD_GATEWAY,
        "Content is too large to serve",
    )?;
    touch(ctx, media_id).await?;

    let sha = info.sha256.as_deref().ok_or_else(media_missing)?;
    let bytes = ctx
        .objects
        .get(&content_key(sha))
        .await?
        .ok_or_else(media_missing)?;
    Ok(MediaPart {
        content_type: content_type(&info),
        content_disposition: content_disposition(info.upload_name.as_deref()),
        bytes,
    })
}

/// The thumbnail payload. Selection is a pure function of the stored rows and
/// the requested geometry/method; generation only runs when nothing matches.
pub async fn thumbnail_part(
    ctx: &Ctx,
    media_id: &str,
    width: Option<&str>,
    height: Option<&str>,
    method: Option<&str>,
    animated: bool,
    timeout_ms: Option<u64>,
) -> Result<MediaPart> {
    let width = parse_dimension("width", width)?;
    let height = parse_dimension("height", height)?;
    let method = parse_method(method)?;

    // Synapse requests `image/webp` for animated thumbnails and `image/png`
    // otherwise. Download Accept is forwarded from the client; thumbnails keep
    // this fixed preference.
    let desired_type = if animated { "image/webp" } else { "image/png" };

    let info = match local_media_info(ctx, media_id, timeout_ms).await {
        Ok(info) => info,
        Err(error) if error.0.status_code == StatusCode::NOT_FOUND => {
            return match remote_cached_thumbnail(ctx, media_id, width, height, method, desired_type)
                .await?
            {
                Some(part) => Ok(part),
                None => Err(error),
            };
        }
        Err(error) => return Err(error),
    };
    ensure_servable(
        ctx,
        info.media_length,
        StatusCode::PAYLOAD_TOO_LARGE,
        "Content is too large to thumbnail",
    )?;
    touch(ctx, media_id).await?;

    let stored = media_repo::get_local_media_thumbnails(&ctx.database, media_id)
        .await
        .map_err(db_error)?;
    let candidates: Vec<_> = stored.iter().map(Candidate::from_info).collect();
    if let Some(picked) = select_thumbnail(width, height, method, desired_type, &candidates) {
        let key = thumbnail_key(media_id, picked.width, picked.height, &picked.method);
        if let Some(bytes) = ctx.objects.get(&key).await? {
            return Ok(MediaPart {
                content_type: picked.thumbnail_type.clone(),
                content_disposition: None,
                bytes,
            });
        }
        // A row whose bytes vanished: fall through and regenerate, as Synapse
        // does after a partial disk cleanup.
    }

    let sha = info.sha256.as_deref().ok_or_else(media_missing)?;
    let source = ctx
        .objects
        .get(&content_key(sha))
        .await?
        .ok_or_else(media_missing)?;
    let generated = generate(&source, width, height, method, desired_type)
        .map_err(|failure| thumbnail_failure(failure, StatusCode::PAYLOAD_TOO_LARGE))?;

    let key = thumbnail_key(media_id, width, height, method);
    ctx.objects.put(&key, &generated).await?;
    let length = i32::try_from(generated.len()).unwrap_or(i32::MAX);
    media_repo::store_local_thumbnail(
        &ctx.database,
        media_id,
        i32::try_from(width).unwrap_or(0),
        i32::try_from(height).unwrap_or(0),
        desired_type,
        method,
        length,
    )
    .await
    .map_err(db_error)?;

    Ok(MediaPart {
        content_type: desired_type.to_owned(),
        content_disposition: None,
        bytes: Bytes::from(generated),
    })
}

// ---------------------------------------------------------------------------
// multipart framing
// ---------------------------------------------------------------------------

/// One negotiated `Accept` range. `q == 0` excludes the type.
pub(crate) struct AcceptRange {
    media_type: String,
    q: f32,
}

/// Parse an `Accept` header into ranges. Only the type and `q` parameter
/// matter; other parameters are ignored.
pub(crate) fn accept_ranges(accept: Option<&str>) -> Vec<AcceptRange> {
    let Some(accept) = accept else {
        return Vec::new();
    };
    let mut ranges = Vec::new();
    for entry in accept.split(',') {
        let mut params = entry.split(';');
        let media_type = params
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if media_type.is_empty() {
            continue;
        }
        let mut q = 1.0f32;
        for param in params {
            if let Some(value) = param.trim().strip_prefix("q=") {
                q = value.trim().parse().unwrap_or(1.0);
            }
        }
        ranges.push(AcceptRange {
            media_type,
            q: q.clamp(0.0, 1.0),
        });
    }
    ranges
}

/// Does `media_type` match a live range? `type/*` and `*/*` are wildcards.
pub(crate) fn acceptable(ranges: &[AcceptRange], media_type: &str) -> bool {
    let media_type = media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let (kind, subtype) = match media_type.split_once('/') {
        Some(parts) => parts,
        None => (media_type.as_str(), ""),
    };
    ranges.iter().any(|range| {
        if range.q <= 0.0 {
            return false;
        }
        let (range_kind, range_subtype) = match range.media_type.split_once('/') {
            Some(parts) => parts,
            None => (range.media_type.as_str(), ""),
        };
        range_kind == "*"
            || (range_kind == kind && (range_subtype == "*" || range_subtype == subtype))
    })
}

/// Pick the parts of the response `accept` allows. No `Accept` header (or an
/// empty one) means the caller takes the whole multipart body; `multipart/mixed`
/// likewise accepts every part. Returns `(metadata, bytes)`.
fn select_parts(accept: Option<&str>, content_type: &str) -> (bool, bool) {
    let ranges = accept_ranges(accept);
    if ranges.is_empty() {
        return (true, true);
    }
    if ranges
        .iter()
        .any(|range| range.q > 0.0 && range.media_type == "multipart/mixed")
    {
        return (true, true);
    }
    (
        acceptable(&ranges, "application/json"),
        acceptable(&ranges, content_type),
    )
}

/// Frame the negotiated parts as the specification's `multipart/mixed` body.
/// The metadata part is the empty object; the boundary is unquoted and safe as
/// a header parameter. Parts keep the specification's order (metadata, bytes).
fn multipart_body(boundary: &str, part: &MediaPart, metadata: bool, bytes: bool) -> Vec<u8> {
    let boundary = boundary.as_bytes();
    let mut body = Vec::with_capacity(part.bytes.len() + 192);

    if metadata {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary);
        body.extend_from_slice(b"\r\nContent-Type: application/json\r\n\r\n{}\r\n");
    }

    if bytes {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary);
        body.extend_from_slice(b"\r\nContent-Type: ");
        body.extend_from_slice(part.content_type.as_bytes());
        if let Some(disposition) = &part.content_disposition {
            body.extend_from_slice(b"\r\nContent-Disposition: ");
            body.extend_from_slice(disposition.as_bytes());
        }
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(&part.bytes);
        body.extend_from_slice(b"\r\n");
    }

    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary);
    body.extend_from_slice(b"--\r\n");
    body
}

fn multipart_response(part: MediaPart, accept: Option<&str>) -> Result<Response> {
    let (metadata, bytes) = select_parts(accept, &part.content_type);
    if !metadata && !bytes {
        return Err(bad_gateway("Could not negotiate a media type"));
    }
    let boundary = new_boundary();
    let body = multipart_body(&boundary, &part, metadata, bytes);
    http::Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/mixed; boundary={boundary}"),
        )
        .header(header::VARY, "Accept")
        .body(Body::from(body))
        .map_err(|error| ApiError::internal_error(error.to_string()))
}

/// A boundary is `shitpost-` plus 128 random bits. Hex is a legal RFC 2046
/// boundary character set, so the parameter needs no quoting.
fn new_boundary() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        bytes = (now_ms() as u128).to_be_bytes();
    }
    format!("shitpost-{:032x}", u128::from_be_bytes(bytes))
}

// ---------------------------------------------------------------------------
// request validation
// ---------------------------------------------------------------------------

/// Synapse `parse_integer(..., required=True)`: missing is `400 M_MISSING_PARAM`
/// and a non-integer (or negative) value is `400`.
fn parse_dimension(name: &str, raw: Option<&str>) -> Result<u32> {
    let raw = raw.ok_or_else(|| ApiError::missing_param(format!("Missing {name} parameter")))?;
    let value: i64 = raw
        .parse()
        .map_err(|_| ApiError::invalid_param(format!("{name} must be an integer")))?;
    u32::try_from(value)
        .map_err(|_| ApiError::invalid_param(format!("{name} must be a positive integer")))
}

/// The method defaults to `scale` and is part of the geometry match; anything
/// else cannot select or generate a thumbnail.
fn parse_method(method: Option<&str>) -> Result<&'static str> {
    match method.unwrap_or("scale") {
        "crop" => Ok("crop"),
        "scale" => Ok("scale"),
        other => Err(ApiError::invalid_param(format!(
            "Invalid thumbnail method: {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// stored thumbnail selection (Synapse `_select_thumbnail`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    width: u32,
    height: u32,
    method: String,
    thumbnail_type: String,
    length: i64,
}

impl Candidate {
    fn from_info(info: &ThumbnailInfo) -> Self {
        Self {
            width: u32::try_from(info.width).unwrap_or(0),
            height: u32::try_from(info.height).unwrap_or(0),
            method: info.method.clone(),
            thumbnail_type: info.thumbnail_type.clone(),
            length: info.length.unwrap_or(0),
        }
    }
}

/// The quality-tuple sort from Synapse's `_select_thumbnail`: crop first
/// prefers covers, then the nearest leftover; both branches prefer the closer
/// geometry, the requested content type, and the smaller file. Ties keep the
/// earlier row.
fn select_thumbnail<'a>(
    desired_width: u32,
    desired_height: u32,
    desired_method: &str,
    desired_type: &str,
    candidates: &'a [Candidate],
) -> Option<&'a Candidate> {
    let d_w = i64::from(desired_width);
    let d_h = i64::from(desired_height);

    if desired_method == "crop" {
        let mut near = Vec::new();
        let mut far = Vec::new();
        for (index, info) in candidates.iter().enumerate() {
            if info.method != "crop" {
                continue;
            }
            let t_w = i64::from(info.width);
            let t_h = i64::from(info.height);
            let entry = (
                (d_w * t_h - d_h * t_w).abs(),
                !(d_w <= t_w && d_h <= t_h) as i64,
                ((d_w - t_w) * (d_h - t_h)).abs(),
                info.thumbnail_type != desired_type,
                info.length,
                index,
            );
            if t_w >= d_w || t_h >= d_h {
                near.push(entry);
            } else {
                far.push(entry);
            }
        }
        return near
            .iter()
            .min_by_key(|entry| (entry.0, entry.1, entry.2, entry.3, entry.4))
            .or_else(|| {
                far.iter()
                    .min_by_key(|entry| (entry.0, entry.1, entry.2, entry.3, entry.4))
            })
            .map(|entry| &candidates[entry.5]);
    }

    if desired_method == "scale" {
        let mut near = Vec::new();
        let mut far = Vec::new();
        for (index, info) in candidates.iter().enumerate() {
            if info.method != "scale" {
                continue;
            }
            let t_w = i64::from(info.width);
            let t_h = i64::from(info.height);
            let entry = (
                ((d_w - t_w) * (d_h - t_h)).abs(),
                info.thumbnail_type != desired_type,
                info.length,
                index,
            );
            if t_w >= d_w || t_h >= d_h {
                near.push(entry);
            } else {
                far.push(entry);
            }
        }
        return near
            .iter()
            .min_by_key(|entry| (entry.0, entry.1, entry.2))
            .or_else(|| far.iter().min_by_key(|entry| (entry.0, entry.1, entry.2)))
            .map(|entry| &candidates[entry.3]);
    }

    None
}

// ---------------------------------------------------------------------------
// generation (Synapse `Thumbnailer.crop` / `scale`)
// ---------------------------------------------------------------------------

fn crop(source: &DynamicImage, width: u32, height: u32) -> DynamicImage {
    let (src_w, src_h) = source.dimensions();
    if src_w == 0 || src_h == 0 || width == 0 || height == 0 {
        return source.clone();
    }
    let scale = f64::max(
        f64::from(width) / f64::from(src_w),
        f64::from(height) / f64::from(src_h),
    );
    let new_w = ((f64::from(src_w) * scale).round() as u32).max(width);
    let new_h = ((f64::from(src_h) * scale).round() as u32).max(height);
    let resized = source.resize_exact(new_w, new_h, FilterType::Lanczos3);
    resized.crop_imm((new_w - width) / 2, (new_h - height) / 2, width, height)
}

fn scale(source: &DynamicImage, width: u32, height: u32) -> DynamicImage {
    let (src_w, src_h) = source.dimensions();
    if src_w == 0 || src_h == 0 || width == 0 || height == 0 {
        return source.clone();
    }
    source.resize(width.min(src_w), height.min(src_h), FilterType::Lanczos3)
}

fn encode(image: &DynamicImage, desired_type: &str) -> Option<Vec<u8>> {
    let format = match desired_type {
        "image/jpeg" | "image/jpg" => image::ImageFormat::Jpeg,
        "image/gif" => image::ImageFormat::Gif,
        "image/webp" => image::ImageFormat::WebP,
        "image/png" => image::ImageFormat::Png,
        _ => return None,
    };
    let mut bytes = Vec::new();
    image
        .write_to(&mut std::io::Cursor::new(&mut bytes), format)
        .ok()?;
    Some(bytes)
}

fn generate(
    bytes: &[u8],
    width: u32,
    height: u32,
    method: &str,
    desired_type: &str,
) -> Result<Vec<u8>, crate::media::thumbnail::ThumbnailFailure> {
    use crate::media::thumbnail::ThumbnailFailure;

    crate::media::thumbnail::header_within_pixel_limit(bytes)?;
    let source = image::load_from_memory(bytes).map_err(|_| ThumbnailFailure::Undecodable)?;
    let (src_w, src_h) = source.dimensions();
    if u64::from(src_w) * u64::from(src_h) > MAX_PIXELS {
        return Err(ThumbnailFailure::TooLarge);
    }
    let transformed = match method {
        "crop" => crop(&source, width, height),
        "scale" => scale(&source, width, height),
        _ => return Err(ThumbnailFailure::Undecodable),
    };
    encode(&transformed, desired_type).ok_or(ThumbnailFailure::Undecodable)
}

// ---------------------------------------------------------------------------
// row, size and timeout plumbing
// ---------------------------------------------------------------------------

/// Synapse `get_local_media_info`: unknown, quarantined and expired rows are
/// `404`; a pending row waits up to `timeout_ms` (capped) and then `504`s.
async fn local_media_info(
    ctx: &Ctx,
    media_id: &str,
    timeout_ms: Option<u64>,
) -> Result<LocalMedia> {
    let wait = timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .min(MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);
    let wait_until = now_ms() + i64::try_from(wait).unwrap_or(i64::MAX);
    let expires_after = duration_ms(ctx.config.media.unused_expiration_time);

    loop {
        let info = media_repo::get_local_media(&ctx.database, media_id)
            .await
            .map_err(db_error)?
            .ok_or_else(media_missing)?;

        if info.quarantined_by.is_some() {
            return Err(media_missing());
        }
        if info.media_length.is_some() {
            return Ok(info);
        }

        if info.created_ts.unwrap_or(0) < now_ms() - expires_after {
            return Err(media_missing());
        }
        if now_ms() >= wait_until {
            return Err(not_yet_uploaded());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The size gate runs before any bytes are read. `media_length` is only absent
/// on a pending row, which `local_media_info` already rejected.
fn ensure_servable(
    ctx: &Ctx,
    media_length: Option<i64>,
    status: StatusCode,
    message: &str,
) -> Result<()> {
    if media_length.unwrap_or(0).max(0) as u64 > ctx.config.media.max_upload_size {
        return Err(ApiError::new(status, ErrorKind::TooLarge, message));
    }
    Ok(())
}

/// `400 M_UNKNOWN` — the bytes are not something the thumbnailer can decode.
fn cannot_thumbnail() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorKind::Unknown,
        "Cannot generate thumbnails for this file",
    )
}

/// Map a generator failure: pixel overflow gets `status` (`413` local, `502`
/// remote), undecodable bytes are always a `400`.
fn thumbnail_failure(
    failure: crate::media::thumbnail::ThumbnailFailure,
    status: StatusCode,
) -> ApiError {
    match failure {
        crate::media::thumbnail::ThumbnailFailure::TooLarge => ApiError::new(
            status,
            ErrorKind::TooLarge,
            "Content is too large to thumbnail",
        ),
        crate::media::thumbnail::ThumbnailFailure::Undecodable => cannot_thumbnail(),
    }
}

async fn touch(ctx: &Ctx, media_id: &str) -> Result<()> {
    media_repo::update_cached_last_access_time(&ctx.database, &[media_id.to_owned()], &[], now_ms())
        .await
        .map_err(db_error)
}

fn content_type(info: &LocalMedia) -> String {
    info.media_type
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned()
}

fn content_disposition(upload_name: Option<&str>) -> Option<String> {
    upload_name.map(|name| {
        ContentDisposition::new(ContentDispositionType::Inline)
            .with_filename(Some(name.to_owned()))
            .to_string()
    })
}

fn not_yet_uploaded() -> ApiError {
    ApiError::new(
        StatusCode::GATEWAY_TIMEOUT,
        ErrorKind::NotYetUploaded,
        "Content has not yet been uploaded",
    )
}

fn media_missing() -> ApiError {
    ApiError::not_found("Not found")
}

fn db_error(error: DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}

fn duration_ms(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

// ---------------------------------------------------------------------------
// Outbound federation: fetching and caching remote media
// ---------------------------------------------------------------------------
//
// A C/S media request names an origin and an id. The bytes are fetched from the
// origin's federation media endpoints, signed with this server's key, and kept
// in the shared `remote_media_cache*` tables plus the content-addressed byte
// store. Quarantine, lifetime, the authenticated-media freeze and every wire
// error are decided here so the C/S serve path only formats a response.

/// A remote payload: bytes plus the metadata that describes them.
pub(crate) struct RemotePart {
    pub content_type: String,
    pub upload_name: Option<String>,
    pub bytes: Bytes,
}

/// The verifier used for outbound signed GETs.
pub(crate) fn verifier(ctx: &Ctx) -> Result<FederationVerifier> {
    let cluster = ctx
        .cluster
        .as_ref()
        .ok_or_else(|| ApiError::internal_error("no cluster"))?;
    Ok(FederationVerifier::new(
        ctx.http.clone(),
        cluster.directory().clone(),
        ctx.config.server_name.to_string(),
        cluster.config().federation_allowlist.clone(),
        cluster.config().federation_insecure,
    ))
}

/// This server's federation signer.
pub(crate) fn signer(ctx: &Ctx) -> Result<&dyn FederationSigner> {
    ctx.signer
        .as_deref()
        .ok_or_else(|| ApiError::internal_error("no federation signer"))
}

/// The suffix and Accept header of a federation media request.
enum Fetch<'a> {
    Download {
        accept: Option<&'a str>,
    },
    Thumbnail {
        width: u32,
        height: u32,
        method: &'a str,
        animated: bool,
    },
}

impl Fetch<'_> {
    fn uri(&self, media_id: &str, timeout_ms: u64) -> String {
        match self {
            Self::Download { .. } => {
                format!("/_matrix/federation/v1/media/download/{media_id}?timeout_ms={timeout_ms}")
            }
            Self::Thumbnail {
                width,
                height,
                method,
                animated,
            } => {
                let mut uri = format!(
                    "/_matrix/federation/v1/media/thumbnail/{media_id}?width={width}&height={height}&method={method}&timeout_ms={timeout_ms}"
                );
                if *animated {
                    uri.push_str("&animated=true");
                }
                uri
            }
        }
    }

    fn accept(&self) -> String {
        match self {
            Self::Download { accept } => match accept.map(str::trim).filter(|a| !a.is_empty()) {
                Some(accept) => format!("{accept}, multipart/mixed;q=0.9"),
                None => "multipart/mixed, application/octet-stream;q=0.9, */*;q=0.1".to_owned(),
            },
            Self::Thumbnail { animated: true, .. } => {
                "multipart/mixed, image/webp, image/png;q=0.9, image/*;q=0.8".to_owned()
            }
            Self::Thumbnail { .. } => {
                "multipart/mixed, image/png, image/webp;q=0.9, image/*;q=0.8".to_owned()
            }
        }
    }
}

/// Fetch a remote download, using and refreshing the cache.
pub(crate) async fn remote_download(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
    accept: Option<&str>,
    timeout: Duration,
    authenticated: bool,
) -> Result<RemotePart> {
    let ranges = accept_ranges(accept);
    if let Some(part) = cached_media(ctx, origin, media_id, authenticated).await? {
        let serves = ranges.is_empty()
            || acceptable(&ranges, &part.content_type)
            || acceptable(&ranges, "application/octet-stream");
        if serves {
            return Ok(part);
        }
    }
    let part = fetch(ctx, origin, media_id, Fetch::Download { accept }, timeout).await?;
    if !ranges.is_empty()
        && !acceptable(&ranges, &part.content_type)
        && !acceptable(&ranges, "application/octet-stream")
    {
        return Err(not_acceptable(&part.content_type));
    }
    store_media(ctx, origin, media_id, &part, authenticated).await?;
    Ok(part)
}

/// Fetch a remote thumbnail, using and refreshing the cache. The parent
/// content is cached first so the entry has metadata and can be served as a
/// download too.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn remote_thumbnail(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
    width: u32,
    height: u32,
    method: &str,
    animated: bool,
    timeout: Duration,
    authenticated: bool,
) -> Result<RemotePart> {
    let desired_type = if animated { "image/webp" } else { "image/png" };

    let _media = remote_download(ctx, origin, media_id, None, timeout, authenticated).await?;
    if let Some(part) = cached_thumbnail(
        ctx,
        origin,
        media_id,
        width,
        height,
        method,
        desired_type,
        authenticated,
    )
    .await?
    {
        return Ok(part);
    }

    let fetch = Fetch::Thumbnail {
        width,
        height,
        method,
        animated,
    };
    let part = fetch_remote(ctx, origin, media_id, &fetch, timeout).await?;
    let length = check_size(ctx, &part)?;
    let key = remote_thumbnail_key(origin, media_id, width, height, method);
    ctx.objects.put(&key, &part.bytes).await?;
    media_repo::store_remote_media_thumbnail(
        &ctx.database,
        origin,
        media_id,
        &key,
        i32::try_from(width).unwrap_or(i32::MAX),
        i32::try_from(height).unwrap_or(i32::MAX),
        &part.content_type,
        method,
        length,
    )
    .await
    .map_err(db_error)?;
    touch_remote(ctx, origin, media_id).await?;
    Ok(part)
}

/// A cached download, when the row is present, live, unquarantined, allowed
/// for this endpoint class and its bytes still exist.
async fn cached_media(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
    authenticated: bool,
) -> Result<Option<RemotePart>> {
    let Some(row) = live_row(ctx, origin, media_id).await? else {
        return Ok(None);
    };
    authenticated_gate(ctx, row.authenticated, authenticated)?;
    ensure_servable(
        ctx,
        row.media_length,
        StatusCode::BAD_GATEWAY,
        "Content is too large to serve",
    )?;
    let Some(sha) = row.sha256.as_deref() else {
        return Ok(None);
    };
    let Some(bytes) = ctx.objects.get(&content_key(sha)).await? else {
        return Ok(None);
    };
    touch_remote(ctx, origin, media_id).await?;
    Ok(Some(RemotePart {
        content_type: row
            .media_type
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_owned()),
        upload_name: row.upload_name,
        bytes,
    }))
}

/// A cached thumbnail selected the same way Synapse selects a stored one.
#[allow(clippy::too_many_arguments)]
async fn cached_thumbnail(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
    width: u32,
    height: u32,
    method: &str,
    desired_type: &str,
    authenticated: bool,
) -> Result<Option<RemotePart>> {
    let Some(row) = live_row(ctx, origin, media_id).await? else {
        return Ok(None);
    };
    authenticated_gate(ctx, row.authenticated, authenticated)?;
    ensure_servable(
        ctx,
        row.media_length,
        StatusCode::BAD_GATEWAY,
        "Content is too large to thumbnail",
    )?;

    let stored = media_repo::get_remote_media_thumbnails(&ctx.database, origin, media_id)
        .await
        .map_err(db_error)?;
    let candidates: Vec<_> = stored.iter().map(Candidate::from_info).collect();
    let Some(picked) = select_thumbnail(width, height, method, desired_type, &candidates) else {
        return Ok(None);
    };
    let picked_width = picked.width;
    let picked_height = picked.height;
    let key = remote_thumbnail_key(
        origin,
        media_id,
        picked_width,
        picked_height,
        &picked.method,
    );
    let Some(bytes) = ctx.objects.get(&key).await? else {
        return Ok(None);
    };
    touch_remote(ctx, origin, media_id).await?;
    Ok(Some(RemotePart {
        content_type: picked.thumbnail_type.clone(),
        upload_name: None,
        bytes,
    }))
}

/// Read the row, rejecting quarantined media and purging entries past
/// `remote_media_lifetime`.
async fn live_row(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
) -> Result<Option<media_repo::RemoteMediaRow>> {
    let Some(row) = media_repo::get_cached_remote_media_row(&ctx.database, origin, media_id)
        .await
        .map_err(db_error)?
    else {
        return Ok(None);
    };
    if row.quarantined_by.is_some() {
        return Err(media_missing());
    }
    let expired = ctx
        .config
        .media
        .remote_media_lifetime
        .is_some_and(|lifetime| row.created_ts.unwrap_or(0) < now_ms() - duration_ms(lifetime));
    if expired {
        purge(ctx, &row).await?;
        return Ok(None);
    }
    Ok(Some(row))
}

/// Drop a stale cache entry and every byte it references.
async fn purge(ctx: &Ctx, row: &media_repo::RemoteMediaRow) -> Result<()> {
    // Objects are content-addressed and shared with local uploads/cache hits;
    // deleting the row must not remove bytes another row still points at.
    for info in
        media_repo::get_remote_media_thumbnails(&ctx.database, &row.media_origin, &row.media_id)
            .await
            .map_err(db_error)?
    {
        let key = remote_thumbnail_key(
            &row.media_origin,
            &row.media_id,
            u32::try_from(info.width).unwrap_or(0),
            u32::try_from(info.height).unwrap_or(0),
            &info.method,
        );
        ctx.objects.delete(&key).await?;
    }
    media_repo::delete_remote_media(&ctx.database, &row.media_origin, &row.media_id)
        .await
        .map_err(db_error)
}

/// `406` — the client's `Accept` allows neither the fetched representation
/// nor a raw-octet relabel.
fn not_acceptable(media_type: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_ACCEPTABLE,
        ErrorKind::Unknown,
        format!("Cannot serve {media_type}"),
    )
}

/// Check the size limit, returning the stored length.
fn check_size(ctx: &Ctx, part: &RemotePart) -> Result<i32> {
    if u64::try_from(part.bytes.len()).unwrap_or(u64::MAX) > ctx.config.media.max_upload_size {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::TooLarge,
            "Remote content is too large",
        ));
    }
    Ok(i32::try_from(part.bytes.len()).unwrap_or(i32::MAX))
}

/// Write the bytes and the cache row. A concurrent fetcher that won the
/// unique key is fine: this request still has bytes to serve.
async fn store_media(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
    part: &RemotePart,
    authenticated: bool,
) -> Result<()> {
    let length = check_size(ctx, part)?;
    let sha = sha256_hex(&part.bytes);
    let key = content_key(&sha);
    ctx.objects.put(&key, &part.bytes).await?;
    let result = media_repo::store_cached_remote_media(
        &ctx.database,
        origin,
        media_id,
        &part.content_type,
        length,
        now_ms(),
        part.upload_name.as_deref(),
        &key,
        Some(&sha),
        authenticated,
    )
    .await;
    if let Err(error) = result {
        let exists = media_repo::get_cached_remote_media_row(&ctx.database, origin, media_id)
            .await
            .map_err(db_error)?
            .is_some();
        if !exists {
            return Err(db_error(error));
        }
    }
    Ok(())
}

async fn touch_remote(ctx: &Ctx, origin: &str, media_id: &str) -> Result<()> {
    media_repo::update_cached_last_access_time(
        &ctx.database,
        &[],
        &[(origin.to_owned(), media_id.to_owned())],
        now_ms(),
    )
    .await
    .map_err(db_error)
}

async fn fetch(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
    spec: Fetch<'_>,
    timeout: Duration,
) -> Result<RemotePart> {
    fetch_remote(ctx, origin, media_id, &spec, timeout).await
}

async fn fetch_remote(
    ctx: &Ctx,
    origin: &str,
    media_id: &str,
    spec: &Fetch<'_>,
    timeout: Duration,
) -> Result<RemotePart> {
    if !valid_media_id(media_id) {
        return Err(media_missing());
    }
    let wait = u64::try_from(timeout.as_millis())
        .unwrap_or(MAXIMUM_ALLOWED_MAX_TIMEOUT_MS)
        .min(MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);
    let uri = spec.uri(media_id, wait);
    let accept = spec.accept();
    let (status, body) = verifier(ctx)?
        .signed_get(signer(ctx)?, origin, &uri, Some(&accept))
        .await
        .map_err(|error| bad_gateway(error.to_string()))?;

    if status == 200 {
        let scheme = if ctx.config.cluster.federation_insecure {
            "http"
        } else {
            "https"
        };
        parse_response(ctx, &format!("{scheme}://{origin}/"), &body, &accept).await
    } else {
        Err(status_error(status))
    }
}

/// Parse the two-part multipart body (or a lenient raw body), following a
/// `Location` instead of caching when the second part is a redirect.
async fn parse_response(ctx: &Ctx, base: &str, body: &[u8], accept: &str) -> Result<RemotePart> {
    let Some(part) = parse_multipart(body) else {
        return Ok(RemotePart {
            content_type: "application/octet-stream".to_owned(),
            upload_name: None,
            bytes: Bytes::copy_from_slice(body),
        });
    };
    if let Some(location) = header(&part.headers, "location") {
        return fetch_location(ctx, base, location, accept).await;
    }
    Ok(RemotePart {
        content_type: header(&part.headers, "content-type")
            .filter(|value| !value.is_empty())
            .unwrap_or("application/octet-stream")
            .to_owned(),
        upload_name: content_disposition_filename(&part.headers),
        bytes: part.body,
    })
}

async fn fetch_location(ctx: &Ctx, base: &str, location: &str, accept: &str) -> Result<RemotePart> {
    let base = reqwest::Url::parse(base)
        .map_err(|error| bad_gateway(format!("invalid base URL: {error}")))?;
    let parsed = base
        .join(location)
        .map_err(|error| bad_gateway(format!("invalid redirect URL: {error}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(bad_gateway("invalid redirect scheme"));
    }
    let response = ctx
        .http
        .get(parsed)
        .header(header::ACCEPT, accept)
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|error| bad_gateway(error.to_string()))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(status_error(status));
    }
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let upload_name = response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .and_then(disposition_filename);
    if response
        .content_length()
        .is_some_and(|length| length > ctx.config.media.max_upload_size)
    {
        return Err(bad_gateway("Content is too large"));
    }
    let mut bytes = Vec::new();
    let mut response = response;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| bad_gateway(error.to_string()))?
    {
        if bytes.len().saturating_add(chunk.len()) > ctx.config.media.max_upload_size as usize {
            return Err(bad_gateway("Content is too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(RemotePart {
        content_type,
        upload_name,
        bytes: Bytes::from(bytes),
    })
}

struct ParsedPart {
    headers: Vec<(String, String)>,
    body: Bytes,
}

/// The boundary comes from the body's first line because only status and
/// bytes cross `signed_get`; a body that does not open with `--` is raw.
fn parse_multipart(body: &[u8]) -> Option<ParsedPart> {
    if !body.starts_with(b"--") {
        return None;
    }
    let first_end = find(body, b"\r\n")?;
    let boundary = &body[2..first_end];
    if boundary.is_empty() {
        return None;
    }
    let mut next = Vec::with_capacity(boundary.len() + 4);
    next.extend_from_slice(b"\r\n--");
    next.extend_from_slice(boundary);
    next.extend_from_slice(b"\r\n");
    let start = find_from(body, &next, first_end + 2)? + next.len();
    let header_end = find_from(body, b"\r\n\r\n", start)?;
    let headers = parse_headers(&body[start..header_end]);
    let payload_start = header_end + 4;
    let mut terminator = Vec::with_capacity(boundary.len() + 4);
    terminator.extend_from_slice(b"\r\n--");
    terminator.extend_from_slice(boundary);
    let payload_end = find_from(body, &terminator, payload_start)?;
    Some(ParsedPart {
        headers,
        body: Bytes::copy_from_slice(&body[payload_start..payload_end]),
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_from(haystack, needle, 0)
}

fn find_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|index| index + from)
}

fn parse_headers(block: &[u8]) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for line in block.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    headers
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn content_disposition_filename(headers: &[(String, String)]) -> Option<String> {
    header(headers, "content-disposition").and_then(disposition_filename)
}

fn disposition_filename(value: &str) -> Option<String> {
    let mut plain = None;
    for part in value.split(';') {
        let part = part.trim();
        if let Some(encoded) = part.strip_prefix("filename*=") {
            let encoded = encoded.split_once("''").map_or(encoded, |(_, rest)| rest);
            let decoded = crate::media::percent_decode(encoded);
            if !decoded.is_empty() {
                return Some(decoded);
            }
        } else if let Some(name) = part.strip_prefix("filename=") {
            let name = name.trim().trim_matches('"');
            if !name.is_empty() {
                plain = Some(name.to_owned());
            }
        }
    }
    plain
}

fn valid_media_id(media_id: &str) -> bool {
    !media_id.is_empty()
        && media_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn status_error(status: u16) -> ApiError {
    match status {
        400 => ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Remote server could not generate a thumbnail",
        ),
        401 | 403 => ApiError::forbidden("Remote server denied the request"),
        404 => media_missing(),
        413 => ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::TooLarge,
            "Content is too large to thumbnail",
        ),
        429 => ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorKind::LimitExceeded(ruma::api::error::LimitExceededErrorData::new()),
            "Remote server is rate limiting requests",
        ),
        502 => ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::TooLarge,
            "Remote content is too large",
        ),
        504 => not_yet_uploaded(),
        _ => bad_gateway(format!("Remote server returned {status}")),
    }
}

fn bad_gateway(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, ErrorKind::Unknown, message)
}

/// Synapse `get_local_media`'s MSC3916 gate, shared with the C/S serve path.
pub(crate) fn authenticated_gate(
    ctx: &Ctx,
    authenticated: bool,
    allow_authenticated: bool,
) -> Result<()> {
    if ctx.config.media.enable_authenticated_media && !allow_authenticated && authenticated {
        return Err(media_missing());
    }
    Ok(())
}

/// A remote cache row found by media id alone (inbound federation has no
/// origin in the path).
async fn cached_by_id(ctx: &Ctx, media_id: &str) -> Result<Option<media_repo::RemoteMediaRow>> {
    media_repo::get_cached_remote_media_by_id(&ctx.database, media_id)
        .await
        .map_err(db_error)
}

/// Serve a cached remote download by id, if one is live and unquarantined.
async fn remote_cached_download(ctx: &Ctx, media_id: &str) -> Result<Option<MediaPart>> {
    let Some(row) = cached_by_id(ctx, media_id).await? else {
        return Ok(None);
    };
    if row.quarantined_by.is_some() {
        return Ok(None);
    }
    ensure_servable(
        ctx,
        row.media_length,
        StatusCode::BAD_GATEWAY,
        "Content is too large to serve",
    )?;
    let Some(sha) = row.sha256.as_deref() else {
        return Ok(None);
    };
    let Some(bytes) = ctx.objects.get(&content_key(sha)).await? else {
        return Ok(None);
    };
    touch_remote(ctx, &row.media_origin, media_id).await?;
    Ok(Some(MediaPart {
        content_type: content_type_of(&row),
        content_disposition: content_disposition(row.upload_name.as_deref()),
        bytes,
    }))
}

/// Serve or generate a thumbnail for a cached remote source by id.
async fn remote_cached_thumbnail(
    ctx: &Ctx,
    media_id: &str,
    width: u32,
    height: u32,
    method: &str,
    desired_type: &str,
) -> Result<Option<MediaPart>> {
    let Some(row) = cached_by_id(ctx, media_id).await? else {
        return Ok(None);
    };
    if row.quarantined_by.is_some() {
        return Ok(None);
    }
    ensure_servable(
        ctx,
        row.media_length,
        StatusCode::BAD_GATEWAY,
        "Content is too large to thumbnail",
    )?;

    let stored =
        media_repo::get_remote_media_thumbnails(&ctx.database, &row.media_origin, media_id)
            .await
            .map_err(db_error)?;
    let candidates: Vec<_> = stored.iter().map(Candidate::from_info).collect();
    if let Some(picked) = select_thumbnail(width, height, method, desired_type, &candidates) {
        let key = remote_thumbnail_key(
            &row.media_origin,
            media_id,
            picked.width,
            picked.height,
            &picked.method,
        );
        if let Some(bytes) = ctx.objects.get(&key).await? {
            touch_remote(ctx, &row.media_origin, media_id).await?;
            return Ok(Some(MediaPart {
                content_type: picked.thumbnail_type.clone(),
                content_disposition: None,
                bytes,
            }));
        }
    }

    let Some(sha) = row.sha256.as_deref() else {
        return Ok(None);
    };
    let Some(source) = ctx.objects.get(&content_key(sha)).await? else {
        return Ok(None);
    };
    let generated = generate(&source, width, height, method, desired_type)
        .map_err(|failure| thumbnail_failure(failure, StatusCode::BAD_GATEWAY))?;

    let key = remote_thumbnail_key(&row.media_origin, media_id, width, height, method);
    ctx.objects.put(&key, &generated).await?;
    let length = i32::try_from(generated.len()).unwrap_or(i32::MAX);
    media_repo::store_remote_media_thumbnail(
        &ctx.database,
        &row.media_origin,
        media_id,
        &key,
        i32::try_from(width).unwrap_or(i32::MAX),
        i32::try_from(height).unwrap_or(i32::MAX),
        desired_type,
        method,
        length,
    )
    .await
    .map_err(db_error)?;
    touch_remote(ctx, &row.media_origin, media_id).await?;

    Ok(Some(MediaPart {
        content_type: desired_type.to_owned(),
        content_disposition: None,
        bytes: Bytes::from(generated),
    }))
}

fn content_type_of(row: &media_repo::RemoteMediaRow) -> String {
    row.media_type
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned()
}

fn remote_thumbnail_key(
    origin: &str,
    media_id: &str,
    width: u32,
    height: u32,
    method: &str,
) -> String {
    format!("thumbnails/remote/{origin}/{media_id}/{width}x{height}-{method}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errcode(error: &ApiError) -> String {
        error.errcode().as_str().to_owned()
    }

    fn candidate(width: u32, height: u32, method: &str, ty: &str, length: i64) -> Candidate {
        Candidate {
            width,
            height,
            method: method.to_owned(),
            thumbnail_type: ty.to_owned(),
            length,
        }
    }

    #[test]
    fn multipart_has_metadata_then_described_bytes() {
        let part = MediaPart {
            content_type: "image/png".to_owned(),
            content_disposition: Some("inline; filename=\"a b.png\"".to_owned()),
            bytes: Bytes::from_static(b"\x89PNG\r\n"),
        };
        let body = multipart_body("BOUNDARY", &part, true, true);
        assert_eq!(
            body,
            b"--BOUNDARY\r\nContent-Type: application/json\r\n\r\n{}\r\n\
              --BOUNDARY\r\nContent-Type: image/png\r\n\
              Content-Disposition: inline; filename=\"a b.png\"\r\n\r\n\
              \x89PNG\r\n\r\n--BOUNDARY--\r\n"
                .to_vec()
        );
    }

    #[test]
    fn multipart_omits_disposition_without_a_name() {
        let part = MediaPart {
            content_type: "application/octet-stream".to_owned(),
            content_disposition: None,
            bytes: Bytes::from_static(b"x"),
        };
        let body = multipart_body("B", &part, true, true);
        let text = String::from_utf8(body).unwrap();
        assert_eq!(text.matches("Content-Type: ").count(), 2);
        assert!(!text.contains("Content-Disposition"));
        assert!(text.ends_with("--B--\r\n"));
    }

    #[test]
    fn multipart_response_sets_a_matching_boundary() {
        let part = MediaPart {
            content_type: "text/plain".to_owned(),
            content_disposition: None,
            bytes: Bytes::from_static(b"hi"),
        };
        let response = multipart_response(part, None).unwrap();
        let value = response
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        let boundary = value.strip_prefix("multipart/mixed; boundary=").unwrap();
        assert!(boundary.starts_with("shitpost-"));
        assert_eq!(boundary.len(), "shitpost-".len() + 32);
        assert_eq!(response.headers().get(header::VARY).unwrap(), "Accept");
    }

    #[test]
    fn accept_selects_only_the_parts_the_caller_allows() {
        // No Accept, `*/*` and `multipart/mixed` all take the whole body.
        assert_eq!(select_parts(None, "image/png"), (true, true));
        assert_eq!(select_parts(Some(""), "image/png"), (true, true));
        assert_eq!(select_parts(Some("*/*"), "image/png"), (true, true));
        assert_eq!(
            select_parts(Some("multipart/mixed, image/png;q=0.8"), "image/png"),
            (true, true)
        );

        // A part the caller does not list is skipped.
        assert_eq!(
            select_parts(Some("application/json"), "image/png"),
            (true, false)
        );
        assert_eq!(select_parts(Some("image/*"), "image/png"), (false, true));
        assert_eq!(
            select_parts(Some("image/png, application/json;q=0.5"), "image/png"),
            (true, true)
        );
        // `q=0` is an explicit refusal.
        assert_eq!(
            select_parts(Some("application/json;q=0, image/*"), "image/png"),
            (false, true)
        );
    }

    #[test]
    fn multipart_only_frames_the_negotiated_parts() {
        let part = MediaPart {
            content_type: "image/png".to_owned(),
            content_disposition: None,
            bytes: Bytes::from_static(b"x"),
        };

        let only_json = multipart_body("B", &part, true, false);
        assert_eq!(
            only_json,
            b"--B\r\nContent-Type: application/json\r\n\r\n{}\r\n--B--\r\n".to_vec()
        );

        let only_bytes = multipart_body("B", &part, false, true);
        assert_eq!(
            only_bytes,
            b"--B\r\nContent-Type: image/png\r\n\r\nx\r\n--B--\r\n".to_vec()
        );
    }

    #[test]
    fn unnegotiable_accept_is_a_bad_gateway() {
        let part = MediaPart {
            content_type: "image/png".to_owned(),
            content_disposition: None,
            bytes: Bytes::from_static(b"x"),
        };
        let error = multipart_response(part, Some("text/html")).unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_GATEWAY);
        assert_eq!(error.errcode().as_str(), "M_UNKNOWN");
    }

    #[tokio::test]
    async fn response_echoes_the_negotiated_headers() {
        let part = MediaPart {
            content_type: "image/png".to_owned(),
            content_disposition: None,
            bytes: Bytes::from_static(b"x"),
        };
        let response = multipart_response(part, Some("image/*")).unwrap();
        assert_eq!(response.headers().get(header::VARY).unwrap(), "Accept");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(!text.contains("application/json"));
        assert!(text.contains("Content-Type: image/png"));
    }

    #[test]
    fn dimensions_are_required_and_must_be_non_negative_integers() {
        let missing = parse_dimension("width", None).unwrap_err();
        assert_eq!(errcode(&missing), "M_MISSING_PARAM");
        assert_eq!(missing.0.status_code, StatusCode::BAD_REQUEST);

        let not_integer = parse_dimension("height", Some("12px")).unwrap_err();
        assert_eq!(errcode(&not_integer), "M_INVALID_PARAM");
        assert_eq!(not_integer.0.status_code, StatusCode::BAD_REQUEST);

        let negative = parse_dimension("width", Some("-1")).unwrap_err();
        assert_eq!(negative.0.status_code, StatusCode::BAD_REQUEST);

        assert_eq!(parse_dimension("width", Some("0")).unwrap(), 0);
        assert_eq!(parse_dimension("width", Some("640")).unwrap(), 640);
    }

    #[test]
    fn methods_default_to_scale_and_reject_anything_else() {
        assert_eq!(parse_method(None).unwrap(), "scale");
        assert_eq!(parse_method(Some("crop")).unwrap(), "crop");
        assert_eq!(parse_method(Some("scale")).unwrap(), "scale");
        let error = parse_method(Some("fit")).unwrap_err();
        assert_eq!(errcode(&error), "M_INVALID_PARAM");
    }

    #[test]
    fn crop_selection_prefers_the_closest_cover_and_ignores_scale_rows() {
        let candidates = vec![
            candidate(16, 16, "crop", "image/png", 5),
            candidate(32, 32, "crop", "image/png", 10),
            candidate(64, 64, "crop", "image/png", 20),
            candidate(32, 32, "scale", "image/png", 1),
        ];
        let picked = select_thumbnail(32, 32, "crop", "image/png", &candidates).unwrap();
        assert_eq!((picked.width, picked.height), (32, 32));
    }

    #[test]
    fn scale_selection_uses_scale_rows_and_falls_back_when_small() {
        let candidates = vec![
            candidate(32, 32, "crop", "image/png", 1),
            candidate(16, 16, "scale", "image/png", 1),
            candidate(128, 128, "scale", "image/png", 10),
        ];
        let picked = select_thumbnail(48, 48, "scale", "image/png", &candidates).unwrap();
        assert_eq!((picked.width, picked.height), (128, 128));

        // Nothing covers the box: the largest leftover still wins over nothing.
        let picked = select_thumbnail(200, 200, "scale", "image/png", &candidates).unwrap();
        assert_eq!(picked.width, 128);
    }

    #[test]
    fn selection_prefers_the_requested_content_type_on_a_tie() {
        let candidates = vec![
            candidate(32, 32, "scale", "image/gif", 1),
            candidate(32, 32, "scale", "image/png", 9),
        ];
        let picked = select_thumbnail(32, 32, "scale", "image/png", &candidates).unwrap();
        assert_eq!(picked.thumbnail_type, "image/png");
    }

    #[test]
    fn no_selection_when_the_method_has_no_rows() {
        let candidates = vec![candidate(32, 32, "crop", "image/png", 1)];
        assert!(select_thumbnail(32, 32, "scale", "image/png", &candidates).is_none());
    }

    #[test]
    fn generation_respects_the_method_and_geometry() {
        let source =
            DynamicImage::ImageRgb8(image::RgbImage::from_pixel(20, 10, image::Rgb([1, 2, 3])));
        let mut encoded = Vec::new();
        source
            .write_to(
                &mut std::io::Cursor::new(&mut encoded),
                image::ImageFormat::Png,
            )
            .unwrap();

        let generated = generate(&encoded, 8, 8, "crop", "image/png").unwrap();
        assert_eq!(
            image::load_from_memory(&generated).unwrap().dimensions(),
            (8, 8)
        );

        assert!(generate(&encoded, 8, 8, "fit", "image/png").is_err());
        assert!(generate(b"not an image", 8, 8, "scale", "image/png").is_err());
    }
}
