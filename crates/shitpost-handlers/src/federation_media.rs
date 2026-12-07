//! Inbound federation media (`GET /_matrix/federation/v1/media/...`).
//!
//! The specification paths carry no origin: a server asks *this* server for a
//! media id, so every lookup is local. The coordinator owns the route; this
//! module owns the payload.
//!
//! The success body is RFC 2046 `multipart/mixed` with exactly two parts: an
//! empty JSON metadata object, then the bytes with their own `Content-Type`
//! (and `Content-Disposition` when the media has an upload name). See the
//! Server-Server API, "Content Repository".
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
use shitpost_core::types::{LocalMedia, ThumbnailInfo};
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{auth::now_ms, media as media_repo};
use shitpost_data::sea_orm::DbErr;

use crate::Ctx;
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
pub async fn download(ctx: &Ctx, media_id: &str, timeout_ms: Option<u64>) -> Result<Response> {
    multipart_response(download_part(ctx, media_id, timeout_ms).await?)
}

/// `GET /_matrix/federation/v1/media/thumbnail/{mediaId}` — getFederationMediaThumbnail
///
/// Synapse: `rest/media/thumbnail_resource.py` `ThumbnailResource` with the
/// federation multipart wrapper.
pub async fn thumbnail(
    ctx: &Ctx,
    media_id: &str,
    width: Option<&str>,
    height: Option<&str>,
    method: Option<&str>,
    animated: bool,
    timeout_ms: Option<u64>,
) -> Result<Response> {
    multipart_response(
        thumbnail_part(ctx, media_id, width, height, method, animated, timeout_ms).await?,
    )
}

// ---------------------------------------------------------------------------
// payloads
// ---------------------------------------------------------------------------

/// The download payload: the row is read once, the size is checked before
/// any bytes are loaded, and the bytes are loaded exactly once.
pub async fn download_part(
    ctx: &Ctx,
    media_id: &str,
    timeout_ms: Option<u64>,
) -> Result<MediaPart> {
    let info = local_media_info(ctx, media_id, timeout_ms).await?;
    ensure_servable(ctx, info.media_length, "Content is too large to serve")?;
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

    let info = local_media_info(ctx, media_id, timeout_ms).await?;
    ensure_servable(ctx, info.media_length, "Content is too large to thumbnail")?;
    touch(ctx, media_id).await?;

    // Synapse requests `image/webp` for animated thumbnails and `image/png`
    // otherwise (the Accept-header negotiation is a TODO there too).
    let desired_type = if animated { "image/webp" } else { "image/png" };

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
    let generated = generate(&source, width, height, method, desired_type).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::Unknown,
            "Cannot generate thumbnails for the requested content",
        )
    })?;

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

/// Frame one payload as the specification's `multipart/mixed` body. The
/// metadata part is always the empty object; the boundary is unquoted and
/// safe as a header parameter.
fn multipart_body(boundary: &str, part: &MediaPart) -> Vec<u8> {
    let boundary = boundary.as_bytes();
    let mut body = Vec::with_capacity(part.bytes.len() + 192);

    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary);
    body.extend_from_slice(b"\r\nContent-Type: application/json\r\n\r\n{}\r\n");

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
    body.extend_from_slice(b"\r\n--");
    body.extend_from_slice(boundary);
    body.extend_from_slice(b"--\r\n");
    body
}

fn multipart_response(part: MediaPart) -> Result<Response> {
    let boundary = new_boundary();
    let body = multipart_body(&boundary, &part);
    http::Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/mixed; boundary={boundary}"),
        )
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
) -> Option<Vec<u8>> {
    let source = image::load_from_memory(bytes).ok()?;
    let (src_w, src_h) = source.dimensions();
    if u64::from(src_w) * u64::from(src_h) > MAX_PIXELS {
        return None;
    }
    let transformed = match method {
        "crop" => crop(&source, width, height),
        "scale" => scale(&source, width, height),
        _ => return None,
    };
    encode(&transformed, desired_type)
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
fn ensure_servable(ctx: &Ctx, media_length: Option<i64>, message: &str) -> Result<()> {
    if media_length.unwrap_or(0).max(0) as u64 > ctx.config.media.max_upload_size {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::TooLarge,
            message,
        ));
    }
    Ok(())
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
        let body = multipart_body("BOUNDARY", &part);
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
        let body = multipart_body("B", &part);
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
        let response = multipart_response(part).unwrap();
        let value = response
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        let boundary = value.strip_prefix("multipart/mixed; boundary=").unwrap();
        assert!(boundary.starts_with("shitpost-"));
        assert_eq!(boundary.len(), "shitpost-".len() + 32);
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

        assert!(generate(&encoded, 8, 8, "fit", "image/png").is_none());
        assert!(generate(b"not an image", 8, 8, "scale", "image/png").is_none());
    }
}
