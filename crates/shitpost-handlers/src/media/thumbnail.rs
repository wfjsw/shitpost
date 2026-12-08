//! Thumbnail selection and generation (Synapse `media/thumbnailer.py`).
//!
//! Two layers, exactly where Synapse splits them:
//!
//! * selection — [`select_thumbnail`], the `_select_thumbnail` quality-tuple
//!   sort over thumbnails already stored for the media. Pure function of the
//!   request geometry and the `local_media_repository_thumbnails` rows.
//! * generation — [`generate`], `Thumbnailer.crop` / `Thumbnailer.scale`.
//!   Runs at upload time for the configured `thumbnail_sizes`, and on demand
//!   for `dynamic_thumbnails`. Stateless: pixels in, pixels out; the caller
//!   stores the result and its row.

use shitpost_core::ApiError;

use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView};

use shitpost_core::types::ThumbnailInfo as StoredThumbnail;

/// Synapse `media_thumbnail_max_pixels`: refuse to decode absurdly large
/// images. `Thumbnailer.MAX_PIXELS` is `1024 * 1024 * 35`.
const MAX_PIXELS: u64 = 1024 * 1024 * 35;

/// One candidate thumbnail: the stored geometry plus its content type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThumbnailCandidate {
    pub width: u32,
    pub height: u32,
    /// `crop` | `scale` (Synapse `thumbnail_method`).
    pub method: String,
    pub thumbnail_type: String,
    pub length: i64,
}

impl ThumbnailCandidate {
    /// The repository row this candidate was built from.
    pub fn from_info(info: &StoredThumbnail) -> Self {
        Self {
            width: u32::try_from(info.width).unwrap_or(0),
            height: u32::try_from(info.height).unwrap_or(0),
            method: info.method.clone(),
            thumbnail_type: info.thumbnail_type.clone(),
            length: info.length.unwrap_or(0),
        }
    }
}

/// Synapse `_select_thumbnail`: the best already-generated thumbnail for the
/// requested geometry, or `None` when nothing matches.
///
/// The quality tuples are compared in order — crop first considers thumbnails
/// that are at least as wide *or* as tall as the request, then the leftovers;
/// scale uses the shorter `(size, type, length)` tuple. Ties keep the earlier
/// candidate (`min` is stable on equal keys and we never compare the info
/// itself, matching the Python).
pub fn select_thumbnail<'a>(
    desired_width: u32,
    desired_height: u32,
    desired_method: &str,
    desired_type: &str,
    candidates: &'a [ThumbnailCandidate],
) -> Option<&'a ThumbnailCandidate> {
    let d_w = i64::from(desired_width);
    let d_h = i64::from(desired_height);

    if desired_method.eq_ignore_ascii_case("crop") {
        let mut near: Vec<(i64, i64, i64, bool, i64, usize)> = Vec::new();
        let mut far: Vec<(i64, i64, i64, bool, i64, usize)> = Vec::new();
        for (index, info) in candidates.iter().enumerate() {
            if info.method != "crop" {
                continue;
            }
            let t_w = i64::from(info.width);
            let t_h = i64::from(info.height);
            let aspect_quality = (d_w * t_h - d_h * t_w).abs();
            let min_quality = !(d_w <= t_w && d_h <= t_h);
            let size_quality = ((d_w - t_w) * (d_h - t_h)).abs();
            let type_quality = info.thumbnail_type != desired_type;
            let length_quality = info.length;
            let entry = (
                aspect_quality,
                min_quality as i64,
                size_quality,
                type_quality,
                length_quality,
                index,
            );
            if t_w >= d_w || t_h >= d_h {
                near.push(entry);
            } else {
                far.push(entry);
            }
        }
        return pick_crop(&near)
            .or_else(|| pick_crop(&far))
            .map(|i| &candidates[i]);
    }

    if desired_method.eq_ignore_ascii_case("scale") {
        let mut near: Vec<(i64, bool, i64, usize)> = Vec::new();
        let mut far: Vec<(i64, bool, i64, usize)> = Vec::new();
        for (index, info) in candidates.iter().enumerate() {
            if info.method != "scale" {
                continue;
            }
            let t_w = i64::from(info.width);
            let t_h = i64::from(info.height);
            let size_quality = ((d_w - t_w) * (d_h - t_h)).abs();
            let type_quality = info.thumbnail_type != desired_type;
            let length_quality = info.length;
            let entry = (size_quality, type_quality, length_quality, index);
            if t_w >= d_w || t_h >= d_h {
                near.push(entry);
            } else {
                far.push(entry);
            }
        }
        return pick_scale(&near)
            .or_else(|| pick_scale(&far))
            .map(|i| &candidates[i]);
    }

    None
}

/// The smallest entry's stored index. Ties resolve to the earliest candidate,
/// as in the Python `min(..., key=t[:-1])` over stable list order.
fn pick_crop(entries: &[(i64, i64, i64, bool, i64, usize)]) -> Option<usize> {
    entries
        .iter()
        .min_by_key(|e| (e.0, e.1, e.2, e.3, e.4))
        .map(|e| e.5)
}

/// Scale-branch tuple: `(size_quality, type_quality, length_quality, index)`.
fn pick_scale(entries: &[(i64, bool, i64, usize)]) -> Option<usize> {
    entries.iter().min_by_key(|e| (e.0, e.1, e.2)).map(|e| e.3)
}

/// Encode a generated thumbnail into `desired_type` bytes.
fn encode(image: &DynamicImage, desired_type: &str) -> Result<Vec<u8>, ApiError> {
    let format = match desired_type {
        "image/jpeg" | "image/jpg" => image::ImageFormat::Jpeg,
        "image/gif" => image::ImageFormat::Gif,
        "image/webp" => image::ImageFormat::WebP,
        "image/png" => image::ImageFormat::Png,
        other => {
            return Err(ApiError::internal_error(format!(
                "cannot encode thumbnail as {other:?}"
            )));
        }
    };
    let mut bytes = Vec::new();
    let result = image.write_to(&mut std::io::Cursor::new(&mut bytes), format);
    result
        .map_err(|error| ApiError::internal_error(format!("cannot encode thumbnail: {error}")))?;
    Ok(bytes)
}

/// Synapse `Thumbnailer.crop`: aspect-preserving resize that covers the
/// target box, then a centre crop to exactly `(width, height)`.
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
    let x = (new_w - width) / 2;
    let y = (new_h - height) / 2;
    resized.crop_imm(x, y, width, height)
}

/// Synapse `Thumbnailer.scale` (via `aspect`): fit inside `(width, height)`,
/// never upscale beyond the source.
fn scale(source: &DynamicImage, width: u32, height: u32) -> DynamicImage {
    let (src_w, src_h) = source.dimensions();
    if src_w == 0 || src_h == 0 || width == 0 || height == 0 {
        return source.clone();
    }
    let fit_w = width.min(src_w);
    let fit_h = height.min(src_h);
    source.resize(fit_w, fit_h, FilterType::Lanczos3)
}

/// Why a thumbnail could not be generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailFailure {
    /// The bytes are not a decodable image.
    Undecodable,
    /// The source (or its header) is above `MAX_PIXELS`.
    TooLarge,
}

/// Generate one thumbnail of `bytes`, the way `generate_local_exact_thumbnail`
/// does after the source has been decoded: crop or scale, then encode.
///
/// The failure says which error the caller answers: `Undecodable` is a `400`,
/// `TooLarge` is a `413`/`502` `M_TOO_LARGE`. Synapse logs and returns `None`
/// in exactly these cases.
pub(crate) fn header_within_pixel_limit(bytes: &[u8]) -> Result<(), ThumbnailFailure> {
    let Ok(reader) = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format()
    else {
        return Err(ThumbnailFailure::Undecodable);
    };
    let Ok((width, height)) = reader.into_dimensions() else {
        return Err(ThumbnailFailure::Undecodable);
    };
    if u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(ThumbnailFailure::TooLarge);
    }
    Ok(())
}

pub fn generate(
    bytes: &[u8],
    width: u32,
    height: u32,
    method: &str,
    desired_type: &str,
) -> Result<Vec<u8>, ThumbnailFailure> {
    header_within_pixel_limit(bytes)?;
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
    encode(&transformed, desired_type).map_err(|_| ThumbnailFailure::Undecodable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(
        width: u32,
        height: u32,
        method: &str,
        ty: &str,
        length: i64,
    ) -> ThumbnailCandidate {
        ThumbnailCandidate {
            width,
            height,
            method: method.to_owned(),
            thumbnail_type: ty.to_owned(),
            length,
        }
    }

    #[test]
    fn crop_prefers_covers_and_earlier_on_ties() {
        let candidates = vec![
            candidate(32, 32, "crop", "image/png", 10),
            candidate(64, 64, "crop", "image/png", 10),
            candidate(16, 16, "crop", "image/png", 5),
            candidate(32, 32, "scale", "image/png", 5),
        ];
        let picked = select_thumbnail(32, 32, "crop", "image/png", &candidates).unwrap();
        assert_eq!(picked.width, 32);
        // The 32x32 crop beats 64x64 on size_quality; the 16x16 cannot cover.
        assert_eq!(picked.height, 32);
    }

    #[test]
    fn scale_skips_other_methods() {
        let candidates = vec![
            candidate(32, 32, "crop", "image/png", 1),
            candidate(96, 96, "scale", "image/png", 1),
        ];
        let picked = select_thumbnail(48, 48, "scale", "image/png", &candidates).unwrap();
        assert_eq!(picked.width, 96);
    }

    #[test]
    fn no_candidate_when_nothing_matches_the_method() {
        let candidates = vec![candidate(32, 32, "crop", "image/png", 1)];
        assert!(select_thumbnail(32, 32, "scale", "image/png", &candidates).is_none());
    }

    #[test]
    fn crop_covers_the_box_and_scale_never_upscales() {
        let source =
            DynamicImage::ImageRgb8(image::RgbImage::from_pixel(20, 10, image::Rgb([255, 0, 0])));
        assert_eq!(crop(&source, 8, 8).dimensions(), (8, 8));
        assert_eq!(scale(&source, 100, 100).dimensions(), (20, 10));

        // A round trip through PNG bytes must decode and crop again.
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
        assert_eq!(
            generate(&encoded, 8, 8, "nonsense", "image/png"),
            Err(ThumbnailFailure::Undecodable)
        );
    }

    #[test]
    fn failures_distinguish_undecodable_bytes_from_pixel_overflow() {
        assert_eq!(
            generate(b"not an image", 8, 8, "scale", "image/png"),
            Err(ThumbnailFailure::Undecodable)
        );

        // Just over `MAX_PIXELS`; the header alone must be enough to refuse
        // it, so a compact uniform image is fine.
        let source = DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            6000,
            MAX_PIXELS as u32 / 6000 + 1,
            image::Rgb([1, 2, 3]),
        ));
        let mut encoded = Vec::new();
        source
            .write_to(
                &mut std::io::Cursor::new(&mut encoded),
                image::ImageFormat::Png,
            )
            .unwrap();
        assert_eq!(
            generate(&encoded, 8, 8, "scale", "image/png"),
            Err(ThumbnailFailure::TooLarge)
        );
    }
}
