//! The media filesystem: content bytes live on disk, keyed by `media_id`.
//!
//! Synapse `media/filepath.py` (`MediaFilePaths`) + `media/storage_provider.py`
//! (the local provider). The layout is copied exactly so an operator can point
//! an existing Synapse media store at us:
//!
//! ```text
//! <root>/local_content/<id[0:2]>/<id[2:4]>/<id[4..]>            content
//! <root>/local_thumbnails/<id[0:2]>/<id[2:4]>/<id[4..]>/<file>   thumbnails
//! <root>/url_cache/<id[0:2]>/<id[2:4]>/<id[4..]>                preview bodies
//! <root>/url_cache_thumbnails/...                               preview thumbs
//! ```
//!
//! Path components are validated (Synapse `_validate_path_component`): a
//! `media_id` is opaque client-influenced data on the async-upload path, and
//! the filesystem is where that turns into a path. Nothing else in the media
//! module builds a path by hand.

use std::io;
use std::path::{Path, PathBuf};

use shitpost_core::ApiError;

/// Synapse `filepath.py` `ALLOWED_CHARACTERS`: letters, digits, `_-.[]:`
/// (`[]:` so server names — IPv6 literals and ports — are legal components).
fn component_is_allowed(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']' | ':'))
}

/// Synapse `_validate_path_component`. A bad component is a programming error
/// on the remote paths and a 400 on the client-supplied `media_id` paths.
pub fn validate_path_component(name: &str) -> Result<&str, ApiError> {
    if component_is_allowed(name) {
        Ok(name)
    } else {
        Err(ApiError::invalid_param(format!(
            "Invalid path component: {name:?}"
        )))
    }
}

/// Split `media_id` into the `aa/bb/rest` fan-out Synapse uses. A media id
/// shorter than 4 characters cannot be fanned out safely and is rejected.
fn fan_out(media_id: &str) -> Result<(&str, &str, &str), ApiError> {
    validate_path_component(media_id)?;
    if media_id.len() < 4 {
        return Err(ApiError::invalid_param(format!(
            "Invalid media id: {media_id:?}"
        )));
    }
    Ok((&media_id[0..2], &media_id[2..4], &media_id[4..]))
}

/// Synapse `local_media_filepath_rel`.
pub fn local_media_rel(media_id: &str) -> Result<PathBuf, ApiError> {
    let (a, b, rest) = fan_out(media_id)?;
    Ok(Path::new("local_content").join(a).join(b).join(rest))
}

/// Synapse `local_media_thumbnail_rel`. `content_type` is split on `/` to
/// form the `<w>-<h>-<top>-<sub>-<method>` file name. Kept for the
/// Synapse-compatible on-disk layout; the live object store is
/// content-addressed.
#[allow(dead_code)]
pub fn local_thumbnail_rel(
    media_id: &str,
    width: u32,
    height: u32,
    content_type: &str,
    method: &str,
) -> Result<PathBuf, ApiError> {
    let (a, b, rest) = fan_out(media_id)?;
    let (top, sub) = content_type
        .split_once('/')
        .unwrap_or(("application", "octet-stream"));
    let file_name = format!("{width}-{height}-{top}-{sub}-{method}");
    validate_path_component(&file_name)?;
    validate_path_component(method)?;
    Ok(Path::new("local_thumbnails")
        .join(a)
        .join(b)
        .join(rest)
        .join(file_name))
}

/// Synapse `url_cache_filepath_rel`: new-style ids (`YYYY-MM-DD-<random>`) fan
/// out over the date prefix, everything else over the two-character prefixes.
pub fn url_cache_rel(media_id: &str) -> Result<PathBuf, ApiError> {
    validate_path_component(media_id)?;
    if media_id.len() >= 11 && media_id.as_bytes()[4] == b'-' && media_id.as_bytes()[7] == b'-' {
        Ok(Path::new("url_cache")
            .join(validate_path_component(&media_id[0..10])?)
            .join(validate_path_component(&media_id[11..])?))
    } else {
        let (a, b, rest) = fan_out(media_id)?;
        Ok(Path::new("url_cache").join(a).join(b).join(rest))
    }
}

/// Synapse `url_cache_thumbnail_rel`: the same fan-out as [`url_cache_rel`],
/// under `url_cache_thumbnails/`.
pub fn url_cache_thumbnail_rel(
    media_id: &str,
    width: u32,
    height: u32,
    content_type: &str,
    method: &str,
) -> Result<PathBuf, ApiError> {
    let (top, sub) = content_type
        .split_once('/')
        .unwrap_or(("application", "octet-stream"));
    let file_name = format!("{width}-{height}-{top}-{sub}-{method}");
    validate_path_component(&file_name)?;
    validate_path_component(method)?;
    if media_id.len() >= 11 && media_id.as_bytes()[4] == b'-' && media_id.as_bytes()[7] == b'-' {
        validate_path_component(media_id)?;
        Ok(Path::new("url_cache_thumbnails")
            .join(&media_id[0..10])
            .join(&media_id[11..])
            .join(file_name))
    } else {
        let (a, b, rest) = fan_out(media_id)?;
        Ok(Path::new("url_cache_thumbnails")
            .join(a)
            .join(b)
            .join(rest)
            .join(file_name))
    }
}

/// Absolute path of `rel` under `root`.
fn absolute(root: &Path, rel: impl AsRef<Path>) -> PathBuf {
    root.join(rel)
}

/// Content bytes of local media (Synapse `local_media_filepath`).
pub fn local_media_path(root: &Path, media_id: &str) -> Result<PathBuf, ApiError> {
    Ok(absolute(root, &local_media_rel(media_id)?))
}

/// Thumbnail bytes of local media (Synapse `local_media_thumbnail`).
#[allow(dead_code)]
pub fn local_thumbnail_path(
    root: &Path,
    media_id: &str,
    width: u32,
    height: u32,
    content_type: &str,
    method: &str,
) -> Result<PathBuf, ApiError> {
    Ok(absolute(
        root,
        &local_thumbnail_rel(media_id, width, height, content_type, method)?,
    ))
}

/// URL-preview cached body (Synapse `url_cache_filepath`).
pub fn url_cache_path(root: &Path, media_id: &str) -> Result<PathBuf, ApiError> {
    Ok(absolute(root, &url_cache_rel(media_id)?))
}

/// The directory holding every thumbnail of `media_id`
/// (Synapse `local_media_thumbnail_dir`) — the background job's delete target.
pub fn local_thumbnail_dir(root: &Path, media_id: &str) -> Result<PathBuf, ApiError> {
    let (a, b, rest) = fan_out(media_id)?;
    Ok(absolute(
        root,
        Path::new("local_thumbnails").join(a).join(b).join(rest),
    ))
}

/// The directory chain Synapse removes when a url-cache body is deleted
/// (`url_cache_filepath_dirs_to_delete`), children before parents.
pub fn url_cache_dirs_to_delete(root: &Path, media_id: &str) -> Vec<PathBuf> {
    let Ok(rel) = url_cache_rel(media_id) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    let mut current = absolute(root, &rel);
    while let Some(parent) = current.parent() {
        if parent == root {
            break;
        }
        dirs.push(parent.to_owned());
        current = parent.to_owned();
    }
    dirs
}

/// The url-cache thumbnail directory (Synapse `url_cache_thumbnail_directory`):
/// the parent of one thumbnail file, which holds them all.
pub fn url_cache_thumbnail_dir(root: &Path, media_id: &str) -> Result<PathBuf, ApiError> {
    // The geometry and type only pick a filename inside the directory, so any
    // valid one yields the same parent.
    let rel = url_cache_thumbnail_rel(media_id, 1, 1, "a/b", "x")?;
    let dir = rel.parent().unwrap_or(Path::new("")).to_owned();
    Ok(absolute(root, dir))
}

/// Replace a file's bytes, creating parent directories. Synapse
/// `FileStorageProvider.store_file` writes to a temporary file and renames it
/// into place; we write directly (same process lifetime, same failure mode:
/// a crash mid-write leaves a partial file that a retry replaces).
pub fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)
}

/// Read a file's bytes. `Ok(None)` means the file is gone (the DB row outlived
/// the disk, or the media has never been written) — callers turn that into a
/// 404 rather than a 500, matching Synapse's `FileResponder` miss.
pub fn read_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Delete a file, tolerating "already gone".
pub fn remove_file(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Delete a directory tree, tolerating "already gone".
pub fn remove_dir_all(path: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Best-effort removal of empty parent directories (Synapse
/// `try_remove_parent_dirs`): stop at the first non-empty one.
pub fn remove_empty_parents(root: &Path, dirs: &[PathBuf]) {
    for dir in dirs {
        if dir == root {
            break;
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_media_fans_out_like_synapse() {
        assert_eq!(
            local_media_rel("aabbccddeeff").unwrap(),
            Path::new("local_content/aa/bb/ccddeeff")
        );
    }

    #[test]
    fn media_ids_cannot_climb_out_of_the_store() {
        assert!(local_media_rel("../etc/passwd").is_err());
        assert!(local_media_rel("aa/bb").is_err());
        assert!(local_media_rel("abc").is_err());
    }

    #[test]
    fn thumbnail_file_name_carries_geometry_and_method() {
        let rel = local_thumbnail_rel("aabbccdd", 32, 32, "image/png", "crop").unwrap();
        assert_eq!(
            rel,
            Path::new("local_thumbnails/aa/bb/ccdd/32-32-image-png-crop")
        );
    }

    #[test]
    fn url_cache_new_style_ids_fan_out_over_the_date() {
        assert_eq!(
            url_cache_rel("2017-09-28-fsdRDt24DS234dsf").unwrap(),
            Path::new("url_cache/2017-09-28/fsdRDt24DS234dsf")
        );
    }

    #[test]
    fn url_cache_old_style_ids_fan_out_over_two_char_prefixes() {
        assert_eq!(
            url_cache_rel("aabbccdd").unwrap(),
            Path::new("url_cache/aa/bb/ccdd")
        );
    }

    #[test]
    fn write_read_round_trip() {
        let dir = std::env::temp_dir().join(format!("shitpost-media-{}", std::process::id()));
        let path = dir.join("local_content/aa/bb/cc");
        write_file(&path, b"hello").unwrap();
        assert_eq!(read_file(&path).unwrap().as_deref(), Some(&b"hello"[..]));
        remove_file(&path).unwrap();
        assert!(read_file(&path).unwrap().is_none());
        remove_empty_parents(&dir, &url_cache_dirs_to_delete(&dir, "aabbccdd"));
    }
}
