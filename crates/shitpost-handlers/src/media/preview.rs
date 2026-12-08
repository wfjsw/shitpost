//! URL previews (`GET /preview_url`) — Synapse `media/url_previewer.py`.
//!
//! The stateless cut: the durable `local_media_repository_url_cache` history is
//! the cache; there is no process-local `ExpiringCache` and no in-memory
//! "one in-flight fetch per URL" map (a thundering herd costs fetches, not
//! correctness). `url_preview_enabled = false` is a 404 seam
//! (docs/design/RESOLVED.md network-seams), never a crawler.

use std::borrow::Cow;

use axum::response::Response;
use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::Encoding;
use http::StatusCode;
use ruma::MilliSecondsSinceUnixEpoch;
use ruma::api::OutgoingResponseExt;
use ruma::api::client::media::get_media_preview;
use ruma::api::error::ErrorKind;
use serde_json::Value as JsonValue;
use shitpost_core::types::Session;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo::{auth::now_ms, media as media_repo};
use shitpost_http::{HttpGetError, HttpGetOptions};

use crate::Ctx;

use super::{random_media_id, storage};

/// Synapse `url_previewer.py` `ONE_HOUR`: `_download_url` pins
/// `expires = ONE_HOUR` ("we should calculate a proper expiration based on the
/// Cache-Control and Expire headers. But for now, assume 1 hour."), so a cached
/// preview is fresh for an hour whatever the origin's `Cache-Control` says.
const ONE_HOUR_MS: i64 = 60 * 60 * 1000;
/// Synapse `ONE_DAY`: `_do_preview` clamps `min(expiration_ms, ONE_DAY)`.
const ONE_DAY_MS: i64 = 24 * ONE_HOUR_MS;
/// Synapse `OG_TAG_NAME_MAXLEN` / `OG_TAG_VALUE_MAXLEN`.
const OG_TAG_NAME_MAXLEN: usize = 128;
const OG_TAG_VALUE_MAXLEN: usize = 1024;

/// `GET /_matrix/*/media/preview_url`.
pub async fn respond(
    ctx: &Ctx,
    session: &Session,
    url: &str,
    ts: Option<MilliSecondsSinceUnixEpoch>,
) -> Result<Response> {
    if !ctx.config.media.url_preview_enabled {
        // The seam. Synapse 403s with MSC4452 or 404s; RESOLVED pins 404.
        return Err(ApiError::not_found("URL previews are disabled"));
    }
    let _ = session;

    let ts = ts
        .map(|ts| i64::try_from(u64::from(ts.0)).unwrap_or(0))
        .filter(|ts| *ts > 0)
        .unwrap_or_else(now_ms);

    let og = preview(ctx, url, ts).await?;
    let body = serde_json::from_str::<JsonValue>(&og)
        .unwrap_or_else(|_| JsonValue::Object(Default::default()));
    #[allow(deprecated)]
    let response = get_media_preview::v3::Response::from_serialize(&body)?;
    Ok(response
        .try_into_http_response::<Vec<u8>>()?
        .map(axum::body::Body::from))
}

/// Synapse `_do_preview`: cache first, fetch second, always remember.
async fn preview(ctx: &Ctx, url: &str, ts: i64) -> Result<String> {
    if let Some(cached) = media_repo::get_url_cache(&ctx.database, url, ts)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?
    {
        let fresh = cached.expires_ts.unwrap_or(0) > ts;
        let ok = cached
            .response_code
            .map(|code| (200..300).contains(&code))
            .unwrap_or(false);
        if fresh && ok {
            let og = cached.og.unwrap_or_default();
            let og = match og {
                JsonValue::String(text) => text,
                other => other.to_string(),
            };
            return Ok(og);
        }
    }

    // `fetch` has already applied Synapse `get_file`'s checks: a non-2xx is
    // `502 "Got error %d"` and a non-previewable `Content-Type` is
    // `502 "Requested file's content type not allowed for this operation"`,
    // both *before* any `url_cache` row — `_do_preview` never reaches
    // `store_url_cache` when `_handle_url` raises.
    let fetched = fetch(url).await?;

    let og = if is_media(&fetched.content_type) {
        // The URL itself is an image: store it as local media and describe it.
        let media_id = random_media_id();
        let path = storage::local_media_path(&ctx.config.media.media_store_path, &media_id)?;
        storage::write_file(&path, &fetched.body)
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let length = i32::try_from(fetched.body.len()).unwrap_or(i32::MAX);
        media_repo::store_local_media(
            &ctx.database,
            &media_id,
            &fetched.content_type,
            now_ms(),
            None,
            length,
            "",
            Some(url),
            None,
            None,
            ctx.config.media.enable_authenticated_media,
        )
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let og = serde_json::json!({
            "og:image": format!("mxc://{}/{}", ctx.config.server_name, media_id),
            "og:image:type": fetched.content_type,
            "matrix:image:size": fetched.body.len(),
        })
        .to_string();
        store_preview(ctx, url, &fetched, &og, now_ms()).await?;
        og
    } else if is_html(&fetched.content_type) {
        let og = parse_og(&fetched.body, &fetched.content_type);
        store_preview(ctx, url, &fetched, &og, now_ms()).await?;
        og
    } else {
        // Synapse `_do_preview`'s fall-through (`application/json`, or no
        // `Content-Type` at all): previewable but unparsed, so `og = {}` — and
        // it *is* cached, unlike a fetch failure.
        store_preview(ctx, url, &fetched, "{}", now_ms()).await?;
        "{}".to_owned()
    };
    Ok(og)
}

/// Synapse `store_url_cache`: one history row per generation. The downloaded
/// body is kept at `url_cache/<media_id>` so the expiry job can delete it with
/// the row (Synapse `FileInfo(..., url_cache=True)`).
async fn store_preview(
    ctx: &Ctx,
    url: &str,
    fetched: &Fetched,
    og: &str,
    download_ts: i64,
) -> Result<()> {
    // Synapse `_do_preview`: `expiration_ms = media_info.expires` (pinned
    // `ONE_HOUR` in `_download_url`), then `min(expiration_ms, ONE_DAY)`.
    let expires_ts = download_ts + ONE_HOUR_MS.min(ONE_DAY_MS);
    if let Ok(path) = storage::url_cache_path(&ctx.config.media.media_store_path, &fetched.media_id)
    {
        let _ = storage::write_file(&path, &fetched.body);
    }
    media_repo::store_url_cache(
        &ctx.database,
        url,
        fetched.status,
        fetched.etag.as_deref(),
        expires_ts,
        og,
        &fetched.media_id,
        download_ts,
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok(())
}

/// One fetched URL. `media_id` is the id the cache row points at; for a
/// preview image it is the stored local media, otherwise a placeholder id so
/// the expiry job can key deletes on it (Synapse's `filesystem_id`).
/// `status` is always 2xx: Synapse's `get_file` raises before
/// `store_url_cache` can see anything else.
#[derive(Debug)]
struct Fetched {
    status: i32,
    content_type: String,
    etag: Option<String>,
    media_id: String,
    body: Vec<u8>,
}

/// Fetch `url` over http **or** https, following redirects. Synapse
/// `UrlPreviewer._download_url`: a real fetch through `http/client.py`
/// `SimpleHttpClient.get_file`, both schemes (RESOLVED.md network-seams item 3
/// — transport lives in `shitpost_http::http_get`).
///
/// This is `get_file`'s contract, not a tolerant reader: a non-2xx is
/// `502 "Got error %d"`, a present-but-unpreviewable `Content-Type` is
/// `502 "Requested file's content type not allowed for this operation: %s"`,
/// and both raise before `url_previewer.py` writes any `url_cache` row.
async fn fetch(url: &str) -> Result<Fetched> {
    let options = HttpGetOptions::new("shitpost-media-preview");
    let response = shitpost_http::http_get(url, &options)
        .await
        .map_err(preview_fetch_error)?;
    if response.status > 299 {
        // Synapse `http/client.py` `get_file` `if response.code > 299`.
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::Unknown,
            format!("Got error {}", response.status),
        ));
    }
    let content_type = response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.clone());
    if let Some(content_type) = &content_type
        && !is_previewable(content_type)
    {
        // Synapse `get_file` `is_allowed_content_type=_is_previewable`. A
        // *missing* `Content-Type` is not checked (the header must be present).
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::Unknown,
            format!("Requested file's content type not allowed for this operation: {content_type}"),
        ));
    }
    let etag = response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
        .map(|(_, value)| value.clone());
    Ok(Fetched {
        status: i32::from(response.status),
        content_type: content_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
        etag,
        media_id: random_media_id(),
        body: response.body,
    })
}

/// Synapse-shaped API errors for an outbound preview fetch. A fetch failure is
/// never `404 M_NOT_FOUND` ("no such preview / previews disabled") and never
/// written to the cache. Each arm cites where Synapse raises it.
fn preview_fetch_error(error: HttpGetError) -> ApiError {
    match error {
        // `url_previewer.py` `_download_url` `except DNSLookupError`.
        HttpGetError::Dns => ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::Unknown,
            "DNS resolution failure during URL preview generation",
        ),
        // `RequestTimedOutError(SynapseError)` is 504 (`synapse/http/__init__.py`)
        // and `_download_url`'s `except SynapseError` re-raises it unchanged.
        HttpGetError::Timeout => ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            ErrorKind::Unknown,
            "Timeout waiting for response from remote server",
        ),
        // `get_file` `except defer.TimeoutError`.
        HttpGetError::BodyTimeout => ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::TooLarge,
            "Requested file took too long to download",
        ),
        // `get_file` `except BodyExceededMaxSize`.
        HttpGetError::TooLarge(limit) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::TooLarge,
            format!("Requested file is too large > {limit} bytes"),
        ),
        // `get_file` `except Exception` — failures *after* the response head.
        HttpGetError::Body(detail) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            ErrorKind::Unknown,
            format!("Failed to download remote body: {detail}"),
        ),
        // `_download_url` `except Exception` — failures before the response
        // head (bad URL, connect/TLS, redirect loop) are 500, not 502, because
        // `get_file`'s `try` starts at the body read.
        HttpGetError::InvalidUrl | HttpGetError::TooManyRedirects | HttpGetError::Transport(_) => {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorKind::Unknown,
                format!("Failed to download content: {error}"),
            )
        }
    }
}

/// Synapse `url_previewer.py` `_is_media`: media types are case-insensitive.
fn is_media(content_type: &str) -> bool {
    content_type.to_ascii_lowercase().starts_with("image/")
}

/// Synapse `url_previewer.py` `_is_html`.
fn is_html(content_type: &str) -> bool {
    let content_type = content_type.to_ascii_lowercase();
    content_type.starts_with("text/html") || content_type.starts_with("application/xhtml")
}

/// Synapse `url_previewer.py` `_is_previewable`: the predicate `get_file` is
/// handed as `is_allowed_content_type`.
fn is_previewable(content_type: &str) -> bool {
    is_media(content_type)
        || is_html(content_type)
        || content_type
            .to_ascii_lowercase()
            .starts_with("application/json")
}

/// The encoding declared by a `Content-Type`-style value, if its `charset`
/// parameter names an Encoding Standard encoding.
fn content_type_encoding(content_type: &str) -> Option<&'static Encoding> {
    content_type.split(';').skip(1).find_map(|parameter| {
        let (name, value) = parameter.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("charset") {
            return None;
        }
        let value = value.trim();
        let label = value
            .strip_prefix('"')
            .and_then(|label| label.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|label| label.strip_suffix('\''))
            })
            .unwrap_or(value);
        Encoding::for_label(label.trim().as_bytes())
    })
}

/// Find an HTML meta encoding declaration in the first 1024 bytes, as in the
/// HTML encoding sniffing algorithm. Both `<meta charset>` and the legacy
/// `http-equiv="Content-Type"` form are accepted.
fn meta_encoding(body: &[u8]) -> Option<&'static Encoding> {
    // ASCII markup survives every ASCII-compatible legacy encoding. Mapping
    // bytes directly to chars keeps offsets intact without decoding the body
    // prematurely as UTF-8.
    let text: String = body[..body.len().min(1024)]
        .iter()
        .map(|&byte| char::from(byte))
        .collect();
    let lower = text.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(found) = lower[search_from..].find("<meta") {
        let start = search_from + found;
        let end = lower[start..]
            .find('>')
            .map(|offset| start + offset)
            .unwrap_or(lower.len());
        let tag = &text[start..end];
        if let Some(label) = html_attr(tag, "charset")
            && let Some(encoding) = Encoding::for_label(label.trim().as_bytes())
        {
            return Some(encoding);
        }
        if html_attr(tag, "http-equiv")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("content-type"))
            && let Some(content) = html_attr(tag, "content")
            && let Some(encoding) = content_type_encoding(&content)
        {
            return Some(encoding);
        }
        search_from = (end + 1).min(lower.len());
    }
    None
}

/// Decode HTML using the same precedence as a browser: BOM, transport
/// `Content-Type`, in-document meta declaration, then statistical detection.
/// UTF-8 is allowed as a detector result for unlabelled modern pages.
fn decode_html<'a>(body: &'a [u8], content_type: &str) -> Cow<'a, str> {
    let encoding = Encoding::for_bom(body)
        .map(|(encoding, _)| encoding)
        .or_else(|| content_type_encoding(content_type))
        .or_else(|| meta_encoding(body))
        .unwrap_or_else(|| {
            let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
            detector.feed(body, true);
            detector.guess(None, Utf8Detection::Allow)
        });
    encoding.decode(body).0
}

/// Synapse `parse_html_to_open_graph`, reduced to what the spec's `og:*` map
/// needs: `meta[property]` / `meta[name]` pairs plus `<title>`. Values longer
/// than the caps are dropped, matching Synapse's pruning.
fn parse_og(body: &[u8], content_type: &str) -> String {
    let text = decode_html(body, content_type);
    let lower = text.to_lowercase();
    let mut og = serde_json::Map::new();

    let mut search_from = 0;
    while let Some(found) = lower[search_from..].find("<meta") {
        let start = search_from + found;
        let end = lower[start..]
            .find('>')
            .map(|offset| start + offset)
            .unwrap_or(lower.len());
        let tag = &text[start..end];
        let property = html_attr(tag, "property")
            .or_else(|| html_attr(tag, "name"))
            .unwrap_or_default();
        let content = html_attr(tag, "content").unwrap_or_default();
        if property.to_lowercase().starts_with("og:")
            && !content.is_empty()
            && property.len() <= OG_TAG_NAME_MAXLEN
            && content.len() <= OG_TAG_VALUE_MAXLEN
        {
            og.insert(property, JsonValue::String(content));
        }
        search_from = end + 1;
    }

    if !og.contains_key("og:title")
        && let Some(title_start) = lower.find("<title")
    {
        let after = lower[title_start..].find('>').map(|i| title_start + i + 1);
        if let Some(after) = after
            && let Some(title_end) = lower[after..].find("</title>")
        {
            let title = text[after..after + title_end].trim();
            if !title.is_empty() && title.len() <= OG_TAG_VALUE_MAXLEN {
                og.insert("og:title".to_owned(), JsonValue::String(title.to_owned()));
            }
        }
    }

    serde_json::Value::Object(og).to_string()
}

/// `attr="value"` / `attr='value'` inside one HTML tag.
fn html_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_lowercase();
    let name = name.to_lowercase();
    let mut from = 0;
    while let Some(found) = lower[from..].find(&name) {
        let start = from + found;
        let before = lower[..start].chars().next_back();
        let after = lower[start + name.len()..].chars().next();
        let boundary_before = before.is_none_or(|c| c.is_whitespace() || c == '<');
        let boundary_after = after.is_none_or(|c| c == '=' || c.is_whitespace());
        if boundary_before && boundary_after {
            let rest = tag[start + name.len()..].trim_start();
            let rest = rest.strip_prefix('=')?.trim_start();
            let quote = rest.chars().next()?;
            if quote == '"' || quote == '\'' {
                let end = rest[1..].find(quote)?;
                return Some(rest[1..1 + end].to_owned());
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '>')
                .unwrap_or(rest.len());
            return Some(rest[..end].to_owned());
        }
        from = start + name.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn og_tags_and_title_are_extracted() {
        let html = br#"<html><head>
            <meta property="og:title" content="Hello" />
            <meta property="og:description" content="World" />
            <title>Fallback</title>
        </head></html>"#;
        let og: JsonValue =
            serde_json::from_str(&parse_og(html, "text/html; charset=utf-8")).unwrap();
        assert_eq!(og["og:title"], "Hello");
        assert_eq!(og["og:description"], "World");
    }

    #[test]
    fn overlong_og_values_are_pruned() {
        let long = "x".repeat(OG_TAG_VALUE_MAXLEN + 1);
        let html = format!("<meta property=\"og:title\" content=\"{long}\" />");
        let og: JsonValue = serde_json::from_str(&parse_og(html.as_bytes(), "text/html")).unwrap();
        assert!(og.get("og:title").is_none());
    }

    #[test]
    fn content_type_charset_overrides_the_meta_declaration() {
        let body = b"<meta charset=\"utf-8\">\
                     <meta property=\"og:title\" content=\"Caf\xe9\">";
        let og: JsonValue =
            serde_json::from_str(&parse_og(body, "text/html; CHARSET=\"windows-1252\"")).unwrap();
        assert_eq!(og["og:title"], "Café");
    }

    #[test]
    fn both_meta_charset_forms_decode_legacy_html() {
        let declarations: [&[u8]; 2] = [
            b"<meta charset=\"windows-1252\">",
            b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1252\">",
        ];
        for declaration in declarations {
            let mut body = declaration.to_vec();
            body.extend_from_slice(b"<meta property=\"og:title\" content=\"Caf\xe9\">");
            let og: JsonValue = serde_json::from_str(&parse_og(&body, "text/html")).unwrap();
            assert_eq!(og["og:title"], "Café");
        }
    }

    #[test]
    fn bom_takes_precedence_over_content_type_charset() {
        let body = b"\xef\xbb\xbf<title>Caf\xc3\xa9</title>";
        let og: JsonValue =
            serde_json::from_str(&parse_og(body, "text/html; charset=windows-1252")).unwrap();
        assert_eq!(og["og:title"], "Café");
    }

    #[test]
    fn unlabelled_legacy_html_uses_the_charset_detector() {
        let title =
            "日本語のタイトルです。文字コードを自動検出するための、十分に長い日本語の文章です。";
        let html = format!("<title>{title}</title>");
        let (body, _, _) = encoding_rs::SHIFT_JIS.encode(&html);
        let og: JsonValue = serde_json::from_str(&parse_og(body.as_ref(), "text/html")).unwrap();
        assert_eq!(og["og:title"], title);
    }

    /// Content-Type dispatch is case-insensitive (Synapse lowercases in
    /// `_is_media` / `_is_html` / `_is_json`).
    #[test]
    fn content_type_dispatch_is_case_insensitive() {
        assert!(is_media("Image/JPEG"));
        assert!(is_html("Text/HTML; charset=utf-8"));
        assert!(is_html("APPLICATION/XHTML+XML"));
        assert!(is_previewable("Application/JSON"));
        assert!(!is_previewable("text/plain"));
        assert!(!is_previewable("application/octet-stream"));
    }

    /// The message carried by an [`ApiError`].
    fn error_message(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Standard(standard) => standard.message.clone(),
            other => panic!("unexpected error body: {other:?}"),
        }
    }

    /// The `errcode` an [`ApiError`] serialises with.
    fn errcode(error: &ApiError) -> String {
        error.errcode().as_str().to_owned()
    }

    /// Every fetch failure is Synapse-shaped — `502`/`504`/`500`, never
    /// `404 M_NOT_FOUND`, which means "previews disabled / no such preview"
    /// (`url_previewer.py` `_download_url`, `http/client.py` `get_file`).
    #[test]
    fn fetch_failures_map_to_synapse_shaped_errors() {
        let cases = [
            (
                HttpGetError::Dns,
                StatusCode::BAD_GATEWAY,
                "M_UNKNOWN",
                "DNS resolution failure during URL preview generation",
            ),
            (
                HttpGetError::Timeout,
                StatusCode::GATEWAY_TIMEOUT,
                "M_UNKNOWN",
                "Timeout waiting for response from remote server",
            ),
            (
                HttpGetError::BodyTimeout,
                StatusCode::BAD_GATEWAY,
                "M_TOO_LARGE",
                "Requested file took too long to download",
            ),
            (
                HttpGetError::TooLarge(1024),
                StatusCode::BAD_GATEWAY,
                "M_TOO_LARGE",
                "Requested file is too large > 1024 bytes",
            ),
            (
                HttpGetError::Body("reset".to_owned()),
                StatusCode::BAD_GATEWAY,
                "M_UNKNOWN",
                "Failed to download remote body: reset",
            ),
        ];
        for (error, status, code, message) in cases {
            let error = preview_fetch_error(error);
            assert_eq!(error.0.status_code, status);
            assert_eq!(errcode(&error), code);
            assert_eq!(error_message(&error), message);
        }
        for error in [
            HttpGetError::InvalidUrl,
            HttpGetError::TooManyRedirects,
            HttpGetError::Transport("refused".to_owned()),
        ] {
            let error = preview_fetch_error(error);
            assert_eq!(error.0.status_code, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(errcode(&error), "M_UNKNOWN");
            assert!(
                error_message(&error).starts_with("Failed to download content: "),
                "{}",
                error_message(&error)
            );
        }
    }

    /// A hostname that cannot resolve is Synapse's `DNSLookupError` branch:
    /// 502 `M_UNKNOWN`, not 404. The label is 64 chars — syntactically invalid
    /// (RFC 1035 caps labels at 63), so no wildcard resolver can answer it.
    #[tokio::test]
    async fn dns_failures_are_502_unknown_like_synapse() {
        let host = format!("{}.example", "a".repeat(64));
        let error = fetch(&format!("http://{host}/x")).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_GATEWAY);
        assert_eq!(errcode(&error), "M_UNKNOWN");
        assert_eq!(
            error_message(&error),
            "DNS resolution failure during URL preview generation"
        );
    }

    /// A canned one-shot origin on a loopback port.
    async fn origin(response: Vec<u8>) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                let read = stream.read(&mut buf).await.unwrap();
                if read == 0 {
                    return;
                }
                if buf[..read].windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        });
        addr
    }

    /// `get_file`'s `if response.code > 299: raise 502 "Got error %d"` — and
    /// `_do_preview` then writes no `url_cache` row at all.
    #[tokio::test]
    async fn non_2xx_origin_is_502_got_error() {
        let addr = origin(
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let error = fetch(&format!("http://{addr}/gone")).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_GATEWAY);
        assert_eq!(errcode(&error), "M_UNKNOWN");
        assert_eq!(error_message(&error), "Got error 404");
    }

    /// `get_file`'s `is_allowed_content_type=_is_previewable`: a present but
    /// unpreviewable type is 502 before any cache write.
    #[tokio::test]
    async fn non_previewable_content_type_is_502_like_get_file() {
        let addr = origin(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
                .to_vec(),
        )
        .await;
        let error = fetch(&format!("http://{addr}/notes")).await.unwrap_err();
        assert_eq!(error.0.status_code, StatusCode::BAD_GATEWAY);
        assert_eq!(errcode(&error), "M_UNKNOWN");
        assert_eq!(
            error_message(&error),
            "Requested file's content type not allowed for this operation: text/plain"
        );
    }

    /// `get_file` only checks the predicate when a `Content-Type` header is
    /// present; a missing one is fetched and cached as
    /// `application/octet-stream` with `og = {}`.
    #[tokio::test]
    async fn missing_content_type_is_accepted_like_get_file() {
        let addr = origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec()).await;
        let fetched = fetch(&format!("http://{addr}/x")).await.unwrap();
        assert_eq!(fetched.content_type, "application/octet-stream");
        assert_eq!(fetched.body, b"hello");
    }

    /// `Text/HTML` is previewed, not dropped into the `og = {}` branch.
    #[tokio::test]
    async fn mixed_case_html_content_type_is_previewed() {
        let body = "<meta property=\"og:title\" content=\"Hi\" />";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: Text/HTML; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let addr = origin(response.into_bytes()).await;
        let fetched = fetch(&format!("http://{addr}/x")).await.unwrap();
        assert!(is_html(&fetched.content_type), "{}", fetched.content_type);
        let og: JsonValue =
            serde_json::from_str(&parse_og(&fetched.body, &fetched.content_type)).unwrap();
        assert_eq!(og["og:title"], "Hi");
    }

    /// The gap this module was opened for: `https://` preview URLs used to
    /// 404 at the URL parser ("URL previews over https are not supported") —
    /// nearly every real preview URL. They now reach the real fetch; the TLS
    /// round-trip itself is covered by `shitpost_http`'s
    /// `http_get_fetches_over_tls`. Here the origin is a closed local port,
    /// so the only failure left is a transport failure, not a seam — and it
    /// is 500 `M_UNKNOWN`, not a 404.
    #[tokio::test]
    async fn https_urls_are_fetched_not_rejected() {
        let port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let error = fetch(&format!("https://127.0.0.1:{port}/x"))
            .await
            .unwrap_err();
        let message = error_message(&error);
        assert_ne!(message, "URL previews over https are not supported");
        assert_eq!(error.0.status_code, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(errcode(&error), "M_UNKNOWN");
        assert!(
            message.starts_with("Failed to download content: "),
            "{message}"
        );
    }

    /// `Fetched` is assembled from the origin's response: status, headers the
    /// cache cares about (`Content-Type`, `ETag`), and body. `Cache-Control`
    /// is deliberately ignored — Synapse pins `expires = ONE_HOUR`
    /// (`url_previewer.py` `_download_url`).
    #[tokio::test]
    async fn fetched_fields_come_from_the_origin_response() {
        let addr = origin(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                             ETag: \"abc\"\r\nCache-Control: public, max-age=3600\r\n\
                             Content-Length: 13\r\n\r\n<html></html>"
                .to_vec(),
        )
        .await;

        let fetched = fetch(&format!("http://{addr}/x")).await.unwrap();
        assert_eq!(fetched.status, 200);
        assert_eq!(fetched.content_type, "text/html; charset=utf-8");
        assert_eq!(fetched.etag.as_deref(), Some("\"abc\""));
        assert_eq!(fetched.body, b"<html></html>");
        assert!(!fetched.media_id.is_empty());
    }

    /// A keep-alive origin that sends a complete `Content-Length` body and
    /// then holds the socket open is read to the framing boundary, not to EOF
    /// (which used to hang to the timeout).
    #[tokio::test]
    async fn content_length_bodies_stop_at_the_framing_boundary() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                let read = stream.read(&mut buf).await.unwrap();
                if read == 0 {
                    return;
                }
                if buf[..read].windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                             Content-Length: 13\r\n\r\n<html></html>";
            stream.write_all(response).await.unwrap();
            // Deliberately no shutdown: the socket stays open (keep-alive).
        });

        let fetched = fetch(&format!("http://{addr}/x")).await.unwrap();
        assert_eq!(fetched.body, b"<html></html>");
        origin.abort();
    }
}
