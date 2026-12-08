//! Common HTTP lifecycle, diagnostics, Matrix error responses, and one
//! outbound GET for server-side fetches (the URL preview crawl).

use std::time::Duration;

use anyhow::{Context, Result};
use axum::{
    Json, Router, extract::Request, http::StatusCode, middleware::Next, response::Response,
    routing::get,
};
use serde::Serialize;
use shitpost_core::ruma::api::OutgoingResponseExt;
use shitpost_core::{ApiError, Config};
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

pub use axum;

/// Render an [`ApiError`] as the Matrix error body the spec requires.
///
/// Ruma's error body is the wire format — `errcode` plus the spec's extra
/// fields (`soft_logout`, `retry_after_ms`, admin docs) — and this is the only
/// place that turns one into a response.
pub fn error_response(error: ApiError) -> Response {
    match error.0.try_into_http_response::<Vec<u8>>() {
        Ok(response) => response.map(axum::body::Body::from),
        Err(error) => {
            tracing::error!(%error, "cannot serialise a Matrix error response");
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(axum::body::Body::empty())
                .unwrap_or_else(|error| {
                    tracing::error!(%error, "cannot build a Matrix error response");
                    Response::new(axum::body::Body::empty())
                })
        }
    }
}

pub fn init_tracing() -> Result<()> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) => EnvFilter::new(value),
        Err(std::env::VarError::NotPresent) => EnvFilter::new("info,tower_http=debug"),
        Err(error) => return Err(error).context("cannot read RUST_LOG"),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .try_init()
        .map_err(|error| anyhow::anyhow!("cannot initialize tracing: {error}"))
}

#[derive(Serialize)]
struct Health {
    service: &'static str,
    status: &'static str,
}

/// The total wall-clock deadline for a request that is not [exempt].
///
/// Synapse imposes no total request deadline — its twisted channel timeout is
/// an idle timeout — so this is a wire guard on JSON operations only. The
/// classes in [`exempt_from_request_deadline`] carry bounds of their own and
/// must not be truncated by this.
///
/// [exempt]: exempt_from_request_deadline
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);

/// Requests that must not carry [`REQUEST_DEADLINE`].
///
/// Media upload/download/thumbnail/preview streams: a `max_upload_size` body
/// on a slow link legitimately outlives 30s, and Synapse bounds those with
/// `max_request_body_size` (enforced at the dispatch edge) rather than a total
/// deadline. Long-polls (`/sync`, `/events`) wait on purpose and bound
/// themselves — `sync`'s `MAX_WAIT`, `old_sync`'s capped `timeout=` — and
/// every client `timeout=30000` poll would otherwise race this deadline and
/// lose.
fn exempt_from_request_deadline(path: &str) -> bool {
    if path.starts_with("/_matrix/media/") || path.starts_with("/_matrix/client/v1/media/") {
        return true;
    }
    // `GET /_matrix/client/{v3,r0,unstable}/sync` and `.../events`, and the
    // long-polling simplified sliding sync (`v4` and the MSC3575 unstable
    // alias), which bound themselves with the request's `timeout`.
    let Some(rest) = path.strip_prefix("/_matrix/client/") else {
        return false;
    };
    matches!(
        rest,
        "v3/sync"
            | "r0/sync"
            | "unstable/sync"
            | "v4/sync"
            | "unstable/org.matrix.simplified_msc3575/sync"
            | "v3/events"
            | "r0/events"
            | "unstable/events"
    )
}

/// The request deadline, skipped for the classes [`exempt_from_request_deadline`]
/// names. Times out with the empty `408` the deadline layer always produced.
async fn request_deadline(request: Request, next: Next) -> Response {
    if exempt_from_request_deadline(request.uri().path()) {
        return next.run(request).await;
    }
    match tokio::time::timeout(REQUEST_DEADLINE, next.run(request)).await {
        Ok(response) => response,
        Err(_) => Response::builder()
            .status(StatusCode::REQUEST_TIMEOUT)
            .body(axum::body::Body::empty())
            .unwrap_or_else(|error| {
                tracing::error!(%error, "cannot build a request-timeout response");
                Response::new(axum::body::Body::empty())
            }),
    }
}

/// Wrap service routes with a liveness endpoint and common middleware.
pub fn router(service: &'static str, routes: Router) -> Router {
    routes
        .route(
            "/health",
            get(move || async move {
                Json(Health {
                    service,
                    status: "ok",
                })
            }),
        )
        .fallback(|| async { error_response(ApiError::unrecognized("Unrecognized endpoint")) })
        .layer(axum::middleware::from_fn(request_deadline))
        .layer(TraceLayer::new_for_http())
}

pub async fn serve(service: &'static str, config: Config, routes: Router) -> Result<()> {
    // Register signal handlers before accepting requests so setup errors surface at startup.
    let shutdown = shutdown_signal()?;
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("cannot bind {service} to {}", config.listen_addr))?;
    tracing::info!(
        service,
        address = %listener.local_addr()?,
        server_name = %config.server_name,
        "service listening"
    );
    axum::serve(listener, router(service, routes))
        .with_graceful_shutdown(shutdown)
        .await
        .context("HTTP server failed")
}

fn shutdown_signal() -> Result<impl std::future::Future<Output = ()>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("cannot register SIGTERM handler")?;

    #[cfg(windows)]
    let mut interrupt =
        tokio::signal::windows::ctrl_c().context("cannot register Ctrl+C handler")?;

    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("cannot register SIGINT handler")?;

    Ok(async move {
        let interrupt_signal = async {
            interrupt.recv().await;
        };
        let terminate_signal = async {
            #[cfg(unix)]
            terminate.recv().await;
            #[cfg(not(unix))]
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = interrupt_signal => {},
            () = terminate_signal => {},
        }
        tracing::info!("shutdown requested; draining connections");
    })
}

// ---------------------------------------------------------------------------
// Outbound GET — the URL preview crawl and other server-side fetches.
//
// Synapse fetches preview URLs for real: `media/url_previewer.py`
// `_download_url` calls `http/client.py` `SimpleHttpClient.get_file`, which
// speaks http **and** https through twisted's Agent (RESOLVED.md network-seams
// item 3). This is that fetch: one GET per redirect hop, a redirect cap, a
// timeout, TLS against the web PKI, and a body cap. No process-local state.
// ---------------------------------------------------------------------------

/// One completed outbound GET.
#[derive(Debug)]
pub struct HttpGet {
    /// Status code of the final hop (redirects are followed first).
    pub status: u16,
    /// Response headers of the final hop, spelled as the origin spelled them.
    pub headers: Vec<(String, String)>,
    /// Body of the final hop, at most [`HttpGetOptions::max_body`] bytes.
    pub body: Vec<u8>,
}

/// Why [`http_get`] could not complete.
///
/// The variants track the *phase* Synapse fails in, because Synapse maps the
/// phases to different API errors (`media/url_previewer.py` `_download_url`,
/// `http/client.py` `get_file`): DNS is 502, a request-phase failure is 500,
/// a request-phase timeout is 504 (`RequestTimedOutError`), a body-phase
/// failure is 502, and an oversized body is 502 `M_TOO_LARGE`.
#[derive(Debug)]
pub enum HttpGetError {
    /// The URL, or a redirect `Location`, is not an `http`/`https` URL.
    InvalidUrl,
    /// The hostname did not resolve (Synapse `DNSLookupError`).
    Dns,
    /// No response headers within [`HttpGetOptions::timeout`]
    /// (Synapse `RequestTimedOutError`, 504).
    Timeout,
    /// The response body exceeded [`HttpGetOptions::max_body`]
    /// (Synapse `BodyExceededMaxSize`, 502 `M_TOO_LARGE`).
    TooLarge(usize),
    /// The response body did not finish within [`HttpGetOptions::body_timeout`]
    /// (Synapse `get_file` `defer.TimeoutError`, 502 `M_TOO_LARGE`).
    BodyTimeout,
    /// The origin redirected more than [`HttpGetOptions::max_redirects`] times.
    TooManyRedirects,
    /// Request-phase failure: TCP, TLS, write, or a response that is not a
    /// parsable HTTP/1.x message (Synapse `_download_url` `except Exception`).
    Transport(String),
    /// Body-phase failure (Synapse `get_file` `except Exception` -> 502
    /// "Failed to download remote body").
    Body(String),
}

impl std::fmt::Display for HttpGetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpGetError::InvalidUrl => f.write_str("invalid URL"),
            HttpGetError::Dns => f.write_str("dns lookup failed"),
            HttpGetError::Timeout => f.write_str("request timed out"),
            HttpGetError::TooLarge(limit) => write!(f, "response body exceeds {limit} bytes"),
            HttpGetError::BodyTimeout => f.write_str("response body timed out"),
            HttpGetError::TooManyRedirects => f.write_str("too many redirects"),
            HttpGetError::Transport(error) => write!(f, "transport failed: {error}"),
            HttpGetError::Body(error) => write!(f, "body failed: {error}"),
        }
    }
}

impl std::error::Error for HttpGetError {}

/// Bounds and knobs for [`http_get`].
#[derive(Clone, Debug)]
pub struct HttpGetOptions {
    /// Deadline for one request hop's connect, handshake, and response headers
    /// (Synapse's `http/client.py` `request()` 60s).
    pub timeout: Duration,
    /// Deadline for reading the response body (Synapse's `get_file` 30s).
    pub body_timeout: Duration,
    /// Body bytes are read at most this far; a longer body is
    /// [`HttpGetError::TooLarge`] (Synapse `BodyExceededMaxSize`).
    pub max_body: usize,
    /// Redirects followed before [`HttpGetError::TooManyRedirects`].
    pub max_redirects: usize,
    /// `User-Agent` for the request. Synapse sends a crawler UA because some
    /// sites only return Open Graph metadata to crawler user agents
    /// (`media/url_previewer.py` `_download_url`).
    pub user_agent: String,
    /// Extra CA roots on top of the public web PKI — tests and private PKI.
    pub extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl HttpGetOptions {
    /// Synapse-shaped defaults: 60s to the response headers (`http/client.py`
    /// `request()`), 30s for the body (`get_file`), 10 MiB of body (its
    /// `max_spider_size`), and Twisted's 20 redirects.
    pub fn new(user_agent: impl Into<String>) -> Self {
        Self {
            timeout: Duration::from_secs(60),
            body_timeout: Duration::from_secs(30),
            max_body: 10 * 1024 * 1024,
            max_redirects: 20,
            user_agent: user_agent.into(),
            extra_roots: Vec::new(),
        }
    }
}

/// GET `url` over http or https, following up to `options.max_redirects`
/// redirects. Non-2xx final responses are returned, not turned into errors —
/// the caller decides what a `404` means. Synapse's `get_file` raises
/// `502 "Got error %d"` on a non-2xx *before reading the body* and before
/// `url_previewer.py` writes any `url_cache` row; `response_code` in a cache
/// row is therefore always 2xx there. Callers that cache must enforce that
/// themselves (see `media/preview.rs`).
pub async fn http_get(url: &str, options: &HttpGetOptions) -> Result<HttpGet, HttpGetError> {
    let mut current = url.to_owned();
    for _ in 0..=options.max_redirects {
        let response = get_once(&current, options).await?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.clone())
                .ok_or_else(|| HttpGetError::Transport("redirect without Location".to_owned()))?;
            current = resolve_location(&current, &location)?;
            continue;
        }
        return Ok(response);
    }
    Err(HttpGetError::TooManyRedirects)
}

/// `http://host[:port]/path?query` and `https://…` split for [`get_once`].
struct Target {
    tls: bool,
    host: String,
    port: u16,
    /// The request-target: path plus query, never a fragment (RFC 9112 §3.2).
    path: String,
}

/// The pieces of a URL that RFC 3986 §5.2 resolution works on. `path` is
/// absolute (`/`-prefixed) and never contains `?` or `#`; `query` keeps its
/// leading `?`.
#[derive(Clone, Debug)]
struct UrlParts {
    scheme: String,
    authority: String,
    path: String,
    query: String,
}

impl UrlParts {
    /// The absolute URL, without a fragment.
    fn to_url(&self) -> String {
        format!(
            "{}://{}{}{}",
            self.scheme, self.authority, self.path, self.query
        )
    }

    /// The request-target for a GET (RFC 9112 §3.2).
    fn request_target(&self) -> String {
        format!("{}{}", self.path, self.query)
    }
}

/// Split an absolute `http`/`https` URL into its RFC 3986 pieces. The
/// fragment is dropped here — it must never reach the request-target.
fn split_url(url: &str) -> Result<UrlParts, HttpGetError> {
    let (scheme, rest) = url.split_once("://").ok_or(HttpGetError::InvalidUrl)?;
    if scheme != "http" && scheme != "https" {
        return Err(HttpGetError::InvalidUrl);
    }
    let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
    // The authority ends at the first `/` or `?` (RFC 3986 §3.2).
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return Err(HttpGetError::InvalidUrl);
    }
    let after = &rest[end..];
    let (path, query) = match after.split_once('?') {
        Some((path, query)) => (path.to_owned(), format!("?{query}")),
        None => (after.to_owned(), String::new()),
    };
    // An empty path is `/` (RFC 3986 §3.3).
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };
    Ok(UrlParts {
        scheme: scheme.to_owned(),
        authority: authority.to_owned(),
        path,
        query,
    })
}

/// Split an `http`/`https` URL into scheme, host, port, request-target. The
/// default port is 443 for https and 80 for http (RFC 3986 §3.2.2).
fn parse_target(url: &str) -> Result<Target, HttpGetError> {
    let parts = split_url(url)?;
    let tls = parts.scheme == "https";
    let authority = parts.authority.as_str();
    // `[::1]:8080` vs `host:8080` vs `host`.
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']').ok_or(HttpGetError::InvalidUrl)?;
        let port = match rest.strip_prefix(':') {
            Some(port) => Some(port),
            None if rest.is_empty() => None,
            None => return Err(HttpGetError::InvalidUrl),
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
                (host.to_owned(), Some(port))
            }
            _ => (authority.to_owned(), None),
        }
    };
    let port = match port {
        Some(port) => port.parse().map_err(|_| HttpGetError::InvalidUrl)?,
        None if tls => 443,
        None => 80,
    };
    if host.is_empty() {
        return Err(HttpGetError::InvalidUrl);
    }
    Ok(Target {
        tls,
        host,
        port,
        path: parts.request_target(),
    })
}

impl Target {
    /// RFC 9112 §7.2 Host value: IPv6 literals retain their URI brackets,
    /// including when a non-default port follows them.
    fn host_header(&self) -> String {
        let default_port = if self.tls { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// RFC 3986 §5.2 resolution of a redirect `Location` against the current URL:
/// absolute, scheme-relative (`//host/…`), absolute-path (`/…`), and relative.
///
/// Dot-segment removal (§5.2.4) runs over the *path* only — a query containing
/// `/` or `..` is data, not structure — empty path segments are preserved
/// (`/a//b` stays `/a//b`), and the fragment never reaches the request-target.
fn resolve_location(base: &str, location: &str) -> Result<String, HttpGetError> {
    let location = location.trim();
    if let Some((scheme, _)) = location.split_once("://") {
        match scheme {
            "http" | "https" => {
                return Ok(split_url(location)?.to_url());
            }
            _ => return Err(HttpGetError::InvalidUrl),
        }
    }
    let base = split_url(base)?;
    if let Some(stripped) = location.strip_prefix("//") {
        let resolved = format!("{}://{stripped}", base.scheme);
        return Ok(split_url(&resolved)?.to_url());
    }
    // The reference's fragment is dropped (RFC 3986 §5.3).
    let location = location
        .split_once('#')
        .map_or(location, |(before, _)| before);
    let (path, query) = match location.split_once('?') {
        Some((path, query)) => (path.to_owned(), Some(format!("?{query}"))),
        None => (location.to_owned(), None),
    };
    if path.is_empty() {
        // Empty path: the base path, with the reference's query if it has one
        // (RFC 3986 §5.2.2).
        return Ok(UrlParts {
            query: query.unwrap_or_else(|| base.query.clone()),
            ..base
        }
        .to_url());
    }
    let merged = if path.starts_with('/') {
        path
    } else {
        merge_paths(&base.path, &path)
    };
    Ok(UrlParts {
        path: remove_dot_segments(&merged),
        query: query.unwrap_or_default(),
        ..base
    }
    .to_url())
}

/// RFC 3986 §5.2.3: the reference's path appended to all but the last segment
/// of the base path.
fn merge_paths(base_path: &str, ref_path: &str) -> String {
    match base_path.rfind('/') {
        Some(last) => format!("{}{}", &base_path[..=last], ref_path),
        None => format!("/{ref_path}"),
    }
}

/// RFC 3986 §5.2.4: remove `.` and `..` segments from an absolute path,
/// preserving empty segments (`/a//b` stays `/a//b`).
fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_owned();
    let mut out = String::new();
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = format!("/{rest}");
        } else if input == "/." {
            input = "/".to_owned();
        } else if let Some(rest) = input.strip_prefix("/../") {
            input = format!("/{rest}");
            pop_last_segment(&mut out);
        } else if input == "/.." {
            input = "/".to_owned();
            pop_last_segment(&mut out);
        } else if input == "." || input == ".." {
            input = String::new();
        } else {
            // First path segment, including its leading `/` (if any).
            let end = input[1..].find('/').map(|i| i + 1).unwrap_or(input.len());
            out.push_str(&input[..end]);
            input = input[end..].to_owned();
        }
    }
    out
}

/// Drop the last segment of `out` and its preceding `/` (if any).
fn pop_last_segment(out: &mut String) {
    match out.rfind('/') {
        Some(last) => out.truncate(last),
        None => out.clear(),
    }
}

/// One GET against `url`'s origin, without following redirects. Connect,
/// handshake, and the response head are bounded by `options.timeout`; the body
/// by `options.body_timeout` — Synapse's `http/client.py` `request()` 60s and
/// `get_file` 30s.
async fn get_once(url: &str, options: &HttpGetOptions) -> Result<HttpGet, HttpGetError> {
    let target = parse_target(url)?;
    let (mut stream, raw, body_start) =
        tokio::time::timeout(options.timeout, request_head(&target, options))
            .await
            .map_err(|_| HttpGetError::Timeout)??;
    let (status, headers) = parse_http_head(&raw)
        .ok_or_else(|| HttpGetError::Transport("bad HTTP response".to_owned()))?;
    let framing = body_framing(&headers);
    if matches!(framing, Framing::ContentLength(length) if length > options.max_body) {
        // Synapse `read_body_with_max_size` rejects an oversized `Content-Length`
        // before a single body byte is read.
        return Err(HttpGetError::TooLarge(options.max_body));
    }
    let preface = raw[body_start..].to_vec();
    let body = tokio::time::timeout(
        options.body_timeout,
        read_body(&mut stream, framing, preface, options.max_body),
    )
    .await
    .map_err(|_| HttpGetError::BodyTimeout)??;
    Ok(HttpGet {
        status,
        headers,
        body,
    })
}

/// Connect (after an explicit DNS lookup), handshake, write the request, and
/// read the response head. Failures here are request-phase:
/// [`HttpGetError::Dns`] or [`HttpGetError::Transport`].
async fn request_head(
    target: &Target,
    options: &HttpGetOptions,
) -> Result<(Conn, Vec<u8>, usize), HttpGetError> {
    use tokio::io::AsyncWriteExt;

    // Synapse maps `DNSLookupError` to its own API error
    // (`media/url_previewer.py` `_download_url`), so resolve before connecting
    // and keep "does not resolve" distinct from "would not connect".
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((target.host.as_str(), target.port))
            .await
            .map_err(|_| HttpGetError::Dns)?
            .collect();
    if addrs.is_empty() {
        return Err(HttpGetError::Dns);
    }
    let mut last = None;
    let tcp = {
        let mut connected = None;
        for addr in &addrs {
            match tokio::net::TcpStream::connect(*addr).await {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(error) => last = Some(error),
            }
        }
        match connected {
            Some(stream) => stream,
            None => {
                return Err(HttpGetError::Transport(
                    last.map(|error| error.to_string())
                        .unwrap_or_else(|| "connection failed".to_owned()),
                ));
            }
        }
    };
    let mut stream = if target.tls {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for root in &options.extra_roots {
            roots
                .add(root.clone())
                .map_err(|error| HttpGetError::Transport(error.to_string()))?;
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|_| HttpGetError::InvalidUrl)?;
        let stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|error| HttpGetError::Transport(error.to_string()))?;
        Conn::Tls(Box::new(stream))
    } else {
        Conn::Plain(tcp)
    };

    let host_header = target.host_header();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\n\
         Connection: close\r\n\r\n",
        target.path, host_header, options.user_agent
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| HttpGetError::Transport(error.to_string()))?;
    stream
        .shutdown()
        .await
        .map_err(|error| HttpGetError::Transport(error.to_string()))?;

    let raw = read_head(&mut stream).await?;
    let split = find_header_body_split(&raw)
        .ok_or_else(|| HttpGetError::Transport("bad HTTP response".to_owned()))?;
    Ok((stream, raw, split.body_start))
}

/// Read the response head — status line and headers — plus whatever body bytes
/// arrived in the same packets.
async fn read_head(stream: &mut Conn) -> Result<Vec<u8>, HttpGetError> {
    use tokio::io::AsyncReadExt;

    /// Cap on the header block alone; origins that exceed it are not worth
    /// parsing (and must not be buffered unboundedly).
    const MAX_HEAD: usize = 64 * 1024;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| HttpGetError::Transport(error.to_string()))?;
        if read == 0 {
            return Err(HttpGetError::Transport("bad HTTP response".to_owned()));
        }
        raw.extend_from_slice(&chunk[..read]);
        if find_header_body_split(&raw).is_some() {
            return Ok(raw);
        }
        if raw.len() > MAX_HEAD {
            return Err(HttpGetError::Transport(
                "response headers too large".to_owned(),
            ));
        }
    }
}

/// Either a plain TCP stream or a TLS-wrapped one — `http_get` speaks both.
enum Conn {
    Plain(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl tokio::io::AsyncRead for Conn {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Conn::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Conn {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Conn::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Conn::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Conn::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// How the response body is framed on the wire (RFC 9112 section 6).
#[derive(Clone, Copy, Debug)]
enum Framing {
    /// `Content-Length: n` — exactly `n` body bytes.
    ContentLength(usize),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// No length markers: the body ends at EOF.
    Eof,
}

/// `Transfer-Encoding: chunked` wins over `Content-Length` (RFC 9112 section 6.3).
fn body_framing(headers: &[(String, String)]) -> Framing {
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    if chunked {
        return Framing::Chunked;
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length")
            && let Ok(length) = value.trim().parse()
        {
            return Framing::ContentLength(length);
        }
    }
    Framing::Eof
}

/// Read the body per `framing`, starting from `preface` (body bytes that
/// arrived with the head). The read stops at the framing boundary — a
/// keep-alive origin must not be read to EOF. A body longer than `max_body` is
/// [`HttpGetError::TooLarge`] (Synapse `BodyExceededMaxSize`), never a silent
/// truncation.
async fn read_body(
    stream: &mut Conn,
    framing: Framing,
    preface: Vec<u8>,
    max_body: usize,
) -> Result<Vec<u8>, HttpGetError> {
    use tokio::io::AsyncReadExt;

    let mut chunk = [0u8; 8192];
    match framing {
        Framing::ContentLength(length) => {
            let mut body = preface;
            body.truncate(length);
            while body.len() < length {
                let read = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|error| HttpGetError::Body(error.to_string()))?;
                if read == 0 {
                    return Err(HttpGetError::Body("premature end of body".to_owned()));
                }
                let take = read.min(length - body.len());
                body.extend_from_slice(&chunk[..take]);
            }
            Ok(body)
        }
        Framing::Chunked => {
            let mut raw = preface;
            let mut capped = raw.len() >= max_body;
            while !capped {
                let read = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|error| HttpGetError::Body(error.to_string()))?;
                if read == 0 {
                    break;
                }
                let take = read.min(max_body.saturating_sub(raw.len()));
                raw.extend_from_slice(&chunk[..take]);
                capped = take < read || raw.len() >= max_body;
            }
            match decode_chunked(&raw) {
                Some(body) if body.len() <= max_body => Ok(body),
                // The raw stream hit the cap mid-chunk-stream: over `max_body`.
                None if capped => Err(HttpGetError::TooLarge(max_body)),
                None => Err(HttpGetError::Body("bad chunked body".to_owned())),
                Some(_) => Err(HttpGetError::TooLarge(max_body)),
            }
        }
        Framing::Eof => {
            let mut body = preface;
            loop {
                let read = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|error| HttpGetError::Body(error.to_string()))?;
                if read == 0 {
                    return Ok(body);
                }
                body.extend_from_slice(&chunk[..read]);
                if body.len() > max_body {
                    return Err(HttpGetError::TooLarge(max_body));
                }
            }
        }
    }
}

/// Status line code and header pairs of a raw HTTP/1.x response head.
fn parse_http_head(raw: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let split = find_header_body_split(raw)?;
    let head = std::str::from_utf8(&raw[..split.head_end]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    Some((status, headers))
}

struct Split {
    head_end: usize,
    body_start: usize,
}

fn find_header_body_split(raw: &[u8]) -> Option<Split> {
    let mut index = 0;
    while index + 3 < raw.len() {
        if &raw[index..index + 4] == b"\r\n\r\n" {
            return Some(Split {
                head_end: index,
                body_start: index + 4,
            });
        }
        index += 1;
    }
    None
}

fn decode_chunked(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = find_crlf(body)?;
        let size =
            usize::from_str_radix(std::str::from_utf8(&body[..line_end]).ok()?.trim(), 16).ok()?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if body.len() < size {
            return None;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size..];
        if body.starts_with(b"\r\n") {
            body = &body[2..];
        }
    }
}

fn find_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(2).position(|window| window == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_is_available_and_unknown_endpoints_use_matrix_errors() {
        let app = super::router("test", Router::new());
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let unknown = app
            .oneshot(
                Request::builder()
                    .uri("/_matrix/client/v3/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(unknown.headers()["content-type"], "application/json");
        let body = to_bytes(unknown.into_body(), 1024).await.unwrap();
        assert_eq!(
            &body[..],
            br#"{"errcode":"M_UNRECOGNIZED","error":"Unrecognized endpoint"}"#
        );
    }

    #[test]
    fn exempt_from_request_deadline_covers_media_and_long_polls() {
        // The media streaming family: upload/download/thumbnail/preview/create.
        for path in [
            "/_matrix/media/v3/upload",
            "/_matrix/media/v3/upload/server/mediaid",
            "/_matrix/media/v3/download/server/mediaid",
            "/_matrix/media/v3/thumbnail/server/mediaid",
            "/_matrix/media/v3/preview_url",
            "/_matrix/media/v1/create",
            "/_matrix/client/v1/media/upload",
            "/_matrix/client/v1/media/download/server/mediaid",
        ] {
            assert!(super::exempt_from_request_deadline(path), "{path}");
        }
        // Long-polls, at every spec version, including simplified sliding sync
        // (`v4` and the MSC3575 unstable alias) and the deprecated `unstable`.
        for path in [
            "/_matrix/client/v3/sync",
            "/_matrix/client/r0/sync",
            "/_matrix/client/unstable/sync",
            "/_matrix/client/v4/sync",
            "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync",
            "/_matrix/client/v3/events",
            "/_matrix/client/r0/events",
        ] {
            assert!(super::exempt_from_request_deadline(path), "{path}");
        }
        // Everything else keeps the deadline: JSON operations and single-event
        // fetches are not streams and must not pin a worker.
        for path in [
            "/health",
            "/_matrix/client/v3/login",
            "/_matrix/client/v3/rooms/!room:example.org/send/m.room.message/1",
            "/_matrix/client/v3/rooms/!room:example.org/redact/$event/txn",
            "/_matrix/client/v3/events/$event",
            "/_matrix/client/v3/initialSync",
        ] {
            assert!(!super::exempt_from_request_deadline(path), "{path}");
        }
    }

    async fn slow() -> StatusCode {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        StatusCode::OK
    }

    #[tokio::test(start_paused = true)]
    async fn request_deadline_spares_exempt_paths() {
        use axum::routing::any;

        let app = super::router(
            "test",
            Router::new()
                .route("/_matrix/media/v3/upload", any(slow))
                .route("/_matrix/client/v3/sync", any(slow))
                .route(
                    "/_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}",
                    any(slow),
                ),
        );
        for uri in ["/_matrix/media/v3/upload", "/_matrix/client/v3/sync"] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
        }
        // A JSON operation still dies at the 30s deadline with the empty 408.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/_matrix/client/v3/rooms/!room:example.org/send/m.room.message/1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    }

    // ---- outbound GET (URL preview crawl) ---------------------------------

    /// PKCS#8 Ed25519 key for [`TEST_CERT_DER`]. Test-only.
    const TEST_KEY_DER: &[u8] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20, 0x23, 0x48, 0x9d, 0x5c, 0xc0, 0x04, 0xc9, 0x9e, 0x79, 0x2d, 0x39, 0xd8, 0x27, 0x20,
        0xf1, 0x70, 0xf2, 0x30, 0xb0, 0x46, 0xc7, 0xd3, 0xc9, 0x3b, 0x97, 0xbf, 0xc5, 0xb4, 0xac,
        0x0b, 0x8d, 0x06,
    ];

    /// Leaf certificate for `localhost` / `127.0.0.1` / `::1`, signed by
    /// [`TEST_CA_DER`]. Test-only.
    const TEST_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x96, 0x30, 0x82, 0x01, 0x48, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
        0x44, 0xaa, 0x76, 0xb8, 0xe0, 0x90, 0x9c, 0xe7, 0xe9, 0xa3, 0x7f, 0xb4, 0x93, 0x0d, 0xec,
        0x6f, 0x42, 0x36, 0x8d, 0xfb, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x1b, 0x31,
        0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x10, 0x73, 0x68, 0x69, 0x74, 0x70,
        0x6f, 0x73, 0x74, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x30, 0x1e, 0x17, 0x0d,
        0x32, 0x36, 0x31, 0x30, 0x30, 0x31, 0x31, 0x37, 0x35, 0x39, 0x31, 0x34, 0x5a, 0x17, 0x0d,
        0x33, 0x36, 0x30, 0x39, 0x32, 0x38, 0x31, 0x37, 0x35, 0x39, 0x31, 0x34, 0x5a, 0x30, 0x14,
        0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03,
        0x21, 0x00, 0xa0, 0xea, 0xdf, 0x87, 0xa7, 0x3e, 0x45, 0xaa, 0x06, 0xa7, 0x74, 0xbb, 0xb8,
        0xa2, 0xc7, 0x30, 0x46, 0xa7, 0xfa, 0x7e, 0x25, 0x6b, 0xd3, 0x69, 0x88, 0xf7, 0xd3, 0xe5,
        0xe0, 0x35, 0x96, 0x5f, 0xa3, 0x81, 0xa4, 0x30, 0x81, 0xa1, 0x30, 0x0c, 0x06, 0x03, 0x55,
        0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d,
        0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55,
        0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03,
        0x01, 0x30, 0x2c, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x25, 0x30, 0x23, 0x82, 0x09, 0x6c,
        0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x87,
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xaf, 0x6e,
        0x25, 0x42, 0xd4, 0x2d, 0x65, 0x57, 0xdd, 0xf1, 0x41, 0xc3, 0xfe, 0x2c, 0xd9, 0xda, 0x70,
        0x1c, 0xe1, 0x8a, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80,
        0x14, 0x5b, 0x70, 0x7b, 0xbc, 0xcf, 0xd9, 0xc9, 0x38, 0x7c, 0xc0, 0x58, 0x44, 0x22, 0x2e,
        0xe9, 0xc0, 0x3d, 0x08, 0x93, 0xdd, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41,
        0x00, 0x9e, 0xd1, 0xb2, 0xe1, 0x6b, 0xf9, 0x3f, 0xcf, 0xe7, 0xce, 0x22, 0x57, 0x4e, 0xec,
        0xf4, 0xb4, 0xfe, 0x9e, 0xab, 0xe2, 0x55, 0x2f, 0xe9, 0xcb, 0x1b, 0x33, 0xe0, 0xed, 0xb3,
        0xf0, 0x63, 0x0f, 0x89, 0x48, 0xb2, 0xfa, 0x78, 0x9b, 0x6d, 0xae, 0x09, 0xf5, 0x7f, 0x80,
        0xff, 0x4e, 0x7b, 0xe1, 0x0f, 0xbe, 0x9c, 0x1c, 0xea, 0x4d, 0x22, 0xd4, 0xde, 0x59, 0xa4,
        0x5d, 0x94, 0xa3, 0x83, 0x0f,
    ];

    /// The CA that signed [`TEST_CERT_DER`]; trusted via `extra_roots`. Test-only.
    const TEST_CA_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x5b, 0x30, 0x82, 0x01, 0x0d, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
        0x39, 0x16, 0xb9, 0x1f, 0x34, 0x3a, 0x78, 0x9d, 0xfc, 0x71, 0x21, 0xeb, 0x25, 0xc8, 0x34,
        0x35, 0x87, 0x13, 0x0b, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x1b, 0x31,
        0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x10, 0x73, 0x68, 0x69, 0x74, 0x70,
        0x6f, 0x73, 0x74, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x30, 0x1e, 0x17, 0x0d,
        0x32, 0x36, 0x31, 0x30, 0x30, 0x31, 0x31, 0x37, 0x35, 0x39, 0x31, 0x33, 0x5a, 0x17, 0x0d,
        0x33, 0x36, 0x30, 0x39, 0x32, 0x38, 0x31, 0x37, 0x35, 0x39, 0x31, 0x33, 0x5a, 0x30, 0x1b,
        0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x10, 0x73, 0x68, 0x69, 0x74,
        0x70, 0x6f, 0x73, 0x74, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x30, 0x2a, 0x30,
        0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xf4, 0xf4, 0x58, 0x58, 0x13, 0xd1,
        0xa6, 0x58, 0xa5, 0x0e, 0x6a, 0x38, 0xee, 0x01, 0x3e, 0xcb, 0xfc, 0xdc, 0x92, 0x81, 0x3c,
        0x6d, 0xb0, 0xd2, 0x91, 0xfd, 0x32, 0x44, 0xa9, 0xd7, 0xac, 0x9b, 0xa3, 0x63, 0x30, 0x61,
        0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x5b, 0x70, 0x7b, 0xbc,
        0xcf, 0xd9, 0xc9, 0x38, 0x7c, 0xc0, 0x58, 0x44, 0x22, 0x2e, 0xe9, 0xc0, 0x3d, 0x08, 0x93,
        0xdd, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x5b,
        0x70, 0x7b, 0xbc, 0xcf, 0xd9, 0xc9, 0x38, 0x7c, 0xc0, 0x58, 0x44, 0x22, 0x2e, 0xe9, 0xc0,
        0x3d, 0x08, 0x93, 0xdd, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04,
        0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
        0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03,
        0x41, 0x00, 0x07, 0x38, 0x90, 0x69, 0x63, 0xd1, 0xfe, 0xd6, 0x16, 0x74, 0x32, 0x43, 0xb2,
        0x43, 0x4a, 0xdb, 0x56, 0x6c, 0x72, 0x1c, 0x9e, 0x79, 0xf0, 0xda, 0x40, 0xd1, 0xbe, 0x90,
        0xb5, 0x89, 0xc7, 0xa1, 0xee, 0x29, 0x48, 0xff, 0xa8, 0x67, 0x08, 0xaf, 0x84, 0x62, 0x82,
        0x82, 0x95, 0x8c, 0xb5, 0xe8, 0xbe, 0x4b, 0xa0, 0xb2, 0x8e, 0x64, 0x8c, 0x43, 0x1a, 0x0e,
        0xb0, 0x15, 0x77, 0xbb, 0xba, 0x0f,
    ];

    #[test]
    fn https_urls_parse_with_tls_and_default_port_443() {
        let target = parse_target("https://example.org/x").unwrap();
        assert!(target.tls);
        assert_eq!(target.port, 443);
        assert_eq!(target.path, "/x");
        let target = parse_target("http://example.org:8080/a/b").unwrap();
        assert!(!target.tls);
        assert_eq!(
            (target.host.as_str(), target.port, target.path.as_str()),
            ("example.org", 8080, "/a/b")
        );
        let target = parse_target("https://127.0.0.1:8443").unwrap();
        assert_eq!(
            (
                target.tls,
                target.host.as_str(),
                target.port,
                target.path.as_str()
            ),
            (true, "127.0.0.1", 8443, "/")
        );
        let target = parse_target("https://[::1]:8443/y").unwrap();
        assert_eq!(
            (target.host.as_str(), target.port, target.path.as_str()),
            ("::1", 8443, "/y")
        );
        assert!(matches!(
            parse_target("ftp://example.org/x"),
            Err(HttpGetError::InvalidUrl)
        ));
        assert!(matches!(
            parse_target("example.org/x"),
            Err(HttpGetError::InvalidUrl)
        ));
    }

    #[tokio::test]
    async fn http_get_allows_twenty_redirects_but_not_twenty_one() {
        let (addr, _origin) = spawn_http_origin().await;
        let options = HttpGetOptions::new("test-fetch");
        // Hop 1 through hop 20 each redirect; hop 21 is the final response.
        let response = http_get(&format!("http://{addr}/chain/1"), &options)
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        // Starting at hop 0 requires one more redirect than Synapse permits.
        let error = http_get(&format!("http://{addr}/chain/0"), &options)
            .await
            .unwrap_err();
        assert!(matches!(error, HttpGetError::TooManyRedirects));
    }

    #[test]
    fn ipv6_host_headers_keep_their_brackets() {
        for (url, expected) in [
            ("http://[::1]/", "[::1]"),
            ("http://[::1]:8080/", "[::1]:8080"),
            ("https://[2001:db8::1]/", "[2001:db8::1]"),
            ("https://[2001:db8::1]:8443/", "[2001:db8::1]:8443"),
        ] {
            assert_eq!(parse_target(url).unwrap().host_header(), expected);
        }
    }

    #[test]
    fn redirect_locations_resolve_against_the_base_url() {
        assert_eq!(
            resolve_location("http://a.example/dir/page", "https://b.example/x").unwrap(),
            "https://b.example/x"
        );
        assert_eq!(
            resolve_location("https://a.example/dir/page", "//b.example/x").unwrap(),
            "https://b.example/x"
        );
        assert_eq!(
            resolve_location("https://a.example/dir/page", "/root").unwrap(),
            "https://a.example/root"
        );
        assert_eq!(
            resolve_location("https://a.example/dir/page", "sibling").unwrap(),
            "https://a.example/dir/sibling"
        );
        assert_eq!(
            resolve_location("https://a.example/dir/page", "../up/final").unwrap(),
            "https://a.example/up/final"
        );
        assert!(matches!(
            resolve_location("https://a.example/", "ftp://b.example/x"),
            Err(HttpGetError::InvalidUrl)
        ));
    }

    /// RFC 3986 §5.2.4 runs over the path only: a query containing `/` or
    /// `..` is data, empty segments survive, and a fragment never reaches the
    /// request-target.
    #[test]
    fn redirect_resolution_separates_query_and_fragment() {
        // The `..` in the path pops `/a`; the one inside the query does not.
        assert_eq!(
            resolve_location("https://host.example/p", "/a/..?x=/../y").unwrap(),
            "https://host.example/?x=/../y"
        );
        assert_eq!(
            resolve_location("https://host.example/p", "/search/..?q=a/b").unwrap(),
            "https://host.example/?q=a/b"
        );
        // Empty path segments are preserved.
        assert_eq!(
            resolve_location("https://host.example/p", "/a//b").unwrap(),
            "https://host.example/a//b"
        );
        // The fragment is dropped (RFC 3986 §5.3).
        assert_eq!(
            resolve_location("https://host.example/p", "/x#f").unwrap(),
            "https://host.example/x"
        );
        // An empty reference keeps the base path and query.
        assert_eq!(
            resolve_location("https://host.example/p?q=1", "").unwrap(),
            "https://host.example/p?q=1"
        );
    }

    /// The request-target is path plus query, never a fragment.
    #[test]
    fn request_targets_drop_fragments_and_keep_queries() {
        assert_eq!(
            parse_target("https://h.example/x?q=1").unwrap().path,
            "/x?q=1"
        );
        assert_eq!(parse_target("https://h.example/x#f").unwrap().path, "/x");
        assert_eq!(
            parse_target("https://h.example/a/..?x=/../y").unwrap().path,
            "/a/..?x=/../y"
        );
    }

    #[test]
    fn http_response_parsing_extracts_status_headers_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"x\"\r\n\r\n<html></html>";
        let (status, headers) = parse_http_head(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(headers[0].1, "text/html");
        let body = &raw[find_header_body_split(raw).unwrap().body_start..];
        assert_eq!(body, b"<html></html>");
    }

    #[test]
    fn chunked_bodies_are_reassembled() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (_, headers) = parse_http_head(raw).unwrap();
        assert!(matches!(body_framing(&headers), Framing::Chunked));
        let body = &raw[find_header_body_split(raw).unwrap().body_start..];
        assert_eq!(decode_chunked(body).unwrap(), b"hello");
    }

    #[test]
    fn body_framing_prefers_chunked_and_then_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n";
        let (_, headers) = parse_http_head(raw).unwrap();
        assert!(matches!(body_framing(&headers), Framing::Chunked));
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n";
        let (_, headers) = parse_http_head(raw).unwrap();
        assert!(matches!(body_framing(&headers), Framing::ContentLength(13)));
    }

    /// A raw HTTP/1.1 origin for fetch tests: serves by request path.
    async fn spawn_http_origin() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        let Ok(read) = stream.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        head.extend_from_slice(&buf[..read]);
                        if head.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let request = String::from_utf8_lossy(&head);
                    let path = request.split_whitespace().nth(1).unwrap_or("/");
                    let chain_response;
                    let response: &[u8] = if let Some(hop) = path.strip_prefix("/chain/") {
                        let hop: usize = hop.parse().unwrap();
                        if hop == 21 {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                        } else {
                            chain_response = format!(
                                "HTTP/1.1 302 Found\r\nLocation: /chain/{}\r\nContent-Length: 0\r\n\r\n",
                                hop + 1
                            );
                            chain_response.as_bytes()
                        }
                    } else {
                        match path {
                            "/redirect" => {
                                b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/moved" => {
                                b"HTTP/1.1 301 Moved Permanently\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/see-other" => {
                                b"HTTP/1.1 303 See Other\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/temporary" => {
                                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/permanent" => {
                                b"HTTP/1.1 308 Permanent Redirect\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/multiple-choices" => {
                                b"HTTP/1.1 300 Multiple Choices\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/not-modified" => {
                                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/use-proxy" => {
                                b"HTTP/1.1 305 Use Proxy\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/nonstandard" => {
                                b"HTTP/1.1 399 Nonstandard\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                            }
                            "/final" => b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                                         ETag: \"e1\"\r\nCache-Control: public, max-age=3600\r\n\
                                         Content-Length: 5\r\n\r\nhello",
                            "/loop" => {
                                b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"
                            }
                            _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                            }
                    };
                    let _ = stream.write_all(response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn http_get_over_plain_http_follows_redirects_to_the_body() {
        let (addr, _origin) = spawn_http_origin().await;
        let options = HttpGetOptions::new("test-fetch");
        let response = http_get(&format!("http://{addr}/redirect"), &options)
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello");
        let etag = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
            .map(|(_, value)| value.clone());
        assert_eq!(etag.as_deref(), Some("\"e1\""));

        let error = http_get(&format!("http://{addr}/loop"), &options)
            .await
            .unwrap_err();
        assert!(matches!(error, HttpGetError::TooManyRedirects));
    }

    #[tokio::test]
    async fn http_get_only_follows_browser_redirect_statuses() {
        let (addr, _origin) = spawn_http_origin().await;
        let options = HttpGetOptions::new("test-fetch");
        for path in [
            "/moved",
            "/redirect",
            "/see-other",
            "/temporary",
            "/permanent",
        ] {
            let response = http_get(&format!("http://{addr}{path}"), &options)
                .await
                .unwrap();
            assert_eq!(response.status, 200, "{path}");
            assert_eq!(response.body, b"hello", "{path}");
        }
        for (path, status) in [
            ("/multiple-choices", 300),
            ("/not-modified", 304),
            ("/use-proxy", 305),
            ("/nonstandard", 399),
        ] {
            let response = http_get(&format!("http://{addr}{path}"), &options)
                .await
                .unwrap();
            assert_eq!(response.status, status, "{path}");
            assert!(response.body.is_empty(), "{path}");
        }
    }

    #[tokio::test]
    async fn http_get_fetches_over_tls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec());
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(
                    TEST_CERT_DER.to_vec(),
                )],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _origin = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let read = stream.read(&mut buf).await.unwrap();
                if read == 0 {
                    return;
                }
                head.extend_from_slice(&buf[..read]);
                if head.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                            Content-Length: 13\r\n\r\n<html></html>";
            stream.write_all(response).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        // The origin's certificate is only trusted through `extra_roots`.
        let options = HttpGetOptions {
            extra_roots: vec![rustls::pki_types::CertificateDer::from(
                TEST_CA_DER.to_vec(),
            )],
            ..HttpGetOptions::new("test-fetch")
        };
        let response = http_get(&format!("https://{addr}/page"), &options)
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"<html></html>");
        let content_type = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.clone());
        assert_eq!(content_type.as_deref(), Some("text/html"));
    }

    /// A body over `max_body` is `HttpGetError::TooLarge`, not a silent
    /// truncation — Synapse's `read_body_with_max_size` raises
    /// `BodyExceededMaxSize` (502 `M_TOO_LARGE` in `get_file`).
    #[tokio::test]
    async fn http_get_bodies_over_the_cap_are_too_large() {
        let (addr, _origin) = spawn_http_origin().await;
        let options = HttpGetOptions {
            max_body: 2,
            ..HttpGetOptions::new("test-fetch")
        };
        let error = http_get(&format!("http://{addr}/final"), &options)
            .await
            .unwrap_err();
        assert!(matches!(error, HttpGetError::TooLarge(2)), "{error:?}");
    }

    /// A body of exactly `max_body` bytes is fine (Synapse's `Content-Length`
    /// pre-check is `length > max_size`).
    #[tokio::test]
    async fn http_get_bodies_at_the_cap_are_served() {
        let (addr, _origin) = spawn_http_origin().await;
        let options = HttpGetOptions {
            max_body: 5,
            ..HttpGetOptions::new("test-fetch")
        };
        let response = http_get(&format!("http://{addr}/final"), &options)
            .await
            .unwrap();
        assert_eq!(response.body, b"hello");
    }

    /// A keep-alive origin that sends a complete `Content-Length` body and
    /// holds the socket open is read to the framing boundary, not to EOF.
    #[tokio::test]
    async fn http_get_stops_at_content_length() {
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
            let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                             Content-Length: 5\r\n\r\nhello";
            stream.write_all(response).await.unwrap();
            // Deliberately no shutdown: the socket stays open (keep-alive).
        });

        let response = http_get(
            &format!("http://{addr}/x"),
            &HttpGetOptions::new("test-fetch"),
        )
        .await
        .unwrap();
        assert_eq!(response.body, b"hello");
        origin.abort();
    }

    /// An unresolvable hostname is `HttpGetError::Dns`, kept apart from
    /// "would not connect" (Synapse's `DNSLookupError` branch).
    #[tokio::test]
    async fn http_get_maps_dns_failures_to_dns() {
        let host = format!("{}.example", "a".repeat(64));
        let error = http_get(
            &format!("http://{host}/x"),
            &HttpGetOptions::new("test-fetch"),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, HttpGetError::Dns), "{error:?}");
    }
}
