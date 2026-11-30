//! Outbound homeserver -> application-service HTTP.
//!
//! Synapse `appservice/api.py:SimpleHttpClient` (`post_json_get_json` for the
//! ping, `put_json` for a transaction). The workspace has no async HTTP
//! client (same seam `crate::third_party` documents), so the request is a
//! blocking `std::net::TcpStream` on a short-lived OS thread whose result is
//! handed back through a waker. Only `http://` AS URLs are spoken — Synapse
//! appservices are LAN services; `https://` is treated as unreachable, which
//! surfaces as [`AsError::Failed`] (502 `M_CONNECTION_FAILED`).
//!
//! No state lives here: every call builds its own connection and throws it
//! away. When `shitpost-http` grows a client this module collapses into one
//! call and [`on_blocking_thread`] goes with it.

use std::future::Future;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde_json::Value;

/// Synapse's AS API is `/_matrix/app/v1/...` (`APP_SERVICE_PREFIX`).
const APP_SERVICE_PREFIX: &str = "/_matrix/app/v1";

/// Per-request connect/read/write budget. Synapse's AS HTTP client is
/// configured far higher; a ping that takes minutes is a failed ping.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// What the AS said, when it said anything.
pub enum AsReply {
    /// 2xx — the payload, when the call site wants it.
    Ok,
    /// A non-2xx response. `status` and `body` ride the 502 `M_BAD_STATUS`
    /// error back to the caller (Synapse `CodeMessageException`).
    BadStatus {
        status: Option<http::StatusCode>,
        body: Option<String>,
    },
}

/// Why the request never produced a usable reply.
#[derive(Debug)]
pub enum AsError {
    /// No response within [`REQUEST_TIMEOUT`] — 504 `M_CONNECTION_TIMEOUT`.
    Timeout(String),
    /// DNS, connect, TLS, or write failure — 502 `M_CONNECTION_FAILED`.
    Failed(String),
}

impl std::fmt::Display for AsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout(message) => write!(f, "timeout: {message}"),
            Self::Failed(message) => write!(f, "failed: {message}"),
        }
    }
}

/// `{url}{path}` with the trailing slash of `url` collapsed. `path` is a full
/// AS-API path (`/ping`, `/transactions/{txn}` or the fully-qualified
/// `/_matrix/app/v1/...` — both spellings resolve to the same endpoint).
pub fn as_endpoint(url: &str, path: &str) -> String {
    let path = path.trim_start_matches('/');
    let path = path
        .strip_prefix(APP_SERVICE_PREFIX.trim_start_matches('/'))
        .unwrap_or(path);
    format!(
        "{}{APP_SERVICE_PREFIX}/{}",
        url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// `POST {endpoint}` with `Authorization: Bearer {hs_token}` and a JSON body.
pub async fn post_json(endpoint: &str, hs_token: &str, body: &Value) -> Result<AsReply, AsError> {
    send_json("POST", endpoint, hs_token, body).await
}

/// `PUT {endpoint}` with `Authorization: Bearer {hs_token}` and a JSON body.
pub async fn put_json(endpoint: &str, hs_token: &str, body: &Value) -> Result<AsReply, AsError> {
    send_json("PUT", endpoint, hs_token, body).await
}

/// One JSON request/response round trip against the AS.
async fn send_json(
    method: &str,
    endpoint: &str,
    hs_token: &str,
    body: &Value,
) -> Result<AsReply, AsError> {
    let method = method.to_owned();
    let endpoint = endpoint.to_owned();
    let hs_token = hs_token.to_owned();
    let payload = serde_json::to_string(body)
        .map_err(|error| AsError::Failed(format!("request body does not encode: {error}")))?;
    on_blocking_thread(move || blocking_send_json(&method, &endpoint, &hs_token, &payload)).await
}

fn blocking_send_json(
    method: &str,
    endpoint: &str,
    hs_token: &str,
    payload: &str,
) -> Result<AsReply, AsError> {
    let (host, port, path) = split_endpoint(endpoint)?;
    let addrs = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|error| AsError::Failed(format!("cannot resolve {host}: {error}")))?
        .collect::<Vec<_>>();
    let mut last = String::from("no addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, REQUEST_TIMEOUT) {
            Ok(stream) => {
                return exchange(stream, method, &host, port, &path, hs_token, payload);
            }
            Err(error) => last = format!("cannot connect to {addr}: {error}"),
        }
    }
    Err(AsError::Failed(last))
}

fn exchange(
    stream: TcpStream,
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    hs_token: &str,
    payload: &str,
) -> Result<AsReply, AsError> {
    stream
        .set_read_timeout(Some(REQUEST_TIMEOUT))
        .map_err(|error| AsError::Failed(format!("read timeout: {error}")))?;
    stream
        .set_write_timeout(Some(REQUEST_TIMEOUT))
        .map_err(|error| AsError::Failed(format!("write timeout: {error}")))?;
    let mut stream = stream;

    // `Host` needs the port when it is not the scheme default.
    let host_header = if port == 80 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Authorization: Bearer {hs_token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {payload}",
        payload.len()
    );
    match stream.write_all(request.as_bytes()) {
        Ok(()) => {}
        Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock
                || error.kind() == std::io::ErrorKind::TimedOut =>
        {
            return Err(AsError::Timeout(format!("write timed out: {error}")));
        }
        Err(error) => return Err(AsError::Failed(format!("write failed: {error}"))),
    }

    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock
                || error.kind() == std::io::ErrorKind::TimedOut =>
        {
            return Err(AsError::Timeout(format!("read timed out: {error}")));
        }
        Err(error) => return Err(AsError::Failed(format!("read failed: {error}"))),
    }
    parse_response(&raw)
}

/// Split `http://host[:port]/path` into its parts. Anything that is not a
/// plain `http://` URL is an unreachable AS.
fn split_endpoint(endpoint: &str) -> Result<(String, u16, String), AsError> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| AsError::Failed(format!("unsupported AS url {endpoint:?} (http only)")))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| AsError::Failed(format!("bad port in AS url {endpoint:?}")))?;
            (host.to_owned(), port)
        }
        None => (authority.to_owned(), 80),
    };
    Ok((host, port, path.to_owned()))
}

/// Minimal HTTP/1.1 response parser: status line + body (Content-Length or
/// read-to-EOF, which `Connection: close` gives us).
fn parse_response(raw: &[u8]) -> Result<AsReply, AsError> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some(pair) => pair,
        None => (text.as_ref(), ""),
    };
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| AsError::Failed(format!("unparseable AS response: {status_line:?}")))?;
    if (200..300).contains(&status) {
        return Ok(AsReply::Ok);
    }
    // Strip a chunked-transfer header wrapper when present: the AS bodies we
    // echo back are small, and `Connection: close` means read-to-EOF is the
    // whole payload either way.
    let body = body.trim_end_matches('\0');
    Ok(AsReply::BadStatus {
        status: http::StatusCode::from_u16(status).ok(),
        body: if body.is_empty() {
            None
        } else {
            Some(body.to_owned())
        },
    })
}

// ---------------------------------------------------------------------------
// Blocking work off the executor (same hand-off as crate::third_party)
// ---------------------------------------------------------------------------

/// Run blocking AS I/O off the executor and hand the result back through a
/// waker. One thread per in-flight request.
fn on_blocking_thread<F, T>(work: F) -> ThreadHandoff<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let slot = Arc::new(Mutex::new(Slot {
        value: None,
        waker: None,
    }));
    let worker_slot = Arc::clone(&slot);
    std::thread::spawn(move || {
        let value = work();
        let waker = {
            let mut guard = worker_slot.lock().unwrap_or_else(|e| e.into_inner());
            guard.value = Some(value);
            guard.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    });
    ThreadHandoff { slot }
}

struct Slot<T> {
    value: Option<T>,
    waker: Option<Waker>,
}

struct ThreadHandoff<T> {
    slot: Arc<Mutex<Slot<T>>>,
}

impl<T> Future for ThreadHandoff<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(value) = guard.value.take() {
            return Poll::Ready(value);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_endpoint_joins_under_the_as_api_prefix() {
        assert_eq!(
            as_endpoint("http://as.example.com", "/_matrix/app/v1/ping"),
            "http://as.example.com/_matrix/app/v1/ping"
        );
        assert_eq!(
            as_endpoint("http://as.example.com/", "ping"),
            "http://as.example.com/_matrix/app/v1/ping"
        );
        assert_eq!(
            as_endpoint("http://as.example.com", "_matrix/app/v1/transactions/1"),
            "http://as.example.com/_matrix/app/v1/transactions/1"
        );
        assert_eq!(
            as_endpoint("http://as.example.com/base/", "transactions/1"),
            "http://as.example.com/base/_matrix/app/v1/transactions/1"
        );
    }

    #[test]
    fn split_endpoint_reads_host_port_path() {
        let (host, port, path) =
            split_endpoint("http://as.example.com:8080/_matrix/app/v1/ping").expect("parse");
        assert_eq!(host, "as.example.com");
        assert_eq!(port, 8080);
        assert_eq!(path, "/_matrix/app/v1/ping");
        let (host, port, path) = split_endpoint("http://as.example.com").expect("parse");
        assert_eq!(
            (host.as_str(), port, path.as_str()),
            ("as.example.com", 80, "/")
        );
        assert!(split_endpoint("https://as.example.com").is_err());
    }

    #[test]
    fn parse_response_maps_status_families() {
        let ok = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").expect("ok");
        assert!(matches!(ok, AsReply::Ok));
        let bad = parse_response(b"HTTP/1.1 500 Oops\r\n\r\nboom").expect("bad");
        match bad {
            AsReply::BadStatus { status, body } => {
                assert_eq!(status, Some(http::StatusCode::INTERNAL_SERVER_ERROR));
                assert_eq!(body.as_deref(), Some("boom"));
            }
            AsReply::Ok => panic!("expected a bad status"),
        }
    }
}
