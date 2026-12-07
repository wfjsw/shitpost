//! Outbound homeserver -> application-service HTTP.
//!
//! Synapse `appservice/api.py:SimpleHttpClient` (`post_json_get_json` for the
//! ping, `put_json` for a transaction). Requests ride the shared reqwest
//! client (`Ctx::http`, rustls), so `https://` AS URLs work and the AS
//! certificate is verified like any other outbound call.
//!
//! No state lives here: the client owns the pool and every call throws its
//! request away.

use std::time::Duration;

use serde_json::Value;

/// Synapse's AS API is `/_matrix/app/v1/...` (`APP_SERVICE_PREFIX`).
const APP_SERVICE_PREFIX: &str = "/_matrix/app/v1";

/// Per-request connect/read/write budget, applied as reqwest's total request
/// timeout. Synapse's AS HTTP client is configured far higher; a ping that
/// takes minutes is a failed ping.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// What the AS said, when it said anything.
#[derive(Debug)]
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
    /// DNS, connect, TLS, or read failure — 502 `M_CONNECTION_FAILED`.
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
pub async fn post_json(
    client: &reqwest::Client,
    endpoint: &str,
    hs_token: &str,
    body: &Value,
) -> Result<AsReply, AsError> {
    send_json(client, "POST", endpoint, hs_token, body).await
}

/// `PUT {endpoint}` with `Authorization: Bearer {hs_token}` and a JSON body.
pub async fn put_json(
    client: &reqwest::Client,
    endpoint: &str,
    hs_token: &str,
    body: &Value,
) -> Result<AsReply, AsError> {
    send_json(client, "PUT", endpoint, hs_token, body).await
}

/// `GET {endpoint}` with `Authorization: Bearer {hs_token}` and no body.
///
/// Synapse `SimpleHttpClient.get_json` — used for
/// `query_room_alias_exists` (`GET /_matrix/app/v1/rooms/{roomAlias}`), where
/// only the status carries meaning.
pub async fn get_json(
    client: &reqwest::Client,
    endpoint: &str,
    hs_token: &str,
) -> Result<AsReply, AsError> {
    send(client, "GET", endpoint, hs_token, None).await
}

/// One JSON request/response round trip against the AS.
async fn send_json(
    client: &reqwest::Client,
    method: &str,
    endpoint: &str,
    hs_token: &str,
    body: &Value,
) -> Result<AsReply, AsError> {
    send(client, method, endpoint, hs_token, Some(body)).await
}

async fn send(
    client: &reqwest::Client,
    method: &str,
    endpoint: &str,
    hs_token: &str,
    body: Option<&Value>,
) -> Result<AsReply, AsError> {
    let request = match method {
        "PUT" => client.put(endpoint),
        "GET" => client.get(endpoint),
        _ => client.post(endpoint),
    };
    let mut request = request
        .timeout(REQUEST_TIMEOUT)
        .header(http::header::AUTHORIZATION, format!("Bearer {hs_token}"));
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.map_err(|error| {
        if error.is_timeout() {
            AsError::Timeout(error.to_string())
        } else {
            AsError::Failed(error.to_string())
        }
    })?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|error| AsError::Failed(error.to_string()))?;
    if status.is_success() {
        return Ok(AsReply::Ok);
    }
    Ok(AsReply::BadStatus {
        status: Some(status),
        body: (!body.is_empty()).then_some(body),
    })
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

    #[tokio::test]
    async fn send_json_round_trips_and_maps_statuses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = stream.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    if n == 0 {
                        break;
                    }
                    if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..head_end]);
                        let content_length: usize = head
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|value| value.trim().parse().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= head_end + 4 + content_length {
                            break;
                        }
                    }
                }
                tx.send(String::from_utf8_lossy(&buf).into_owned()).unwrap();
                let response = if buf.starts_with(b"POST ") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                } else {
                    b"HTTP/1.1 500 Oops\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom"
                        .as_slice()
                };
                stream.write_all(response).await.unwrap();
            }
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/_matrix/app/v1/ping");
        assert!(matches!(
            post_json(&client, &url, "secret", &serde_json::json!({"a": 1}))
                .await
                .unwrap(),
            AsReply::Ok
        ));
        let request = rx.recv().unwrap();
        assert!(request.starts_with("POST /_matrix/app/v1/ping HTTP/1.1"));
        assert!(request.contains("authorization: Bearer secret"));

        let url = format!("http://{addr}/_matrix/app/v1/transactions/7");
        match put_json(&client, &url, "secret", &serde_json::json!({}))
            .await
            .unwrap()
        {
            AsReply::BadStatus { status, body } => {
                assert_eq!(status, Some(http::StatusCode::INTERNAL_SERVER_ERROR));
                assert_eq!(body.as_deref(), Some("boom"));
            }
            AsReply::Ok => panic!("expected a bad status"),
        }
        let request = rx.recv().unwrap();
        assert!(request.starts_with("PUT /_matrix/app/v1/transactions/7 HTTP/1.1"));
    }

    #[tokio::test]
    async fn get_json_sends_bearer_and_no_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if n == 0 || buf.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            tx.send(String::from_utf8_lossy(&buf).into_owned()).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
        });

        let url = format!("http://{addr}/_matrix/app/v1/rooms/%23alias%3Aexample.org");
        assert!(matches!(
            get_json(&reqwest::Client::new(), &url, "hs").await.unwrap(),
            AsReply::Ok
        ));
        let request = rx.recv().unwrap();
        assert!(request.starts_with("GET /_matrix/app/v1/rooms/%23alias%3Aexample.org HTTP/1.1"));
        assert!(request.contains("authorization: Bearer hs"));
        assert!(!request.to_ascii_lowercase().contains("content-length: 2"));
    }

    #[tokio::test]
    async fn send_json_accepts_https_and_fails_fast_without_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let error = post_json(
            &reqwest::Client::new(),
            &format!("https://{addr}/_matrix/app/v1/ping"),
            "secret",
            &serde_json::json!({}),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, AsError::Failed(_)), "{error:?}");
    }
}
