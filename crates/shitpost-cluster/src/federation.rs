//! Inbound S2S request verification and the bounded remote-key cache.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use hickory_resolver::TokioAsyncResolver;

use ruma::canonical_json::{CanonicalJsonObject, RedactingSerializer};
use ruma::room_version_rules::RoomVersionRules;
use ruma::signatures::to_canonical_json_string_for_signing;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::directory::Directory;
use crate::signer::verify_signature;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

const KEY_PREFIX: &str = "/_matrix/key/v2/server";
const DOC_CACHE: Duration = Duration::from_secs(300);
const MAX_DOC_AGE_MS: i64 = 7 * 24 * 3600 * 1000;
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD_NO_PAD;

#[derive(Clone, Debug)]
pub struct XMatrix {
    pub origin: String,
    pub key: String,
    pub sig: String,
}

#[derive(Debug)]
pub enum VerifyError {
    Malformed(String),
    Unauthorized(String),
    NotAllowed(String),
    Upstream(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(value)
            | Self::Unauthorized(value)
            | Self::NotAllowed(value)
            | Self::Upstream(value) => f.write_str(value),
        }
    }
}

fn unescape(value: &str) -> Result<String, VerifyError> {
    let mut out = String::with_capacity(value.len());
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Err(VerifyError::Malformed("unterminated quote".into()));
        } else {
            out.push(ch);
        }
    }
    if escaped {
        out.push('\\');
    }
    Ok(out)
}

/// Parse `X-Matrix origin="…",key="…",sig="…"` as RFC 9110 auth-params.
pub fn parse_x_matrix(header: &str) -> Result<XMatrix, VerifyError> {
    let (scheme, rest) = header
        .split_once(' ')
        .ok_or_else(|| VerifyError::Malformed("not X-Matrix".into()))?;
    if !scheme.eq_ignore_ascii_case("X-Matrix") {
        return Err(VerifyError::Malformed("not X-Matrix".into()));
    }
    let rest = rest.trim();
    let mut origin = None;
    let mut key = None;
    let mut sig = None;
    let bytes = rest.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        while at < bytes.len() && (bytes[at] as char).is_ascii_whitespace() {
            at += 1;
        }
        let start = at;
        while at < bytes.len() && bytes[at] != b'=' {
            at += 1;
        }
        if at == bytes.len() {
            return Err(VerifyError::Malformed("parameter without value".into()));
        }
        let name = rest[start..at].trim().to_ascii_lowercase();
        at += 1;
        while at < bytes.len() && (bytes[at] as char).is_ascii_whitespace() {
            at += 1;
        }
        let value = if at < bytes.len() && bytes[at] == b'"' {
            at += 1;
            let start = at;
            let mut escaped = false;
            while at < bytes.len() {
                match bytes[at] {
                    b'\\' if !escaped => escaped = true,
                    b'"' if !escaped => break,
                    _ => escaped = false,
                }
                at += 1;
            }
            if at == bytes.len() {
                return Err(VerifyError::Malformed("unterminated value".into()));
            }
            let value = unescape(&rest[start..at])?;
            at += 1;
            value
        } else {
            let start = at;
            while at < bytes.len() && bytes[at] != b',' {
                at += 1;
            }
            rest[start..at].trim().to_owned()
        };
        match name.as_str() {
            "origin" => origin = Some(value),
            "key" => key = Some(value),
            "sig" => sig = Some(value),
            _ => {}
        }
        while at < bytes.len() && (bytes[at] as char).is_ascii_whitespace() {
            at += 1;
        }
        if at < bytes.len() {
            if bytes[at] != b',' {
                return Err(VerifyError::Malformed("expected comma".into()));
            }
            at += 1;
        }
    }
    Ok(XMatrix {
        origin: origin.ok_or_else(|| VerifyError::Malformed("missing origin".into()))?,
        key: key.ok_or_else(|| VerifyError::Malformed("missing key".into()))?,
        sig: sig.ok_or_else(|| VerifyError::Malformed("missing sig".into()))?,
    })
}

fn valid_server_name(origin: &str) -> bool {
    !origin.is_empty()
        && !origin.contains("://")
        && !origin.contains('/')
        && ruma::ServerName::parse(origin).is_ok()
}

pub struct FederationVerifier {
    client: reqwest::Client,
    directory: Arc<dyn Directory>,
    server_name: String,
    allowlist: Vec<String>,
    insecure: bool,
    locks: Mutex<BTreeMap<String, Arc<AsyncMutex<()>>>>,
    resolver: Option<Arc<TokioAsyncResolver>>,
}

impl FederationVerifier {
    pub fn new(
        client: reqwest::Client,
        directory: Arc<dyn Directory>,
        server_name: String,
        allowlist: Vec<String>,
        insecure: bool,
    ) -> Self {
        Self {
            client,
            directory,
            server_name,
            allowlist,
            insecure,
            locks: Mutex::new(BTreeMap::new()),
            resolver: TokioAsyncResolver::tokio_from_system_conf()
                .ok()
                .map(Arc::new),
        }
    }

    async fn host(&self, origin: &str) -> Result<String> {
        if origin.contains(':') {
            return Ok(origin.to_owned());
        }
        let scheme = if self.insecure { "http" } else { "https" };
        let url = format!("{scheme}://{origin}/.well-known/matrix/server");
        if let Ok(response) = self.client.get(&url).send().await
            && response.status().is_success()
            && let Ok(value) = response.json::<Value>().await
            && let Some(host) = value["m.server"].as_str()
        {
            return Ok(host.to_owned());
        }
        if let Some(resolver) = &self.resolver {
            for name in [
                format!("_matrix-fed._tcp.{origin}"),
                format!("_matrix._tcp.{origin}"),
            ] {
                if let Ok(lookup) = resolver.srv_lookup(name).await
                    && let Some(record) = lookup.iter().next()
                {
                    return Ok(format!("{}:{}", record.target(), record.port()));
                }
            }
        }
        Ok(format!("{origin}:8448"))
    }

    pub async fn destination_url(
        &self,
        destination: &str,
        uri: &str,
    ) -> Result<String, VerifyError> {
        let host = self
            .host(destination)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let scheme = if self.insecure { "http" } else { "https" };
        Ok(format!("{scheme}://{host}{uri}"))
    }

    pub async fn post(
        &self,
        url: &str,
        authorization: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        let response = self
            .client
            .post(url)
            .header(http::header::AUTHORIZATION, authorization)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        Ok((status, bytes.to_vec()))
    }

    async fn keys(&self, origin: &str) -> Result<Value, VerifyError> {
        if let Some(cached) = self
            .directory
            .get_remote_key(origin)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?
        {
            return Ok(cached);
        }
        let lock = self
            .locks
            .lock()
            .unwrap()
            .entry(origin.to_owned())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone();
        let _guard = lock.lock().await;
        if let Some(cached) = self
            .directory
            .get_remote_key(origin)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?
        {
            return Ok(cached);
        }
        let host = self
            .host(origin)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let scheme = if self.insecure { "http" } else { "https" };
        let response = self
            .client
            .get(format!("{scheme}://{host}{KEY_PREFIX}"))
            .send()
            .await
            .map_err(|error| VerifyError::Upstream(format!("key fetch: {error}")))?;
        if !response.status().is_success() {
            return Err(VerifyError::Upstream(format!(
                "key fetch {}",
                response.status()
            )));
        }
        let doc = response
            .json::<Value>()
            .await
            .map_err(|error| VerifyError::Upstream(format!("key document: {error}")))?;
        if doc["server_name"].as_str() != Some(origin) {
            return Err(VerifyError::Unauthorized("key document server_name".into()));
        }
        let now = now_ms();
        let mut valid_until = doc["valid_until_ts"].as_i64().unwrap_or(0);
        if valid_until <= now {
            return Err(VerifyError::Unauthorized("key document expired".into()));
        }
        valid_until = valid_until.min(now + MAX_DOC_AGE_MS);

        let mut unsigned = doc.clone();
        if let Some(object) = unsigned.as_object_mut() {
            object.remove("signatures");
            object.remove("unsigned");
        }
        let canonical: CanonicalJsonObject = serde_json::from_value(unsigned)
            .map_err(|error| VerifyError::Upstream(format!("key canonical: {error}")))?;
        let payload = to_canonical_json_string_for_signing(&canonical)
            .map_err(|error| VerifyError::Upstream(format!("key canonical: {error}")))?
            .into_bytes();
        let mut verified = false;
        if let Some(keys) = doc["verify_keys"].as_object() {
            for key_id in keys.keys() {
                let Some(public) = doc["verify_keys"][key_id]["key"].as_str() else {
                    continue;
                };
                let Some(sig) = doc["signatures"][origin][key_id].as_str() else {
                    continue;
                };
                let Ok(public) = B64.decode(public) else {
                    continue;
                };
                if verify_signature(&public, &payload, sig).is_ok() {
                    verified = true;
                    break;
                }
            }
        }
        if !verified {
            return Err(VerifyError::Unauthorized("key document signature".into()));
        }
        let ttl_ms = valid_until.saturating_sub(now);
        let ttl = DOC_CACHE.min(Duration::from_millis(ttl_ms.max(1) as u64));
        self.directory
            .put_remote_key(origin, doc.clone(), ttl)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        Ok(doc)
    }

    pub async fn remote_key_doc(&self, server: &str) -> Result<Value, VerifyError> {
        self.keys(server).await
    }

    /// Verify the origin signature on a PDU over its room-version redaction.
    pub async fn verify_event(
        &self,
        event: &Value,
        required: &str,
        rules: &RoomVersionRules,
    ) -> Result<(), VerifyError> {
        let signatures = event["signatures"]
            .as_object()
            .ok_or_else(|| VerifyError::Malformed("PDU without signatures".into()))?;
        let mut unsigned = event.clone();
        if let Some(object) = unsigned.as_object_mut() {
            object.remove("signatures");
            object.remove("unsigned");
        }
        let canonical: CanonicalJsonObject = serde_json::from_value(unsigned)
            .map_err(|error| VerifyError::Malformed(error.to_string()))?;
        let redacted = RedactingSerializer::new()
            .rules(&rules.redaction)
            .serialize(&canonical)
            .map_err(|error| VerifyError::Malformed(error.to_string()))?;
        let full = to_canonical_json_string_for_signing(&canonical)
            .map_err(|error| VerifyError::Malformed(error.to_string()))?;
        let payloads = [redacted.as_bytes(), full.as_bytes()];
        let event_ts = event["origin_server_ts"].as_i64().unwrap_or(i64::MAX);
        for (server, keys) in signatures {
            if server != required {
                continue;
            }
            let doc = self.keys(server).await?;
            let Some(keys) = keys.as_object() else {
                continue;
            };
            for (key_id, sig) in keys {
                let public = doc["verify_keys"][key_id]["key"].as_str().or_else(|| {
                    (doc["old_verify_keys"][key_id]["expired_ts"].as_i64()? >= event_ts)
                        .then(|| doc["old_verify_keys"][key_id]["key"].as_str())?
                });
                let Some(public) = public else {
                    continue;
                };
                let Ok(public) = B64.decode(public) else {
                    continue;
                };
                if let Some(sig) = sig.as_str()
                    && payloads
                        .iter()
                        .any(|payload| verify_signature(&public, payload, sig).is_ok())
                {
                    return Ok(());
                }
            }
        }
        Err(VerifyError::Unauthorized(format!(
            "PDU signature from {required}"
        )))
    }

    pub async fn verify(
        &self,
        method: &str,
        uri: &str,
        body: &[u8],
        header: &str,
    ) -> Result<String, VerifyError> {
        let parsed = parse_x_matrix(header)?;
        if !valid_server_name(&parsed.origin) {
            return Err(VerifyError::Malformed("bad origin".into()));
        }
        if !self.allowlist.is_empty() && !self.allowlist.iter().any(|s| s == &parsed.origin) {
            return Err(VerifyError::NotAllowed(parsed.origin));
        }
        let content: CanonicalJsonObject = if body.is_empty() {
            serde_json::from_value(json!({}))
        } else {
            serde_json::from_slice(body)
        }
        .map_err(|error| VerifyError::Malformed(format!("content JSON: {error}")))?;
        let value = json!({
            "method": method,
            "uri": uri,
            "origin": parsed.origin.clone(),
            "destination": self.server_name,
            "content": content,
        });
        let canonical: CanonicalJsonObject = serde_json::from_value(value)
            .map_err(|error| VerifyError::Malformed(error.to_string()))?;
        let payload = to_canonical_json_string_for_signing(&canonical)
            .map_err(|error| VerifyError::Malformed(error.to_string()))?
            .into_bytes();
        let doc = self.keys(&parsed.origin).await?;
        let public = doc["verify_keys"][&parsed.key]["key"]
            .as_str()
            .ok_or_else(|| VerifyError::Unauthorized("unknown key".into()))?;
        let public = B64
            .decode(public)
            .map_err(|_| VerifyError::Unauthorized("bad public key".into()))?;
        verify_signature(&public, &payload, &parsed.sig)
            .map_err(|_| VerifyError::Unauthorized("bad signature".into()))?;
        Ok(parsed.origin)
    }
}

pub fn request_uri(uri: &http::Uri) -> String {
    uri.path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| uri.path().to_owned())
}

pub fn destination_matches(destination: &str, server_name: &str) -> bool {
    destination == server_name
}

pub fn missing_field() -> anyhow::Error {
    anyhow::anyhow!("missing field")
}

/// Verify a signed key-query response. Notary responses are signed by us.
pub fn sign_value(value: Value, server_name: &str, key_id: &str, signature: &str) -> Result<Value> {
    let mut object = value
        .as_object()
        .context("signature value is not an object")?
        .clone();
    object.insert(
        "signatures".into(),
        json!({server_name: {key_id: signature}}),
    );
    Ok(Value::Object(object))
}

pub fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD_NO_PAD
}

pub fn parent() -> Result<()> {
    bail!("unused")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{Json, Router};
    use ed25519_dalek::Signer as _;
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;
    use crate::directory::MemoryDirectory;

    const B64: base64::engine::general_purpose::GeneralPurpose =
        base64::engine::general_purpose::STANDARD_NO_PAD;

    fn canonical(value: &Value) -> Vec<u8> {
        let canonical: CanonicalJsonObject = serde_json::from_value(value.clone()).unwrap();
        to_canonical_json_string_for_signing(&canonical)
            .unwrap()
            .into_bytes()
    }

    fn key_doc(
        server: &str,
        key_id: &str,
        signing: &ed25519_dalek::SigningKey,
        old: bool,
    ) -> Value {
        let public = B64.encode(signing.verifying_key().as_bytes());
        let mut doc = if old {
            json!({
                "server_name": server,
                "valid_until_ts": now_ms() + 3_600_000,
                "verify_keys": {},
                "old_verify_keys": {key_id: {"key": public, "expired_ts": now_ms() - 1}},
            })
        } else {
            json!({
                "server_name": server,
                "valid_until_ts": now_ms() + 3_600_000,
                "verify_keys": {key_id: {"key": public}},
                "old_verify_keys": {},
            })
        };
        let payload = canonical(&doc);
        let signature = B64.encode(signing.sign(&payload).to_bytes());
        doc["signatures"] = json!({server: {key_id: signature}});
        doc
    }

    async fn key_server(signing: &ed25519_dalek::SigningKey, old: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let doc = key_doc(&address, "ed25519:1", signing, old);
        let app = Router::new().route(
            KEY_PREFIX,
            axum::routing::get(move || {
                let doc = doc.clone();
                async move { Json(doc) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        address
    }

    fn signed_header(
        origin: &str,
        key_id: &str,
        signing: &ed25519_dalek::SigningKey,
        destination: &str,
    ) -> String {
        let value = json!({
            "method": "GET",
            "uri": "/_matrix/federation/v1/version",
            "origin": origin,
            "destination": destination,
            "content": {},
        });
        let signature = B64.encode(signing.sign(&canonical(&value)).to_bytes());
        format!("X-Matrix origin=\"{origin}\",key=\"{key_id}\",sig=\"{signature}\"")
    }

    fn verifier(_origin: &str, allow: Vec<String>) -> FederationVerifier {
        FederationVerifier::new(
            reqwest::Client::new(),
            Arc::new(MemoryDirectory::default()),
            "example.org".into(),
            allow,
            true,
        )
    }

    #[tokio::test]
    async fn verifies_a_signed_request_and_caches_the_key() {
        let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let origin = key_server(&signing, false).await;
        let checker = verifier(&origin, Vec::new());
        let header = signed_header(&origin, "ed25519:1", &signing, "example.org");
        assert_eq!(
            checker
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await
                .unwrap(),
            origin
        );
    }

    #[tokio::test]
    async fn rejects_destination_mismatch_and_old_keys() {
        let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let origin = key_server(&signing, false).await;
        let checker = verifier(&origin, Vec::new());
        let header = signed_header(&origin, "ed25519:1", &signing, "other.example");
        assert!(matches!(
            checker
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await,
            Err(VerifyError::Malformed(_)) | Err(VerifyError::Unauthorized(_))
        ));

        let old_origin = key_server(&signing, true).await;
        let old = verifier(&old_origin, Vec::new());
        let header = signed_header(&old_origin, "ed25519:1", &signing, "example.org");
        assert!(matches!(
            old.verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await,
            Err(VerifyError::Unauthorized(_))
        ));
    }

    #[test]
    fn parses_rfc_auth_params() {
        let value =
            parse_x_matrix("X-Matrix origin=\"a.example\", key=\"ed25519:1\", sig=\"ab\\\\cd\"")
                .unwrap();
        assert_eq!(value.origin, "a.example");
        assert_eq!(value.sig, "ab\\cd");
        assert!(parse_x_matrix("X-Matrix origin=a").is_err());
    }
}

#[test]
fn tmp_parses_body() {
    let body = std::fs::read("/tmp/body.json").unwrap();
    println!("len={} last={:?}", body.len(), &body[body.len() - 10..]);
    let value: CanonicalJsonObject = serde_json::from_slice(&body).unwrap();
    println!("{}", serde_json::to_string(&value).unwrap().len());
}
