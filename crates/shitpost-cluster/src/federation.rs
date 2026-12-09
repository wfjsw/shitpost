//! Inbound S2S request verification and the bounded remote-key cache.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use hickory_resolver::TokioAsyncResolver;

use ruma::canonical_json::{CanonicalJsonObject, RedactingSerializer};
use ruma::room_version_rules::RoomVersionRules;
use ruma::signatures::to_canonical_json_string_for_signing;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::directory::Directory;
use crate::signer::{FederationSigner, sign_request, sign_request_get, verify_signature};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

const KEY_PREFIX: &str = "/_matrix/key/v2/server";
const WELL_KNOWN_PATH: &str = "/.well-known/matrix/server";
const DEFAULT_PORT: u16 = 8448;
const DOC_CACHE: Duration = Duration::from_secs(300);
const DISCOVERY_TTL: Duration = Duration::from_secs(300);
const MAX_CACHE_TTL: Duration = Duration::from_secs(48 * 3600);
const NEGATIVE_BACKOFF: Duration = Duration::from_secs(60);
const MAX_NEGATIVE_BACKOFF: Duration = Duration::from_secs(3600);
const MAX_DOC_AGE_MS: i64 = 7 * 24 * 3600 * 1000;
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD_NO_PAD;

#[derive(Clone, Debug)]
pub struct XMatrix {
    pub origin: String,
    pub destination: String,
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
    let mut destination = None;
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
            "destination" => destination = Some(value),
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
        destination: destination
            .ok_or_else(|| VerifyError::Malformed("missing destination".into()))?,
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

/// An `m.server` value is a bare server name with an optional port.
fn valid_m_server(value: &str) -> bool {
    !value.is_empty()
        && !value.contains("://")
        && !value.contains('/')
        && !value.contains('@')
        && ruma::ServerName::parse(value).is_ok()
}

/// Split a server name into its URL host (IPv6 kept bracketed) and port.
fn split_server(server: &str) -> (String, Option<u16>) {
    if let Some(rest) = server.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|port| port.parse().ok());
        return (format!("[{host}]"), port);
    }
    if let Some((host, port)) = server.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
        && !host.contains(':')
    {
        return (host.to_owned(), Some(port));
    }
    (server.to_owned(), None)
}

fn ip_literal(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

fn normalize_host(host: &str) -> String {
    host.trim_matches(['[', ']']).to_ascii_lowercase()
}

fn cache_ttl(headers: &http::HeaderMap) -> Duration {
    let seconds = headers
        .get(http::header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value.split(',').find_map(|part| {
                let (name, value) = part.trim().split_once('=')?;
                name.trim()
                    .eq_ignore_ascii_case("max-age")
                    .then(|| value.trim().parse::<u64>().ok())
                    .flatten()
            })
        });
    seconds
        .map(Duration::from_secs)
        .unwrap_or(DISCOVERY_TTL)
        .clamp(Duration::from_secs(1), MAX_CACHE_TTL)
}

fn negative_backoff(failures: u32) -> Duration {
    (NEGATIVE_BACKOFF * (1u32 << failures.min(6))).min(MAX_NEGATIVE_BACKOFF)
}

#[derive(Clone, Debug)]
struct Route {
    /// URL host; for SRV routes this is the name whose certificate is checked,
    /// not the transport target.
    host: String,
    port: u16,
    target: Option<(String, u16)>,
    host_header: String,
    sni: bool,
    addrs: Vec<SocketAddr>,
}

impl Route {
    fn fallback(server: &str) -> Self {
        let (host, port) = split_server(server);
        Self {
            sni: ip_literal(&host).is_none(),
            host,
            port: port.unwrap_or(DEFAULT_PORT),
            target: None,
            host_header: server.to_owned(),
            addrs: Vec::new(),
        }
    }

    fn url(&self, scheme: &str, uri: &str) -> String {
        format!("{scheme}://{}:{}{uri}", self.host, self.port)
    }

    fn remote(&self) -> bool {
        self.sni && !self.addrs.is_empty()
    }
}

#[derive(Clone)]
struct Probe<T> {
    value: Option<T>,
    expires: Instant,
    failures: u32,
}

#[derive(Clone, Default)]
struct Transport {
    addrs: Vec<SocketAddr>,
    host_header: String,
    remote: bool,
}

struct DiscoveryResolver {
    inner: Arc<TokioAsyncResolver>,
    transports: Arc<Mutex<BTreeMap<String, Transport>>>,
}

impl reqwest::dns::Resolve for DiscoveryResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let key = normalize_host(name.as_str());
        let transports = self.transports.clone();
        let inner = self.inner.clone();
        Box::pin(async move {
            let addrs = transports
                .lock()
                .unwrap()
                .get(&key)
                .map(|transport| transport.addrs.clone());
            if let Some(addrs) = addrs {
                let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                return Ok(addrs);
            }
            let lookup = inner
                .lookup_ip(key)
                .await
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: Vec<SocketAddr> = lookup.iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

pub struct FederationVerifier {
    client: reqwest::Client,
    discovery_client: Option<reqwest::Client>,
    directory: Arc<dyn Directory>,
    server_name: String,
    allowlist: Vec<String>,
    insecure: bool,
    locks: Mutex<BTreeMap<String, Arc<AsyncMutex<()>>>>,
    resolver: Option<Arc<TokioAsyncResolver>>,
    transports: Arc<Mutex<BTreeMap<String, Transport>>>,
    routes: Mutex<BTreeMap<String, Probe<Route>>>,
    well_known: Mutex<BTreeMap<String, Probe<String>>>,
    srv: Mutex<BTreeMap<String, Probe<(String, u16)>>>,
    #[cfg(test)]
    route_overrides: Mutex<BTreeMap<String, Route>>,
}

impl FederationVerifier {
    pub fn new(
        client: reqwest::Client,
        directory: Arc<dyn Directory>,
        server_name: String,
        allowlist: Vec<String>,
        insecure: bool,
    ) -> Self {
        let resolver = TokioAsyncResolver::tokio_from_system_conf()
            .ok()
            .map(Arc::new);
        let transports = Arc::new(Mutex::new(BTreeMap::new()));
        let discovery_client = resolver.as_ref().and_then(|inner| {
            reqwest::Client::builder()
                .dns_resolver(Arc::new(DiscoveryResolver {
                    inner: inner.clone(),
                    transports: transports.clone(),
                }))
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok()
        });
        Self {
            client,
            discovery_client,
            directory,
            server_name,
            allowlist,
            insecure,
            locks: Mutex::new(BTreeMap::new()),
            resolver,
            transports,
            routes: Mutex::new(BTreeMap::new()),
            well_known: Mutex::new(BTreeMap::new()),
            srv: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            route_overrides: Mutex::new(BTreeMap::new()),
        }
    }

    fn remember(&self, route: &Route) {
        self.transports.lock().unwrap().insert(
            normalize_host(&route.host),
            Transport {
                addrs: route.addrs.clone(),
                host_header: route.host_header.clone(),
                remote: route.remote(),
            },
        );
    }

    /// Resolve `server` to a transport route, honouring well-known/SRV caches.
    async fn route(&self, server: &str) -> Result<Route, VerifyError> {
        let now = Instant::now();
        {
            let routes = self.routes.lock().unwrap();
            if let Some(entry) = routes.get(server)
                && entry.expires > now
            {
                let route = entry
                    .value
                    .clone()
                    .unwrap_or_else(|| Route::fallback(server));
                self.remember(&route);
                return Ok(route);
            }
        }
        #[cfg(test)]
        if let Some(route) = self.route_overrides.lock().unwrap().get(server).cloned() {
            self.remember(&route);
            return Ok(route);
        }
        let failures = self
            .routes
            .lock()
            .unwrap()
            .get(server)
            .map_or(0, |entry| entry.failures);
        match self.discover(server).await {
            Ok((route, ttl)) => {
                self.remember(&route);
                self.routes.lock().unwrap().insert(
                    server.to_owned(),
                    Probe {
                        value: Some(route.clone()),
                        expires: now + ttl.min(DISCOVERY_TTL),
                        failures: 0,
                    },
                );
                Ok(route)
            }
            Err(_) => {
                let route = Route::fallback(server);
                self.remember(&route);
                self.routes.lock().unwrap().insert(
                    server.to_owned(),
                    Probe {
                        value: None,
                        expires: now + negative_backoff(failures),
                        failures: failures + 1,
                    },
                );
                Ok(route)
            }
        }
    }

    async fn discover(&self, server: &str) -> Result<(Route, Duration), VerifyError> {
        let (host, port) = split_server(server);
        // IP literals bypass well-known and SRV.
        if let Some(ip) = ip_literal(&host) {
            let port = port.unwrap_or(DEFAULT_PORT);
            return Ok((
                Route {
                    host,
                    port,
                    target: None,
                    host_header: server.to_owned(),
                    sni: false,
                    addrs: vec![SocketAddr::new(ip, port)],
                },
                DISCOVERY_TTL,
            ));
        }
        // An explicit port resolves the host itself.
        if let Some(port) = port {
            let addrs = self.lookup(&host).await?;
            return Ok((
                Route {
                    host,
                    port,
                    target: None,
                    host_header: server.to_owned(),
                    sni: true,
                    addrs,
                },
                DISCOVERY_TTL,
            ));
        }
        let (delegated, ttl) = self.well_known(server).await;
        if let Some(delegated) = delegated {
            let (host, port) = split_server(&delegated);
            if let Some(ip) = ip_literal(&host) {
                let port = port.unwrap_or(DEFAULT_PORT);
                return Ok((
                    Route {
                        host,
                        port,
                        target: None,
                        host_header: delegated,
                        sni: false,
                        addrs: vec![SocketAddr::new(ip, port)],
                    },
                    ttl,
                ));
            }
            if let Some(port) = port {
                let addrs = self.lookup(&host).await?;
                return Ok((
                    Route {
                        host,
                        port,
                        target: None,
                        host_header: delegated,
                        sni: true,
                        addrs,
                    },
                    ttl,
                ));
            }
            let (route, srv_ttl) = self.srv_route(&host, &delegated).await?;
            return Ok((route, ttl.min(srv_ttl)));
        }
        let (route, ttl) = self.srv_route(&host, server).await?;
        Ok((route, ttl))
    }

    /// SRV on `name`, then plain A/AAAA with the federation default port. The
    /// original name stays the certificate name, `Host` and SNI while the
    /// transport connects to the SRV target.
    async fn srv_route(
        &self,
        name: &str,
        host_header: &str,
    ) -> Result<(Route, Duration), VerifyError> {
        let (target, port, ttl) = match self.srv(name).await {
            Some(found) => found,
            None => {
                let addrs = self.lookup(name).await?;
                return Ok((
                    Route {
                        host: name.to_owned(),
                        port: DEFAULT_PORT,
                        target: None,
                        host_header: host_header.to_owned(),
                        sni: true,
                        addrs,
                    },
                    DISCOVERY_TTL,
                ));
            }
        };
        let addrs = self.lookup(&target).await?;
        Ok((
            Route {
                host: name.to_owned(),
                port,
                target: Some((target.clone(), port)),
                host_header: host_header.to_owned(),
                sni: true,
                addrs,
            },
            ttl,
        ))
    }

    async fn lookup(&self, host: &str) -> Result<Vec<SocketAddr>, VerifyError> {
        let resolver = self
            .resolver
            .as_ref()
            .ok_or_else(|| VerifyError::Upstream("no DNS resolver".into()))?;
        let lookup = resolver
            .lookup_ip(host.trim_matches(['[', ']']))
            .await
            .map_err(|error| VerifyError::Upstream(format!("resolve {host}: {error}")))?;
        let addrs: Vec<_> = lookup.iter().map(|ip| SocketAddr::new(ip, 0)).collect();
        if addrs.is_empty() {
            return Err(VerifyError::Upstream(format!("no address for {host}")));
        }
        Ok(addrs)
    }

    async fn well_known(&self, server: &str) -> (Option<String>, Duration) {
        let now = Instant::now();
        {
            let cache = self.well_known.lock().unwrap();
            if let Some(entry) = cache.get(server)
                && entry.expires > now
            {
                return (
                    entry.value.clone(),
                    entry.expires.saturating_duration_since(now),
                );
            }
        }
        let failures = self
            .well_known
            .lock()
            .unwrap()
            .get(server)
            .map_or(0, |entry| entry.failures);
        match self.fetch_well_known(server).await {
            Some((host, ttl)) => {
                self.well_known.lock().unwrap().insert(
                    server.to_owned(),
                    Probe {
                        value: Some(host.clone()),
                        expires: now + ttl,
                        failures: 0,
                    },
                );
                (Some(host), ttl)
            }
            None => {
                let backoff = negative_backoff(failures);
                self.well_known.lock().unwrap().insert(
                    server.to_owned(),
                    Probe {
                        value: None,
                        expires: now + backoff,
                        failures: failures + 1,
                    },
                );
                (None, backoff)
            }
        }
    }

    async fn fetch_well_known(&self, server: &str) -> Option<(String, Duration)> {
        let scheme = if self.insecure { "http" } else { "https" };
        let response = self
            .client
            .get(format!("{scheme}://{server}{WELL_KNOWN_PATH}"))
            .send()
            .await
            .ok()?;
        let ttl = cache_ttl(response.headers());
        if !response.status().is_success() {
            return None;
        }
        let value = response.json::<Value>().await.ok()?;
        let host = value["m.server"].as_str()?.trim().to_ascii_lowercase();
        valid_m_server(&host).then_some((host, ttl))
    }

    async fn srv(&self, name: &str) -> Option<(String, u16, Duration)> {
        let now = Instant::now();
        {
            let cache = self.srv.lock().unwrap();
            if let Some(entry) = cache.get(name)
                && entry.expires > now
            {
                return entry.value.clone().map(|(target, port)| {
                    (target, port, entry.expires.saturating_duration_since(now))
                });
            }
        }
        let failures = self
            .srv
            .lock()
            .unwrap()
            .get(name)
            .map_or(0, |entry| entry.failures);
        match self.lookup_srv(name).await {
            Some((target, port)) => {
                self.srv.lock().unwrap().insert(
                    name.to_owned(),
                    Probe {
                        value: Some((target.clone(), port)),
                        expires: now + DISCOVERY_TTL,
                        failures: 0,
                    },
                );
                Some((target, port, DISCOVERY_TTL))
            }
            None => {
                let backoff = negative_backoff(failures);
                self.srv.lock().unwrap().insert(
                    name.to_owned(),
                    Probe {
                        value: None,
                        expires: now + backoff,
                        failures: failures + 1,
                    },
                );
                None
            }
        }
    }

    async fn lookup_srv(&self, name: &str) -> Option<(String, u16)> {
        let resolver = self.resolver.as_ref()?;
        for service in ["_matrix-fed._tcp", "_matrix._tcp"] {
            if let Ok(lookup) = resolver.srv_lookup(format!("{service}.{name}")).await
                && let Some(record) = lookup.iter().next()
            {
                let target = record
                    .target()
                    .to_string()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                return Some((target, record.port()));
            }
        }
        None
    }

    pub async fn destination_url(
        &self,
        destination: &str,
        uri: &str,
    ) -> Result<String, VerifyError> {
        Ok(self.destination_route(destination, uri).await?.0)
    }

    /// URL and the SRV target the transport actually connects to, when one
    /// replaced the queried name.
    pub async fn destination_route(
        &self,
        destination: &str,
        uri: &str,
    ) -> Result<(String, Option<(String, u16)>), VerifyError> {
        let route = self.route(destination).await?;
        let scheme = if self.insecure { "http" } else { "https" };
        Ok((route.url(scheme, uri), route.target.clone()))
    }

    pub async fn post(
        &self,
        url: &str,
        authorization: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        self.request(reqwest::Method::POST, url, authorization, body)
            .await
    }

    pub async fn put(
        &self,
        url: &str,
        authorization: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        self.request(reqwest::Method::PUT, url, authorization, body)
            .await
    }

    async fn request(
        &self,
        method: reqwest::Method,
        url: &str,
        authorization: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        let parsed = reqwest::Url::parse(url)
            .map_err(|error| VerifyError::Malformed(format!("url: {error}")))?;
        let key = normalize_host(parsed.host_str().unwrap_or_default());
        let (remote, host_header) = {
            let transports = self.transports.lock().unwrap();
            match transports.get(&key) {
                Some(transport) => (transport.remote, Some(transport.host_header.clone())),
                None => (false, None),
            }
        };
        let client = match (&self.discovery_client, remote && ip_literal(&key).is_none()) {
            (Some(client), true) => client,
            _ => &self.client,
        };
        let mut request = client
            .request(method, url)
            .header(http::header::AUTHORIZATION, authorization)
            .header(http::header::CONTENT_TYPE, "application/json");
        if let Some(host) = host_header {
            request = request.header(http::header::HOST, host);
        }
        let response = request
            .body(body)
            .send()
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let status = response.status().as_u16();
        let bytes = read_bounded(response).await?;
        Ok((status, bytes))
    }

    /// Signed federation GET. `accept` is forwarded for media negotiation.
    pub async fn signed_get(
        &self,
        signer: &dyn FederationSigner,
        destination: &str,
        uri: &str,
        accept: Option<&str>,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        let header = sign_request_get(signer, &self.server_name, destination, "GET", uri)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let route = self.route(destination).await?;
        let scheme = if self.insecure { "http" } else { "https" };
        let client = match (&self.discovery_client, route.remote()) {
            (Some(client), true) => client,
            _ => &self.client,
        };
        let mut request = client
            .get(route.url(scheme, uri))
            .header(http::header::HOST, &route.host_header)
            .header(http::header::AUTHORIZATION, header);
        if let Some(accept) = accept {
            request = request.header(http::header::ACCEPT, accept);
        }
        let response = request
            .send()
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let status = response.status().as_u16();
        let bytes = read_bounded(response).await?;
        Ok((status, bytes))
    }

    /// Signed federation POST with a JSON body.
    pub async fn signed_post(
        &self,
        signer: &dyn FederationSigner,
        destination: &str,
        uri: &str,
        body: &Value,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        let header = sign_request(signer, &self.server_name, destination, "POST", uri, body)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let route = self.route(destination).await?;
        let scheme = if self.insecure { "http" } else { "https" };
        let client = match (&self.discovery_client, route.remote()) {
            (Some(client), true) => client,
            _ => &self.client,
        };
        let response = client
            .post(route.url(scheme, uri))
            .header(http::header::HOST, &route.host_header)
            .header(http::header::AUTHORIZATION, header)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(
                serde_json::to_vec(body)
                    .map_err(|error| VerifyError::Upstream(error.to_string()))?,
            )
            .send()
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let status = response.status().as_u16();
        let bytes = read_bounded(response).await?;
        Ok((status, bytes))
    }

    /// Signed federation PUT with a JSON body (`send_join`, `send_knock`).
    pub async fn signed_put(
        &self,
        signer: &dyn FederationSigner,
        destination: &str,
        uri: &str,
        body: &Value,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        let header = sign_request(signer, &self.server_name, destination, "PUT", uri, body)
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let route = self.route(destination).await?;
        let scheme = if self.insecure { "http" } else { "https" };
        let client = match (&self.discovery_client, route.remote()) {
            (Some(client), true) => client,
            _ => &self.client,
        };
        let response = client
            .put(route.url(scheme, uri))
            .header(http::header::HOST, &route.host_header)
            .header(http::header::AUTHORIZATION, header)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(
                serde_json::to_vec(body)
                    .map_err(|error| VerifyError::Upstream(error.to_string()))?,
            )
            .send()
            .await
            .map_err(|error| VerifyError::Upstream(error.to_string()))?;
        let status = response.status().as_u16();
        let bytes = read_bounded(response).await?;
        Ok((status, bytes))
    }

    async fn keys(&self, origin: &str, minimum: Option<i64>) -> Result<Value, VerifyError> {
        self.keys_with(origin, minimum, false).await
    }

    async fn keys_with(
        &self,
        origin: &str,
        minimum: Option<i64>,
        refresh: bool,
    ) -> Result<Value, VerifyError> {
        if !refresh
            && let Some(cached) = self
                .directory
                .get_remote_key(origin)
                .await
                .map_err(|error| VerifyError::Upstream(error.to_string()))?
            && minimum
                .is_none_or(|minimum| cached["valid_until_ts"].as_i64().unwrap_or(0) >= minimum)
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
        if !refresh
            && let Some(cached) = self
                .directory
                .get_remote_key(origin)
                .await
                .map_err(|error| VerifyError::Upstream(error.to_string()))?
            && minimum
                .is_none_or(|minimum| cached["valid_until_ts"].as_i64().unwrap_or(0) >= minimum)
        {
            return Ok(cached);
        }
        let route = self.route(origin).await?;
        let scheme = if self.insecure { "http" } else { "https" };
        let client = match (&self.discovery_client, route.remote()) {
            (Some(client), true) => client,
            _ => &self.client,
        };
        let request = client
            .get(route.url(scheme, KEY_PREFIX))
            .header(http::header::HOST, &route.host_header);
        let response = request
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
        if doc["server_name"]
            .as_str()
            .is_none_or(|name| !name.eq_ignore_ascii_case(origin))
        {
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
        self.keys(server, None).await
    }

    /// Fetch a remote key document that stays valid at least until `minimum`.
    pub async fn remote_key_doc_until(
        &self,
        server: &str,
        minimum: Option<i64>,
    ) -> Result<Value, VerifyError> {
        self.keys(server, minimum).await
    }

    /// Verify the origin signature on a PDU over its room-version redaction.
    pub async fn verify_event(
        &self,
        event: &Value,
        required: &str,
        rules: &RoomVersionRules,
    ) -> Result<(), VerifyError> {
        self.verify_event_inner(event, required, rules, None).await
    }

    /// Verify a PDU using an already-built key document for the local server.
    /// Other required domains (notably a v1/v2 event-ID domain) still use the
    /// normal remote key cache.
    pub async fn verify_event_with_local_doc(
        &self,
        event: &Value,
        required: &str,
        rules: &RoomVersionRules,
        local_server: &str,
        local_doc: &Value,
    ) -> Result<(), VerifyError> {
        self.verify_event_inner(event, required, rules, Some((local_server, local_doc)))
            .await
    }

    async fn verify_event_inner(
        &self,
        event: &Value,
        required: &str,
        rules: &RoomVersionRules,
        local: Option<(&str, &Value)>,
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

        // Room versions 1 and 2 carry a server-named event ID that is not
        // covered by the content hash, so the event-ID domain must sign too.
        let mut required_servers = vec![required];
        if rules.event_id_format == ruma::room_version_rules::EventIdFormatVersion::V1 {
            let event_id = event["event_id"]
                .as_str()
                .ok_or_else(|| VerifyError::Malformed("v1/v2 PDU without event_id".into()))?;
            let domain = event_id
                .trim_start_matches('$')
                .split_once(':')
                .map(|(_, domain)| domain)
                .ok_or_else(|| VerifyError::Malformed("event_id without domain".into()))?;
            if !valid_server_name(domain) {
                return Err(VerifyError::Malformed("bad event_id domain".into()));
            }
            if domain != required {
                required_servers.push(domain);
            }
        }

        for required_server in required_servers {
            let Some(keys) = signatures.get(required_server).and_then(Value::as_object) else {
                return Err(VerifyError::Unauthorized(format!(
                    "PDU signature from {required_server}"
                )));
            };
            let local_doc =
                local.and_then(|(server, doc)| (server == required_server).then_some(doc));
            let mut doc = match local_doc {
                Some(doc) => std::borrow::Cow::Borrowed(doc),
                None => std::borrow::Cow::Owned(self.keys(required_server, None).await?),
            };
            let mut verified = verify_pdu_with_doc(&doc, keys, event_ts, rules, &payloads);
            if !verified && local_doc.is_none() {
                // The origin may have rotated after our cache was written.
                doc = std::borrow::Cow::Owned(self.keys_with(required_server, None, true).await?);
                verified = verify_pdu_with_doc(&doc, keys, event_ts, rules, &payloads);
            }
            if !verified {
                return Err(VerifyError::Unauthorized(format!(
                    "PDU signature from {required_server}"
                )));
            }
        }
        Ok(())
    }

    pub async fn verify(
        &self,
        method: &str,
        uri: &str,
        body: &[u8],
        header: &str,
    ) -> Result<String, VerifyError> {
        let parsed = parse_x_matrix(header)?;
        let signed_origin = parsed.origin;
        let origin = signed_origin.to_ascii_lowercase();
        if !valid_server_name(&origin) {
            return Err(VerifyError::Malformed("bad origin".into()));
        }
        if !valid_server_name(&parsed.destination) {
            return Err(VerifyError::Malformed("bad destination".into()));
        }
        if !destination_matches(&parsed.destination, &self.server_name) {
            return Err(VerifyError::Unauthorized(format!(
                "destination {}",
                parsed.destination
            )));
        }
        if !self.allowlist.is_empty()
            && !self
                .allowlist
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&origin))
        {
            return Err(VerifyError::NotAllowed(origin));
        }
        let mut value = json!({
            "method": method,
            "uri": uri,
            "origin": signed_origin,
            "destination": parsed.destination,
        });
        if !body.is_empty() {
            let content: Value = serde_json::from_slice(body)
                .map_err(|error| VerifyError::Malformed(format!("content JSON: {error}")))?;
            value["content"] = content;
        }
        let canonical: CanonicalJsonObject = serde_json::from_value(value)
            .map_err(|error| VerifyError::Malformed(error.to_string()))?;
        let payload = to_canonical_json_string_for_signing(&canonical)
            .map_err(|error| VerifyError::Malformed(error.to_string()))?
            .into_bytes();
        let mut doc = self.keys(&origin, None).await?;
        if !verify_request_with_doc(&doc, &parsed.key, &payload, &parsed.sig) {
            // A missing key after a rotation is not a verdict on the request.
            doc = self.keys_with(&origin, None, true).await?;
        }
        if !verify_request_with_doc(&doc, &parsed.key, &payload, &parsed.sig) {
            return Err(VerifyError::Unauthorized("bad signature".into()));
        }
        Ok(origin)
    }
}

fn verify_request_with_doc(doc: &Value, key_id: &str, payload: &[u8], sig: &str) -> bool {
    let Some(public) = doc["verify_keys"][key_id]["key"].as_str() else {
        return false;
    };
    let Ok(public) = B64.decode(public) else {
        return false;
    };
    verify_signature(&public, payload, sig).is_ok()
}

fn verify_pdu_with_doc(
    doc: &Value,
    keys: &serde_json::Map<String, Value>,
    event_ts: i64,
    rules: &RoomVersionRules,
    payloads: &[&[u8]],
) -> bool {
    let valid_until = doc["valid_until_ts"]
        .as_i64()
        .unwrap_or(0)
        .min(now_ms() + MAX_DOC_AGE_MS);
    for (key_id, sig) in keys {
        let public = if let Some(current) = doc["verify_keys"][key_id]["key"].as_str() {
            // v1-v4 ignore valid_until_ts; later versions require the event to
            // fall inside the key's validity window.
            (!rules.enforce_key_validity || event_ts <= valid_until).then_some(current)
        } else {
            let old = &doc["old_verify_keys"][key_id];
            match (old["key"].as_str(), old["expired_ts"].as_i64()) {
                // The old-key boundary is strict.
                (Some(public), Some(expired_ts)) if event_ts < expired_ts => Some(public),
                _ => None,
            }
        };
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
            return true;
        }
    }
    false
}

/// Federation bodies are bounded before they reach serde/cache: a remote
/// without a truthful Content-Length cannot grow memory without limit.
const MAX_FEDERATION_BODY: usize = 64 * 1024 * 1024;

async fn read_bounded(mut response: reqwest::Response) -> Result<Vec<u8>, VerifyError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_FEDERATION_BODY as u64)
    {
        return Err(VerifyError::Upstream("federation body too large".into()));
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| VerifyError::Upstream(error.to_string()))?
    {
        if out.len().saturating_add(chunk.len()) > MAX_FEDERATION_BODY {
            return Err(VerifyError::Upstream("federation body too large".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub fn request_uri(uri: &http::Uri) -> String {
    uri.path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| uri.path().to_owned())
}

pub fn destination_matches(destination: &str, server_name: &str) -> bool {
    destination.eq_ignore_ascii_case(server_name)
}

/// Clamp a notary `minimum_valid_until_ts` into the window a key document may
/// claim: not in the past, and never more than seven days ahead.
pub fn minimum_valid_until_ts(requested: Option<i64>, now: i64) -> i64 {
    requested
        .unwrap_or(now + MAX_DOC_AGE_MS)
        .clamp(now, now + MAX_DOC_AGE_MS)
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

    use axum::http::HeaderMap;
    use axum::{Json, Router};
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::json;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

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

    /// Sign `value` for `entity`, replacing any signatures object.
    fn sign_for(value: &mut Value, entity: &str, key_id: &str, signing: &SigningKey) {
        let mut unsigned = value.clone();
        if let Some(object) = unsigned.as_object_mut() {
            object.remove("signatures");
            object.remove("unsigned");
        }
        let signature = B64.encode(signing.sign(&canonical(&unsigned)).to_bytes());
        value["signatures"] = json!({entity: {key_id: signature}});
    }

    fn current_doc(key_id: &str, signing: &SigningKey, valid_until: i64) -> Value {
        json!({
            "valid_until_ts": valid_until,
            "verify_keys": {key_id: {"key": B64.encode(signing.verifying_key().as_bytes())}},
            "old_verify_keys": {},
        })
    }

    async fn key_server(mut doc: Value, doc_key_id: &str, doc_signing: &SigningKey) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        doc["server_name"] = json!(address);
        sign_for(&mut doc, &address, doc_key_id, doc_signing);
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

    fn event(event_id: &str, sender_server: &str, ts: i64) -> Value {
        json!({
            "event_id": event_id,
            "type": "m.room.message",
            "room_id": format!("!room:{sender_server}"),
            "sender": format!("@user:{sender_server}"),
            "origin_server_ts": ts,
            "content": {},
            "depth": 1,
            "prev_events": [],
            "auth_events": [],
            "hashes": {"sha256": "hash"},
            "signatures": {},
        })
    }

    fn signed_header(
        origin: &str,
        key_id: &str,
        signing: &SigningKey,
        destination: &str,
        content: Option<Value>,
    ) -> String {
        let mut value = json!({
            "method": "GET",
            "uri": "/_matrix/federation/v1/version",
            "origin": origin,
            "destination": destination,
        });
        if let Some(content) = content {
            value["content"] = content;
        }
        let signature = B64.encode(signing.sign(&canonical(&value)).to_bytes());
        format!(
            "X-Matrix origin=\"{origin}\",destination=\"{destination}\",key=\"{key_id}\",sig=\"{signature}\""
        )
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
    async fn verifies_a_signed_get_without_content_and_caches_the_key() {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let origin = key_server(
            current_doc("ed25519:1", &signing, now_ms() + 3_600_000),
            "ed25519:1",
            &signing,
        )
        .await;
        let checker = verifier(&origin, Vec::new());
        let header = signed_header(&origin, "ed25519:1", &signing, "example.org", None);
        assert_eq!(
            checker
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await
                .unwrap(),
            origin
        );
        assert!(
            checker
                .directory
                .get_remote_key(&origin)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn an_empty_body_must_not_carry_content() {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let origin = key_server(
            current_doc("ed25519:1", &signing, now_ms() + 3_600_000),
            "ed25519:1",
            &signing,
        )
        .await;
        let checker = verifier(&origin, Vec::new());
        let header = signed_header(
            &origin,
            "ed25519:1",
            &signing,
            "example.org",
            Some(json!({})),
        );
        assert!(matches!(
            checker
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await,
            Err(VerifyError::Unauthorized(_))
        ));
        let header = signed_header(
            &origin,
            "ed25519:1",
            &signing,
            "example.org",
            Some(json!({"a": 1})),
        );
        assert_eq!(
            checker
                .verify(
                    "GET",
                    "/_matrix/federation/v1/version",
                    b"{\"a\":1}",
                    &header
                )
                .await
                .unwrap(),
            origin
        );
    }

    #[tokio::test]
    async fn allowlist_matches_server_names_case_insensitively() {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let origin = key_server(
            current_doc("ed25519:1", &signing, now_ms() + 3_600_000),
            "ed25519:1",
            &signing,
        )
        .await;
        let header = signed_header(&origin, "ed25519:1", &signing, "example.org", None);
        let allowed = verifier(&origin, vec![origin.to_ascii_uppercase()]);
        assert_eq!(
            allowed
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await
                .unwrap(),
            origin
        );
        let denied = verifier(&origin, vec!["other.example".into()]);
        assert!(matches!(
            denied
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await,
            Err(VerifyError::NotAllowed(_))
        ));
    }

    #[tokio::test]
    async fn origin_is_canonicalised_for_cache_and_return() {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let mut doc = current_doc("ed25519:1", &signing, now_ms() + 3_600_000);
        doc["server_name"] = json!("example.org");
        let checker = verifier("example.org", Vec::new());
        checker
            .directory
            .put_remote_key("example.org", doc, Duration::from_secs(60))
            .await
            .unwrap();
        let header = signed_header("EXAMPLE.ORG", "ed25519:1", &signing, "example.org", None);
        assert_eq!(
            checker
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await
                .unwrap(),
            "example.org"
        );
        assert!(
            checker
                .directory
                .get_remote_key("example.org")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn rejects_destination_mismatch_and_old_keys() {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let origin = key_server(
            current_doc("ed25519:1", &signing, now_ms() + 3_600_000),
            "ed25519:1",
            &signing,
        )
        .await;
        let checker = verifier(&origin, Vec::new());
        let header = signed_header(&origin, "ed25519:1", &signing, "other.example", None);
        assert!(matches!(
            checker
                .verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await,
            Err(VerifyError::Unauthorized(_))
        ));

        let mut doc = current_doc("ed25519:1", &signing, now_ms() + 3_600_000);
        doc["verify_keys"] = json!({});
        doc["old_verify_keys"] = json!({
            "ed25519:1": {"key": B64.encode(signing.verifying_key().as_bytes()), "expired_ts": now_ms() - 1}
        });
        let old_origin = key_server(doc, "ed25519:1", &signing).await;
        let old = verifier(&old_origin, Vec::new());
        let header = signed_header(&old_origin, "ed25519:1", &signing, "example.org", None);
        assert!(matches!(
            old.verify("GET", "/_matrix/federation/v1/version", b"", &header)
                .await,
            Err(VerifyError::Unauthorized(_))
        ));
    }

    #[test]
    fn m_server_grammar_is_enforced() {
        assert!(valid_m_server("example.org"));
        assert!(valid_m_server("example.org:8448"));
        assert!(valid_m_server("127.0.0.1:8448"));
        assert!(valid_m_server("[::1]:8448"));
        assert!(!valid_m_server(""));
        assert!(!valid_m_server("https://example.org"));
        assert!(!valid_m_server("example.org/path"));
        assert!(!valid_m_server("user@example.org"));
        assert!(!valid_m_server("bad host"));
    }

    #[tokio::test]
    async fn ip_literals_bypass_well_known_and_default_the_port() {
        let checker = verifier("", Vec::new());
        let route = checker.route("127.0.0.1").await.unwrap();
        assert_eq!(route.host, "127.0.0.1");
        assert_eq!(route.port, 8448);
        assert!(!route.sni);
        assert_eq!(route.host_header, "127.0.0.1");

        let route = checker.route("[::1]:9999").await.unwrap();
        assert_eq!(route.host, "[::1]");
        assert_eq!(route.port, 9999);
        assert!(!route.sni);
    }

    #[tokio::test]
    async fn srv_transport_keeps_the_original_host_and_sni_name() {
        let (tx, rx) = oneshot::channel();
        let tx = Arc::new(Mutex::new(Some(tx)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().route(
            "/x",
            axum::routing::any(move |headers: HeaderMap| {
                let tx = tx.clone();
                async move {
                    let host = headers
                        .get(http::header::HOST)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    if let Some(tx) = tx.lock().unwrap().take() {
                        let _ = tx.send(host.clone());
                    }
                    Json(json!({"host": host}))
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        tokio::task::yield_now().await;

        let checker = verifier("", Vec::new());
        // The URL carries the certificate name, not the SRV target.
        checker.route_overrides.lock().unwrap().insert(
            "origin.example".into(),
            Route {
                host: "origin.example".into(),
                port,
                target: None,
                host_header: "origin.example".into(),
                sni: true,
                addrs: vec![SocketAddr::from(([127, 0, 0, 1], port))],
            },
        );
        let url = checker
            .destination_url("origin.example", "/x")
            .await
            .unwrap();
        assert_eq!(url, format!("http://origin.example:{port}/x"));

        // The transport is the resolved SRV target, but Host stays original.
        checker.route_overrides.lock().unwrap().insert(
            "origin.example".into(),
            Route {
                host: "127.0.0.1".into(),
                port,
                target: None,
                host_header: "origin.example".into(),
                sni: true,
                addrs: vec![SocketAddr::from(([127, 0, 0, 1], port))],
            },
        );
        let url = checker
            .destination_url("origin.example", "/x")
            .await
            .unwrap();
        checker.post(&url, "", Vec::new()).await.unwrap();
        assert_eq!(rx.await.unwrap(), "origin.example");
    }

    #[tokio::test]
    async fn key_validity_is_enforced_from_v5_and_ignored_for_v1() {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let valid_until = now_ms() + 1_000;
        let origin = key_server(
            current_doc("ed25519:1", &signing, valid_until),
            "ed25519:1",
            &signing,
        )
        .await;
        let checker = verifier(&origin, Vec::new());

        let mut later = event(&format!("$a:{origin}"), &origin, valid_until + 5_000);
        sign_for(&mut later, &origin, "ed25519:1", &signing);
        assert!(matches!(
            checker
                .verify_event(&later, &origin, &RoomVersionRules::V5)
                .await,
            Err(VerifyError::Unauthorized(_))
        ));
        // Versions 1-4 ignore valid_until_ts.
        assert!(
            checker
                .verify_event(&later, &origin, &RoomVersionRules::V1)
                .await
                .is_ok()
        );
        let mut earlier = event(&format!("$a:{origin}"), &origin, valid_until - 5_000);
        sign_for(&mut earlier, &origin, "ed25519:1", &signing);
        assert!(
            checker
                .verify_event(&earlier, &origin, &RoomVersionRules::V5)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn old_key_expiry_boundary_is_strict() {
        let doc_key = SigningKey::generate(&mut rand_core::OsRng);
        let event_key = SigningKey::generate(&mut rand_core::OsRng);
        let expired_ts = now_ms() + 5_000;
        let doc = json!({
            "valid_until_ts": now_ms() + 3_600_000,
            "verify_keys": {"ed25519:doc": {"key": B64.encode(doc_key.verifying_key().as_bytes())}},
            "old_verify_keys": {
                "ed25519:old": {
                    "key": B64.encode(event_key.verifying_key().as_bytes()),
                    "expired_ts": expired_ts,
                }
            },
        });
        let origin = key_server(doc, "ed25519:doc", &doc_key).await;
        let checker = verifier(&origin, Vec::new());

        let mut at_boundary = event("$a:hash", &origin, expired_ts);
        sign_for(&mut at_boundary, &origin, "ed25519:old", &event_key);
        assert!(matches!(
            checker
                .verify_event(&at_boundary, &origin, &RoomVersionRules::V5)
                .await,
            Err(VerifyError::Unauthorized(_))
        ));

        let mut before = event("$a:hash", &origin, expired_ts - 1);
        sign_for(&mut before, &origin, "ed25519:old", &event_key);
        assert!(
            checker
                .verify_event(&before, &origin, &RoomVersionRules::V5)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn v1_and_v2_events_require_the_event_id_domain() {
        let sender_key = SigningKey::generate(&mut rand_core::OsRng);
        let id_key = SigningKey::generate(&mut rand_core::OsRng);
        let sender = key_server(
            current_doc("ed25519:1", &sender_key, now_ms() + 3_600_000),
            "ed25519:1",
            &sender_key,
        )
        .await;
        let id_domain = key_server(
            current_doc("ed25519:1", &id_key, now_ms() + 3_600_000),
            "ed25519:1",
            &id_key,
        )
        .await;
        let checker = verifier(&sender, Vec::new());

        let mut value = event(&format!("$abc:{id_domain}"), &sender, now_ms());
        sign_for(&mut value, &sender, "ed25519:1", &sender_key);
        assert!(matches!(
            checker
                .verify_event(&value, &sender, &RoomVersionRules::V1)
                .await,
            Err(VerifyError::Unauthorized(_))
        ));

        value["signatures"][&id_domain]["ed25519:1"] = json!(
            B64.encode(
                id_key
                    .sign(&canonical_without_signatures(&value))
                    .to_bytes()
            )
        );
        assert!(
            checker
                .verify_event(&value, &sender, &RoomVersionRules::V1)
                .await
                .is_ok()
        );

        // Hash-based IDs do not need the event-ID domain.
        let mut hashed = event("$abc", &sender, now_ms());
        sign_for(&mut hashed, &sender, "ed25519:1", &sender_key);
        assert!(
            checker
                .verify_event(&hashed, &sender, &RoomVersionRules::V3)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn local_document_verifies_event_without_key_fetch() {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let doc = current_doc("ed25519:1", &signing, now_ms() + 3_600_000);
        let checker = verifier("", Vec::new());
        let mut value = event("$abc", "example.org", now_ms());
        sign_for(&mut value, "example.org", "ed25519:1", &signing);

        checker
            .verify_event_with_local_doc(
                &value,
                "example.org",
                &RoomVersionRules::V3,
                "example.org",
                &doc,
            )
            .await
            .unwrap();
        value["signatures"]["example.org"]["ed25519:1"] = json!("bad");
        assert!(
            checker
                .verify_event_with_local_doc(
                    &value,
                    "example.org",
                    &RoomVersionRules::V3,
                    "example.org",
                    &doc,
                )
                .await
                .is_err()
        );
    }

    fn canonical_without_signatures(value: &Value) -> Vec<u8> {
        let mut unsigned = value.clone();
        unsigned.as_object_mut().unwrap().remove("signatures");
        canonical(&unsigned)
    }

    #[test]
    fn parses_rfc_auth_params() {
        let value = parse_x_matrix(
            "X-Matrix origin=\"a.example\", destination=\"b.example\", key=\"ed25519:1\", sig=\"ab\\\\cd\"",
        )
        .unwrap();
        assert_eq!(value.origin, "a.example");
        assert_eq!(value.destination, "b.example");
        assert_eq!(value.sig, "ab\\cd");
        assert!(parse_x_matrix("X-Matrix origin=a").is_err());
        assert!(
            parse_x_matrix("X-Matrix origin=\"a.example\", key=\"ed25519:1\", sig=\"x\"").is_err()
        );
    }

    #[test]
    fn minimum_validity_is_clamped_to_seven_days() {
        let now = 1_000;
        assert_eq!(minimum_valid_until_ts(None, now), now + MAX_DOC_AGE_MS);
        assert_eq!(minimum_valid_until_ts(Some(0), now), now);
        assert_eq!(
            minimum_valid_until_ts(Some(now + MAX_DOC_AGE_MS * 2), now),
            now + MAX_DOC_AGE_MS
        );
    }
}

#[test]
fn tmp_parses_body() {
    let body = std::fs::read("/tmp/body.json").unwrap();
    println!("len={} last={:?}", body.len(), &body[body.len() - 10..]);
    let value: CanonicalJsonObject = serde_json::from_slice(&body).unwrap();
    println!("{}", serde_json::to_string(&value).unwrap().len());
}
