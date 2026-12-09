//! Cluster placement configuration.
//!
//! Contract: `docs/design/clustering.md`. Disabled by default: with no
//! `SHITPOST_CLUSTER_REGION` the process behaves exactly as the single-region
//! build. When enabled, every node shares one external `server_name`; region
//! and node names exist only in transport and etcd.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ruma::ServerName;

const DEFAULT_SERVER_PORT: u16 = 8448;

fn server_parts(server: &str) -> (&str, u16) {
    let server = server.trim_end_matches('.');
    if let Some(rest) = server.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .unwrap_or(DEFAULT_SERVER_PORT);
        return (host, port);
    }
    if let Some((host, port)) = server.rsplit_once(':')
        && !host.is_empty()
        && let Ok(port) = port.parse()
        && (!host.contains(':') || host.parse::<std::net::Ipv6Addr>().is_ok())
    {
        return (host, port);
    }
    (server, DEFAULT_SERVER_PORT)
}

fn server_matches(pattern: &str, server: &str) -> bool {
    let (pattern_host, pattern_port) = server_parts(pattern);
    let (server_host, server_port) = server_parts(server);
    pattern_host.eq_ignore_ascii_case(server_host) && pattern_port == server_port
}

/// How federation signatures are produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKind {
    File,
    Kms,
    Remote,
}

impl SignerKind {
    fn parse(value: &str) -> anyhow::Result<Self> {
        match value {
            "file" => Ok(Self::File),
            "kms" => Ok(Self::Kms),
            "remote" => Ok(Self::Remote),
            other => anyhow::bail!("SHITPOST_FEDERATION_SIGNER: unknown backend {other}"),
        }
    }
}

/// Signer backend settings. Only the selected backend's fields are required.
#[derive(Clone, Debug, Default)]
pub struct SignerConfig {
    pub kind: Option<SignerKind>,
    /// `file`: PKCS#8 Ed25519 private key (PEM).
    pub file: Option<PathBuf>,
    /// Active key id, without the `ed25519:` prefix.
    pub key_id: String,
    /// `old=<unpadded-base64-public-key>` entries, comma separated.
    pub old_keys: Vec<(String, String)>,
    /// `kms`: key ARN/ID and region.
    pub kms_key_id: Option<String>,
    pub kms_region: Option<String>,
    /// `remote`: internal mTLS signer endpoint.
    pub remote_url: Option<String>,
    pub remote_ca: Option<PathBuf>,
}

/// Cluster placement configuration.
#[derive(Clone, Debug, Default)]
pub struct ClusterConfig {
    pub region: Option<String>,
    pub node_id: Option<String>,
    pub etcd_endpoints: Vec<String>,
    pub etcd_user: Option<String>,
    pub etcd_password: Option<String>,
    /// Region → internal ingress base URL. The current region's entry is self.
    pub region_urls: BTreeMap<String, String>,
    pub peer_ca: Option<PathBuf>,
    pub edge_tls: bool,
    pub edge_cert: Option<PathBuf>,
    pub edge_key: Option<PathBuf>,
    pub edge_admin_token: Option<String>,
    pub node_cert: Option<PathBuf>,
    pub node_key: Option<PathBuf>,
    pub client_base_url_template: String,
    pub federation_host_template: String,
    /// How long a settled room placement with no members and no alias stays
    /// before GC.
    pub room_gc_retention: std::time::Duration,
    /// Empty allows every origin; otherwise exact server names only.
    pub federation_allowlist: Vec<String>,
    /// Per-origin fixed-window budget per minute; 0 disables limiting.
    pub federation_rate_limit_per_min: u32,
    /// Use `http://` for testing (production is `https://`).
    pub federation_insecure: bool,
    /// Source region whose physical PostgreSQL replica runs in this region.
    pub standby_for: Option<String>,
    /// Standby target excluded from new placements until its journal is done.
    pub standby_region: Option<String>,
    /// Maximum replay lag allowed before a fenced promotion.
    pub failover_max_rpo_ms: u64,
    pub signer: SignerConfig,
}

impl ClusterConfig {
    /// Build from `SHITPOST_CLUSTER_*` / `SHITPOST_FEDERATION_SIGNER_*`.
    pub fn from_env(server_name: &ServerName) -> anyhow::Result<Self> {
        let mut config = Self {
            region: optional("SHITPOST_CLUSTER_REGION")?,
            node_id: optional("SHITPOST_CLUSTER_NODE_ID")?,
            etcd_endpoints: optional("SHITPOST_CLUSTER_ETCD_ENDPOINTS")?
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|endpoint| !endpoint.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            etcd_user: optional("SHITPOST_CLUSTER_ETCD_USER")?,
            etcd_password: optional("SHITPOST_CLUSTER_ETCD_PASSWORD")?,
            region_urls: parse_regions(
                optional("SHITPOST_CLUSTER_REGION_URLS")?.unwrap_or_default(),
            )?,
            peer_ca: optional_path("SHITPOST_CLUSTER_PEER_CA")?,
            edge_tls: parse_bool("SHITPOST_EDGE_TLS")?,
            edge_cert: optional_path("SHITPOST_EDGE_CERT")?,
            edge_key: optional_path("SHITPOST_EDGE_KEY")?,
            edge_admin_token: optional("SHITPOST_EDGE_ADMIN_TOKEN")?,
            node_cert: optional_path("SHITPOST_CLUSTER_NODE_CERT")?,
            node_key: optional_path("SHITPOST_CLUSTER_NODE_KEY")?,
            client_base_url_template: optional_with(
                "SHITPOST_CLUSTER_CLIENT_BASE_URL_TEMPLATE",
                &format!("https://{{region}}.{server_name}"),
            )?,
            federation_host_template: optional_with(
                "SHITPOST_CLUSTER_FEDERATION_HOST_TEMPLATE",
                &format!("{{region}}.fed.{server_name}:8448"),
            )?,
            room_gc_retention: optional("SHITPOST_CLUSTER_ROOM_GC_RETENTION_HOURS")?
                .map(|value| {
                    value
                        .parse::<u64>()
                        .map(|hours| std::time::Duration::from_secs(hours.saturating_mul(3600)))
                        .map_err(|_| {
                            anyhow::anyhow!("SHITPOST_CLUSTER_ROOM_GC_RETENTION_HOURS: {value}")
                        })
                })
                .transpose()?
                .unwrap_or(std::time::Duration::from_secs(7 * 24 * 3600)),
            federation_allowlist: optional("SHITPOST_FEDERATION_ALLOWLIST")?
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|server| !server.is_empty())
                        .map(str::to_ascii_lowercase)
                        .collect()
                })
                .unwrap_or_default(),
            federation_rate_limit_per_min: optional("SHITPOST_FEDERATION_RATE_LIMIT")?
                .map(|value| {
                    value
                        .parse::<u32>()
                        .map_err(|_| anyhow::anyhow!("SHITPOST_FEDERATION_RATE_LIMIT: {value}"))
                })
                .transpose()?
                .unwrap_or(600),
            federation_insecure: parse_bool("SHITPOST_FEDERATION_INSECURE")?,
            standby_for: optional("SHITPOST_CLUSTER_STANDBY_FOR")?,
            standby_region: optional("SHITPOST_CLUSTER_STANDBY_REGION")?,
            failover_max_rpo_ms: optional("SHITPOST_CLUSTER_FAILOVER_MAX_RPO_MS")?
                .map(|value| {
                    value.parse::<u64>().map_err(|_| {
                        anyhow::anyhow!("SHITPOST_CLUSTER_FAILOVER_MAX_RPO_MS: {value}")
                    })
                })
                .transpose()?
                .unwrap_or(1000),
            signer: SignerConfig {
                kind: optional("SHITPOST_FEDERATION_SIGNER")?
                    .map(|value| SignerKind::parse(&value))
                    .transpose()?,
                file: optional_path("SHITPOST_FEDERATION_SIGNER_FILE")?,
                key_id: optional("SHITPOST_FEDERATION_SIGNER_KEY_ID")?.unwrap_or_default(),
                old_keys: parse_old_keys(
                    optional("SHITPOST_FEDERATION_SIGNER_OLD_KEYS")?.unwrap_or_default(),
                )?,
                kms_key_id: optional("SHITPOST_FEDERATION_SIGNER_KMS_KEY_ID")?,
                kms_region: optional("SHITPOST_FEDERATION_SIGNER_KMS_REGION")?,
                remote_url: optional("SHITPOST_FEDERATION_SIGNER_REMOTE_URL")?,
                remote_ca: optional_path("SHITPOST_FEDERATION_SIGNER_REMOTE_CA")?,
            },
        };
        if config.region.is_some() {
            config.validate()?;
        } else {
            config.region_urls.clear();
        }
        Ok(config)
    }

    pub fn is_enabled(&self) -> bool {
        self.region.is_some()
    }

    pub fn region(&self) -> Option<&str> {
        self.region.as_deref()
    }

    pub fn node_id(&self) -> Option<&str> {
        self.node_id.as_deref()
    }

    pub fn self_url(&self) -> Option<&str> {
        self.region
            .as_deref()
            .and_then(|region| self.region_urls.get(region))
            .map(String::as_str)
    }

    pub fn client_base_url(&self, region: &str) -> String {
        self.client_base_url_template.replace("{region}", region)
    }

    pub fn federation_host(&self, region: &str) -> String {
        self.federation_host_template.replace("{region}", region)
    }

    pub fn federation_allowed(&self, origin: &str) -> bool {
        self.federation_allowlist.is_empty()
            || self
                .federation_allowlist
                .iter()
                .any(|server| server_matches(server, origin))
    }

    fn validate(&mut self) -> anyhow::Result<()> {
        let region = self.region.clone().unwrap_or_default();
        if !valid_region(&region) {
            anyhow::bail!("SHITPOST_CLUSTER_REGION must match [a-z0-9-]+");
        }
        let node = self.node_id.clone().unwrap_or_default();
        if node.is_empty() {
            anyhow::bail!("SHITPOST_CLUSTER_NODE_ID is required with a region");
        }
        if self.etcd_endpoints.is_empty() {
            anyhow::bail!("SHITPOST_CLUSTER_ETCD_ENDPOINTS is required with a region");
        }
        if self.region_urls.is_empty() {
            anyhow::bail!("SHITPOST_CLUSTER_REGION_URLS is required with a region");
        }
        for (name, url) in &self.region_urls {
            if !valid_region(name) {
                anyhow::bail!("SHITPOST_CLUSTER_REGION_URLS: invalid region {name}");
            }
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                anyhow::bail!("SHITPOST_CLUSTER_REGION_URLS: {name} must be an http(s) URL");
            }
        }
        if !self.region_urls.contains_key(&region) {
            anyhow::bail!("SHITPOST_CLUSTER_REGION_URLS has no entry for {region}");
        }
        if let Some(source) = &self.standby_for {
            if !valid_region(source) {
                anyhow::bail!("SHITPOST_CLUSTER_STANDBY_FOR: invalid region {source}");
            }
            if source == &region && self.standby_region.as_deref() == Some(region.as_str()) {
                anyhow::bail!("SHITPOST_CLUSTER_STANDBY_FOR must name another region");
            }
            if !self.region_urls.contains_key(source) {
                anyhow::bail!("SHITPOST_CLUSTER_STANDBY_FOR has no URL for {source}");
            }
        }
        if let Some(target) = &self.standby_region {
            if !valid_region(target) {
                anyhow::bail!("SHITPOST_CLUSTER_STANDBY_REGION: invalid region {target}");
            }
            if !self.region_urls.contains_key(target) {
                anyhow::bail!("SHITPOST_CLUSTER_STANDBY_REGION has no URL for {target}");
            }
        }
        if self.standby_region.is_some() && self.standby_for.is_none() {
            anyhow::bail!("SHITPOST_CLUSTER_STANDBY_REGION requires SHITPOST_CLUSTER_STANDBY_FOR");
        }
        for (name, value) in [
            (
                "SHITPOST_CLUSTER_CLIENT_BASE_URL_TEMPLATE",
                &self.client_base_url_template,
            ),
            (
                "SHITPOST_CLUSTER_FEDERATION_HOST_TEMPLATE",
                &self.federation_host_template,
            ),
        ] {
            if !value.contains("{region}") {
                anyhow::bail!("{name} must contain {{region}}");
            }
        }
        if self.edge_tls && (self.edge_cert.is_none() || self.edge_key.is_none()) {
            anyhow::bail!("SHITPOST_EDGE_TLS requires SHITPOST_EDGE_CERT and SHITPOST_EDGE_KEY");
        }
        let signer = &self.signer;
        let kind = signer
            .kind
            .ok_or_else(|| anyhow::anyhow!("SHITPOST_FEDERATION_SIGNER is required"))?;
        if signer.key_id.is_empty()
            || !signer
                .key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            anyhow::bail!("SHITPOST_FEDERATION_SIGNER_KEY_ID must match [A-Za-z0-9_]+");
        }
        match kind {
            SignerKind::File if signer.file.is_none() => {
                anyhow::bail!("SHITPOST_FEDERATION_SIGNER_FILE is required for the file backend")
            }
            SignerKind::Kms if signer.kms_key_id.is_none() => {
                anyhow::bail!("SHITPOST_FEDERATION_SIGNER_KMS_KEY_ID is required for kms")
            }
            SignerKind::Kms if signer.kms_region.is_none() => {
                anyhow::bail!("SHITPOST_FEDERATION_SIGNER_KMS_REGION is required for kms")
            }
            SignerKind::Remote if signer.remote_url.is_none() => {
                anyhow::bail!("SHITPOST_FEDERATION_SIGNER_REMOTE_URL is required for remote")
            }
            _ => {}
        }
        Ok(())
    }
}

fn parse_bool(name: &str) -> anyhow::Result<bool> {
    match optional(name)?.as_deref() {
        None => Ok(false),
        Some("1" | "true" | "yes") => Ok(true),
        Some("0" | "false" | "no") => Ok(false),
        Some(other) => anyhow::bail!("{name}: expected true or false, got {other}"),
    }
}

fn valid_region(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn parse_regions(value: String) -> anyhow::Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for pair in value
        .split(',')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
    {
        let (region, url) = pair
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("SHITPOST_CLUSTER_REGION_URLS: expected region=url"))?;
        map.insert(region.trim().to_owned(), url.trim().to_owned());
    }
    Ok(map)
}

fn parse_old_keys(value: String) -> anyhow::Result<Vec<(String, String)>> {
    let mut keys = Vec::new();
    for entry in value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (key_id, public) = entry.split_once('=').ok_or_else(|| {
            anyhow::anyhow!("SHITPOST_FEDERATION_SIGNER_OLD_KEYS: expected key_id=public_key")
        })?;
        keys.push((key_id.trim().to_owned(), public.trim().to_owned()));
    }
    Ok(keys)
}

fn optional(name: &str) -> anyhow::Result<Option<String>> {
    Ok(match std::env::var(name) {
        Ok(value) if !value.is_empty() => Some(value),
        _ => None,
    })
}

fn optional_with(name: &str, default: &str) -> anyhow::Result<String> {
    Ok(optional(name)?.unwrap_or_else(|| default.to_owned()))
}

fn optional_path(name: &str) -> anyhow::Result<Option<PathBuf>> {
    Ok(optional(name)?.map(PathBuf::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ClusterConfig {
        ClusterConfig {
            region: Some("fra1".into()),
            node_id: Some("n1".into()),
            etcd_endpoints: vec!["http://127.0.0.1:2379".into()],
            region_urls: [("fra1".into(), "https://fra1.invalid".into())].into(),
            client_base_url_template: "https://{region}.example.org".into(),
            federation_host_template: "{region}.fed.example.org:8448".into(),
            signer: SignerConfig {
                kind: Some(SignerKind::File),
                file: Some(PathBuf::from("/tmp/key.pem")),
                key_id: "1".into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn standby_region_may_be_the_own_region() {
        let mut config = config();
        config.region = Some("c".into());
        config
            .region_urls
            .insert("c".into(), "https://c.invalid".into());
        config.standby_for = Some("fra1".into());
        config.standby_region = Some("c".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn standby_source_may_be_primary_region() {
        let mut config = config();
        config
            .region_urls
            .insert("c".into(), "https://c.invalid".into());
        config.standby_for = Some("fra1".into());
        config.standby_region = Some("c".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn self_standby_requires_other_source() {
        let mut config = config();
        config.region = Some("c".into());
        config
            .region_urls
            .insert("c".into(), "https://c.invalid".into());
        config.standby_for = Some("c".into());
        config.standby_region = Some("c".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn standby_target_requires_source() {
        let mut config = config();
        config
            .region_urls
            .insert("c".into(), "https://c.invalid".into());
        config.standby_region = Some("c".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn federation_allowlist_is_case_insensitive() {
        let mut config = config();
        config.federation_allowlist = vec!["EXAMPLE.ORG".into()];
        assert!(config.federation_allowed("example.org"));
        assert!(config.federation_allowed("Example.Org"));
        assert!(config.federation_allowed("example.org."));
        assert!(config.federation_allowed("example.org:8448"));
        assert!(!config.federation_allowed("example.org:8449"));
        assert!(!config.federation_allowed("other.example"));
        config.federation_allowlist = vec!["example.org:8449".into()];
        assert!(config.federation_allowed("example.org:8449"));
        assert!(!config.federation_allowed("example.org"));
        config.federation_allowlist = vec!["[::1]:8448".into()];
        assert!(config.federation_allowed("[::1]:8448"));
        assert!(config.federation_allowed("::1:8448"));
        assert!(config.federation_allowed("::1"));
        assert!(!config.federation_allowed("[::1]:8449"));
        config.federation_allowlist.clear();
        assert!(config.federation_allowed("anything.example"));
    }

    #[test]
    fn edge_tls_requires_an_edge_certificate() {
        let mut config = config();
        config.edge_tls = true;
        assert!(config.validate().is_err());
        config.edge_cert = Some(PathBuf::from("/tmp/edge.pem"));
        config.edge_key = Some(PathBuf::from("/tmp/edge.key"));
        assert!(config.validate().is_ok());
    }
}
