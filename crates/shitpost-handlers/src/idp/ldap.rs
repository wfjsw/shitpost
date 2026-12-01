//! LDAP authentication provider.
//!
//! Port of Synapse's `handlers/ldap_auth.py` and the settings in
//! `config/ldap.py`:
//!
//! * `LdapAuthHandler.authenticate` — find the user's DN with the configured
//!   filter, bind as that DN to check the password, then read the groups.
//! * `LdapAuthHandler._ldap_simple_bind` — the same "empty password is an
//!   anonymous bind, so reject it up front" rule.
//! * `LdapAuthHandler.get_groups` — groups from `group_filter` / `{dn}`, and
//!   the `group_attribute` values of the matching entries.
//! * `config/ldap.py:{escape_filter_value,escape_dn}` — RFC 4515 and RFC 4514
//!   escaping before a value is spliced into a filter.
//!
//! The search carries a size limit of 2: zero entries is a rejected login,
//! two entries is `M_UNKNOWN` "multiple matches".
//!
//! Settings live here as [`LdapSettings`] (built from `SHITPOST_LDAP_*` by
//! [`LdapSettings::from_env`]) rather than in `shitpost_core::Config`; wiring
//! the settings into `Ctx` comes later. The provider is disabled while
//! `SHITPOST_LDAP_URI` is unset.
//!
//! At directory scale a connect per login is too expensive, so service
//! connections — connected and, when configured, service-bound — are pooled
//! per process ([`POOL_SIZE`] idle connections, ten-second idle limit). The
//! pool is a cache, not authoritative state: a dead connection is retried
//! once on a fresh one and dropped on failure. Only the service-search
//! connection is pooled; the password check binds on a short connection of
//! its own, so a login is one pooled connection plus one connect and bind.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use ldap3::{
    Ldap, LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry, SearchOptions,
    SearchResult,
};
use shitpost_core::{ApiError, Result};
use tokio::sync::Mutex;
use tracing::warn;

/// Every connect and operation shares one ten-second ceiling.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);

/// A pooled connection older than this is closed instead of reused.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// One entry proves identity, two prove ambiguity.
const USER_SIZE_LIMIT: i32 = 2;

/// A user may be a member of many groups; keep a page-sized cap.
const GROUP_SIZE_LIMIT: i32 = 512;

/// LDAP settings, named like Synapse's `ldap_*` options.
#[derive(Clone, Debug)]
pub struct LdapSettings {
    /// `ldap://host:port` or `ldaps://host:port`.
    pub uri: Option<String>,
    /// Upgrade a plaintext connection with StartTLS.
    pub start_tls: bool,
    /// Search base for both the user and the group lookup.
    pub base_dn: String,
    /// DN used to search when the directory does not allow anonymous reads.
    pub bind_dn: Option<String>,
    /// Password for `bind_dn`.
    pub bind_password: Option<String>,
    /// User filter template; `{user}` is the escaped login name.
    pub user_filter: String,
    /// Group filter template; `{dn}` is the escaped user DN.
    pub group_filter: String,
    /// Attribute read from a matching group entry.
    pub group_attribute: String,
    /// Attribute read from the user entry for the localpart.
    pub attribute_uid: String,
    /// Attribute read from the user entry for the mail address.
    pub attribute_mail: String,
    /// Attribute read from the user entry for the display name.
    pub attribute_name: String,
    /// PEM bundle trusted instead of the system store for LDAPS / StartTLS.
    pub tls_ca: Option<String>,
    /// Idle service connections kept in the process pool.
    pub pool_size: usize,
}

impl Default for LdapSettings {
    fn default() -> Self {
        Self {
            uri: None,
            start_tls: false,
            base_dn: String::new(),
            bind_dn: None,
            bind_password: None,
            user_filter: "(uid={user})".to_owned(),
            group_filter: "(&(objectClass=group)(member={dn}))".to_owned(),
            group_attribute: "cn".to_owned(),
            attribute_uid: "uid".to_owned(),
            attribute_mail: "mail".to_owned(),
            attribute_name: "displayName".to_owned(),
            tls_ca: None,
            pool_size: 8,
        }
    }
}

impl LdapSettings {
    /// Build the settings from `SHITPOST_LDAP_*`; disabled while the URI is
    /// unset, and validated only when it is set.
    pub fn from_env() -> anyhow::Result<Self> {
        let settings = Self {
            uri: optional("SHITPOST_LDAP_URI")?,
            start_tls: optional_t("SHITPOST_LDAP_START_TLS")?.unwrap_or(false),
            base_dn: optional("SHITPOST_LDAP_BASE_DN")?.unwrap_or_default(),
            bind_dn: optional("SHITPOST_LDAP_BIND_DN")?,
            bind_password: optional("SHITPOST_LDAP_BIND_PASSWORD")?,
            user_filter: optional_with("SHITPOST_LDAP_USER_FILTER", "(uid={user})")?,
            group_filter: optional_with(
                "SHITPOST_LDAP_GROUP_FILTER",
                "(&(objectClass=group)(member={dn}))",
            )?,
            group_attribute: optional_with("SHITPOST_LDAP_GROUP_ATTRIBUTE", "cn")?,
            attribute_uid: optional_with("SHITPOST_LDAP_ATTR_UID", "uid")?,
            attribute_mail: optional_with("SHITPOST_LDAP_ATTR_MAIL", "mail")?,
            attribute_name: optional_with("SHITPOST_LDAP_ATTR_NAME", "displayName")?,
            tls_ca: optional("SHITPOST_LDAP_TLS_CA")?,
            pool_size: optional_t("SHITPOST_LDAP_POOL_SIZE")?.unwrap_or(8),
        };
        if settings.uri.is_some() {
            settings.validate()?;
        }
        Ok(settings)
    }

    /// Whether a directory is configured at all.
    pub fn is_enabled(&self) -> bool {
        self.uri.is_some()
    }

    fn validate(&self) -> anyhow::Result<()> {
        let uri = self.uri.as_deref().unwrap_or_default();
        if !(uri.starts_with("ldap://") || uri.starts_with("ldaps://")) {
            anyhow::bail!("SHITPOST_LDAP_URI must start with ldap:// or ldaps://");
        }
        if self.start_tls && uri.starts_with("ldaps://") {
            anyhow::bail!("ldaps:// cannot be combined with SHITPOST_LDAP_START_TLS");
        }
        if self.base_dn.is_empty() {
            anyhow::bail!("SHITPOST_LDAP_BASE_DN is required when LDAP is enabled");
        }
        if !self.user_filter.contains("{user}") {
            anyhow::bail!("SHITPOST_LDAP_USER_FILTER must contain {{user}}");
        }
        if !self.group_filter.contains("{dn}") {
            anyhow::bail!("SHITPOST_LDAP_GROUP_FILTER must contain {{dn}}");
        }
        if self.bind_password.is_some() && self.bind_dn.is_none() {
            anyhow::bail!("SHITPOST_LDAP_BIND_PASSWORD requires SHITPOST_LDAP_BIND_DN");
        }
        Ok(())
    }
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

fn optional_t<T>(name: &str) -> anyhow::Result<Option<T>>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    optional(name)?
        .map(|value| {
            value
                .parse()
                .map_err(|error| anyhow::anyhow!("{name}: {error}"))
        })
        .transpose()
}

/// A directory account that passed the password check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LdapUser {
    pub dn: String,
    pub uid: String,
    pub mail: String,
    pub display_name: String,
    pub groups: Vec<String>,
}

/// RFC 4515 escaping for a value spliced into a search filter.
pub fn escape_filter_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\5c"),
            '*' => escaped.push_str("\\2a"),
            '(' => escaped.push_str("\\28"),
            ')' => escaped.push_str("\\29"),
            '\0' => escaped.push_str("\\00"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// RFC 4514 escaping for a value spliced into a DN.
pub fn escape_dn_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    let last = value.chars().count();
    for (index, character) in value.chars().enumerate() {
        match character {
            '\\' | ',' | '+' | '"' | '<' | '>' | ';' | '=' => {
                escaped.push('\\');
                escaped.push(character);
            }
            '#' if index == 0 => {
                escaped.push('\\');
                escaped.push(character);
            }
            ' ' if index == 0 || index + 1 == last => {
                escaped.push('\\');
                escaped.push(character);
            }
            other => escaped.push(other),
        }
    }
    escaped
}

fn render_filter(template: &str, placeholder: &str, value: &str) -> String {
    template.replace(placeholder, value)
}

fn invalid_credentials() -> ApiError {
    ApiError::forbidden("Invalid username or password")
}

fn ldap_failed(what: &str) -> ApiError {
    ApiError::internal_error(format!("LDAP {what} failed"))
}

/// Why a bind did not succeed.
enum BindError {
    /// The directory answered result code 49.
    Rejected,
    /// Anything else.
    Other(LdapError),
}

fn classify_bind(error: LdapError) -> BindError {
    match error {
        LdapError::LdapResult { result } if result.rc == 49 => BindError::Rejected,
        other => BindError::Other(other),
    }
}

async fn bind(ldap: &mut Ldap, dn: &str, password: &str) -> std::result::Result<(), BindError> {
    ldap.with_timeout(OPERATION_TIMEOUT);
    let result = ldap
        .simple_bind(dn, password)
        .await
        .map_err(BindError::Other)?;
    result.success().map(|_| ()).map_err(classify_bind)
}

async fn search(
    ldap: &mut Ldap,
    base: &str,
    filter: &str,
    size_limit: i32,
    attributes: &[&str],
) -> Result<Vec<SearchEntry>> {
    ldap.with_timeout(OPERATION_TIMEOUT);
    ldap.with_search_options(
        SearchOptions::new()
            .sizelimit(size_limit)
            .timelimit(OPERATION_TIMEOUT.as_secs() as i32),
    );
    let SearchResult(entries, result) = ldap
        .search(base, Scope::Subtree, filter, attributes)
        .await
        .map_err(|error| {
            warn!(%error, "LDAP search failed");
            ldap_failed("search")
        })?;
    result.success().map_err(|error| {
        warn!(%error, "LDAP search failed");
        ldap_failed("search")
    })?;
    Ok(entries.into_iter().map(SearchEntry::construct).collect())
}

fn attribute(entry: &SearchEntry, name: &str) -> String {
    entry
        .attrs
        .get(name)
        .and_then(|values| values.first())
        .cloned()
        .unwrap_or_default()
}

// ---- connection pool ----------------------------------------------------

/// One idle, already service-bound connection.
struct Pooled {
    uri: String,
    ldap: Ldap,
    idle_since: Instant,
}

static POOL: LazyLock<Mutex<Vec<Pooled>>> = LazyLock::new(|| Mutex::new(Vec::new()));

async fn take_pooled(uri: &str) -> Option<Ldap> {
    let mut pool = POOL.lock().await;
    pool.retain(|entry| entry.idle_since.elapsed() < IDLE_TIMEOUT);
    let index = pool.iter().rposition(|entry| entry.uri == uri)?;
    Some(pool.swap_remove(index).ldap)
}

async fn release_pooled(settings: &LdapSettings, ldap: Ldap) {
    if settings.pool_size == 0 {
        return;
    }
    let mut pool = POOL.lock().await;
    pool.retain(|entry| entry.idle_since.elapsed() < IDLE_TIMEOUT);
    if pool.len() < settings.pool_size {
        pool.push(Pooled {
            uri: settings.uri.clone().unwrap_or_default(),
            ldap,
            idle_since: Instant::now(),
        });
    }
}

// ---- connections --------------------------------------------------------

fn connection_settings(settings: &LdapSettings) -> Result<LdapConnSettings> {
    let mut config = LdapConnSettings::new()
        .set_conn_timeout(OPERATION_TIMEOUT)
        .set_starttls(settings.start_tls);
    if let Some(path) = &settings.tls_ca {
        config = config.set_config(tls_config(path)?);
    }
    Ok(config)
}

fn tls_config(path: &str) -> Result<std::sync::Arc<rustls::ClientConfig>> {
    let pem = std::fs::read(path)
        .map_err(|error| ApiError::internal_error(format!("LDAP CA {path}: {error}")))?;
    let mut roots = rustls::RootCertStore::empty();
    let certificates = rustls_pemfile::certs(&mut pem.as_slice())
        .map_err(|error| ApiError::internal_error(format!("LDAP CA {path}: {error}")))?;
    for certificate in certificates {
        roots
            .add(&rustls::Certificate(certificate))
            .map_err(|error| ApiError::internal_error(format!("LDAP CA {path}: {error}")))?;
    }
    if roots.is_empty() {
        return Err(ApiError::internal_error(format!(
            "LDAP CA {path} holds no certificate"
        )));
    }
    let config = rustls::ClientConfig::builder()
        .with_safe_defaults()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(std::sync::Arc::new(config))
}

async fn connect(settings: &LdapSettings) -> Result<Ldap> {
    let uri = settings
        .uri
        .as_deref()
        .ok_or_else(|| ApiError::internal_error("LDAP is not configured"))?;
    let (connection, ldap) = LdapConnAsync::with_settings(connection_settings(settings)?, uri)
        .await
        .map_err(|error| {
            warn!(%error, "LDAP connect failed");
            ldap_failed("connect")
        })?;
    tokio::spawn(async move {
        if let Err(error) = connection.drive().await {
            warn!(%error, "LDAP connection dropped");
        }
    });
    Ok(ldap)
}

async fn service_bind(settings: &LdapSettings, ldap: &mut Ldap) -> Result<()> {
    let Some(dn) = &settings.bind_dn else {
        return Ok(());
    };
    bind(
        ldap,
        dn,
        settings.bind_password.as_deref().unwrap_or_default(),
    )
    .await
    .map_err(|error| match error {
        BindError::Rejected | BindError::Other(_) => ldap_failed("service bind"),
    })
}

async fn fresh_service_connection(settings: &LdapSettings) -> Result<Ldap> {
    let mut ldap = connect(settings).await?;
    service_bind(settings, &mut ldap).await?;
    Ok(ldap)
}

/// A pooled service connection, or a fresh one when the pool is empty.
async fn service_connection(settings: &LdapSettings) -> Result<(Ldap, bool)> {
    let uri = settings.uri.as_deref().unwrap_or_default();
    if let Some(ldap) = take_pooled(uri).await {
        return Ok((ldap, true));
    }
    Ok((fresh_service_connection(settings).await?, false))
}

// ---- authentication -----------------------------------------------------

async fn lookup_on(
    settings: &LdapSettings,
    ldap: &mut Ldap,
    filter: &str,
) -> Result<(SearchEntry, Vec<SearchEntry>)> {
    let attributes = [
        settings.attribute_uid.as_str(),
        settings.attribute_mail.as_str(),
        settings.attribute_name.as_str(),
    ];
    let mut entries = search(
        ldap,
        &settings.base_dn,
        filter,
        USER_SIZE_LIMIT,
        &attributes,
    )
    .await?;
    let entry = match entries.len() {
        0 => return Err(invalid_credentials()),
        1 => entries.remove(0),
        _ => {
            return Err(ApiError::internal_error(
                "Multiple LDAP entries matched the user filter",
            ));
        }
    };

    let group_filter = render_filter(
        &settings.group_filter,
        "{dn}",
        &escape_filter_value(&entry.dn),
    );
    let groups = search(
        ldap,
        &settings.base_dn,
        &group_filter,
        GROUP_SIZE_LIMIT,
        &[settings.group_attribute.as_str()],
    )
    .await?;
    Ok((entry, groups))
}

/// The user entry and its groups, retrying once on a fresh connection when a
/// pooled one turned out to be broken.
async fn lookup(
    settings: &LdapSettings,
    filter: &str,
) -> Result<(SearchEntry, Vec<SearchEntry>, Ldap)> {
    let (mut ldap, pooled) = service_connection(settings).await?;
    match lookup_on(settings, &mut ldap, filter).await {
        Ok((entry, groups)) => Ok((entry, groups, ldap)),
        Err(_error) if pooled => {
            drop(ldap);
            let mut ldap = fresh_service_connection(settings).await?;
            let (entry, groups) = lookup_on(settings, &mut ldap, filter).await?;
            Ok((entry, groups, ldap))
        }
        Err(error) => Err(error),
    }
}

/// Authenticate `user` with `password` against the configured directory.
pub async fn authenticate(settings: &LdapSettings, user: &str, password: &str) -> Result<LdapUser> {
    if !settings.is_enabled() {
        return Err(ApiError::internal_error("LDAP is not configured"));
    }

    // A simple bind with an empty password is an anonymous bind, which the
    // directory accepts for any DN, so the password was never checked.
    if user.is_empty() || password.is_empty() {
        return Err(invalid_credentials());
    }

    let filter = render_filter(&settings.user_filter, "{user}", &escape_filter_value(user));
    let (entry, groups, service) = lookup(settings, &filter).await?;

    // The password check binds on a short connection of its own: the pooled
    // service connection keeps its service identity.
    let mut user_ldap = connect(settings).await?;
    match bind(&mut user_ldap, &entry.dn, password).await {
        Ok(()) => {}
        Err(BindError::Rejected) => return Err(invalid_credentials()),
        Err(BindError::Other(error)) => {
            warn!(%error, "LDAP user bind failed");
            return Err(ldap_failed("bind"));
        }
    }
    let _ = user_ldap.unbind().await;

    release_pooled(settings, service).await;

    let uid = attribute(&entry, &settings.attribute_uid);
    let mail = attribute(&entry, &settings.attribute_mail);
    let display_name = attribute(&entry, &settings.attribute_name);
    let groups = groups
        .into_iter()
        .filter_map(|group| {
            group
                .attrs
                .get(&settings.group_attribute)
                .and_then(|values| values.first())
                .cloned()
        })
        .collect();

    Ok(LdapUser {
        dn: entry.dn,
        uid,
        mail,
        display_name,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    const BASE: &str = "dc=example,dc=org";
    const USER_DN: &str = "uid=alice,ou=people,dc=example,dc=org";
    const USER_PASSWORD: &str = "hunter2";
    const SERVICE_DN: &str = "cn=admin,dc=example,dc=org";
    const SERVICE_PASSWORD: &str = "secret";

    // ---- BER -------------------------------------------------------------

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else {
            let bytes = (value.len() as u32).to_be_bytes();
            let first = bytes.iter().position(|byte| *byte != 0).unwrap();
            out.push(0x80 | (4 - first) as u8);
            out.extend_from_slice(&bytes[first..]);
        }
        out.extend_from_slice(value);
        out
    }

    fn message(id: u8, op: &[u8]) -> Vec<u8> {
        tlv(0x30, &[tlv(0x02, &[id]), op.to_vec()].concat())
    }

    fn bind_response(id: u8, rc: u8) -> Vec<u8> {
        let body = [tlv(0x0a, &[rc]), tlv(0x04, b""), tlv(0x04, b"")].concat();
        message(id, &tlv(0x61, &body))
    }

    fn search_entry(id: u8, dn: &str, attributes: &[(&str, &str)]) -> Vec<u8> {
        let mut list = Vec::new();
        for (name, value) in attributes {
            let partial = [
                tlv(0x04, name.as_bytes()),
                tlv(0x31, &tlv(0x04, value.as_bytes())),
            ]
            .concat();
            list.extend(tlv(0x30, &partial));
        }
        let body = [tlv(0x04, dn.as_bytes()), tlv(0x30, &list)].concat();
        message(id, &tlv(0x64, &body))
    }

    fn search_done(id: u8) -> Vec<u8> {
        let body = [tlv(0x0a, &[0]), tlv(0x04, b""), tlv(0x04, b"")].concat();
        message(id, &tlv(0x65, &body))
    }

    fn read_tlv(buffer: &[u8], at: usize) -> Option<(u8, &[u8], usize)> {
        let tag = *buffer.get(at)?;
        let first = *buffer.get(at + 1)?;
        let (length, start) = if first & 0x80 == 0 {
            (first as usize, at + 2)
        } else {
            let count = (first & 0x7f) as usize;
            let bytes = buffer.get(at + 2..at + 2 + count)?;
            let mut length = 0usize;
            for byte in bytes {
                length = (length << 8) | *byte as usize;
            }
            (length, at + 2 + count)
        };
        Some((tag, buffer.get(start..start + length)?, start + length))
    }

    async fn read_message(socket: &mut TcpStream) -> Option<Vec<u8>> {
        let mut head = [0u8; 2];
        socket.read_exact(&mut head).await.ok()?;
        let length = if head[1] & 0x80 == 0 {
            head[1] as usize
        } else {
            let count = (head[1] & 0x7f) as usize;
            let mut bytes = vec![0u8; count];
            socket.read_exact(&mut bytes).await.ok()?;
            let mut length = 0usize;
            for byte in &bytes {
                length = (length << 8) | *byte as usize;
            }
            length
        };
        let mut body = vec![0u8; length];
        socket.read_exact(&mut body).await.ok()?;
        Some(body)
    }

    // ---- mock directory --------------------------------------------------

    #[derive(Default)]
    struct Directory {
        service: Option<(String, String)>,
        user_dn: String,
        user_password: String,
        users: Vec<(String, Vec<(String, String)>)>,
        groups: Vec<(String, Vec<(String, String)>)>,
        /// Close the connection after the group search, making a pooled
        /// connection stale.
        drop_after_group_search: bool,
        binds: Mutex<Vec<(String, String)>>,
        filters: Mutex<Vec<String>>,
    }

    struct Mock {
        base: String,
        directory: Arc<Directory>,
        accepts: Arc<AtomicUsize>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    impl Mock {
        async fn start(directory: Directory) -> Self {
            let directory = Arc::new(directory);
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
            let base = format!("ldap://{}", listener.local_addr().expect("addr"));
            let accepts = Arc::new(AtomicUsize::new(0));
            let shared = Arc::clone(&directory);
            let count = Arc::clone(&accepts);
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    let directory = Arc::clone(&shared);
                    tokio::spawn(async move {
                        serve(&mut socket, &directory).await;
                    });
                }
            });
            Self {
                base,
                directory,
                accepts,
                handle,
            }
        }

        fn filters(&self) -> Vec<String> {
            self.directory.filters.lock().unwrap().clone()
        }

        fn binds(&self) -> Vec<(String, String)> {
            self.directory.binds.lock().unwrap().clone()
        }
    }

    async fn serve(socket: &mut TcpStream, directory: &Directory) {
        while let Some(body) = read_message(socket).await {
            let Some((_, id, after_id)) = read_tlv(&body, 0) else {
                return;
            };
            let id = id[0];
            let Some((tag, operation, _)) = read_tlv(&body, after_id) else {
                return;
            };
            match tag {
                // bindRequest: version, name, simple password
                0x60 => {
                    let Some((_, _, after_version)) = read_tlv(operation, 0) else {
                        return;
                    };
                    let Some((_, name, after_name)) = read_tlv(operation, after_version) else {
                        return;
                    };
                    let Some((_, password, _)) = read_tlv(operation, after_name) else {
                        return;
                    };
                    let (name, password) = (
                        String::from_utf8_lossy(name).into_owned(),
                        String::from_utf8_lossy(password).into_owned(),
                    );
                    directory
                        .binds
                        .lock()
                        .unwrap()
                        .push((name.clone(), password.clone()));
                    let service_ok = directory
                        .service
                        .as_ref()
                        .is_some_and(|(dn, pw)| &name == dn && &password == pw);
                    let user_ok = name == directory.user_dn && password == directory.user_password;
                    let response = bind_response(id, if service_ok || user_ok { 0 } else { 49 });
                    if socket.write_all(&response).await.is_err() {
                        return;
                    }
                }
                // searchRequest: base, scope, deref, size, time, types, filter
                0x63 => {
                    let mut at = 0;
                    for _ in 0..6 {
                        let Some((_, _, next)) = read_tlv(operation, at) else {
                            return;
                        };
                        at = next;
                    }
                    let Some((_, filter, _)) = read_tlv(operation, at) else {
                        return;
                    };
                    let filter = String::from_utf8_lossy(filter).into_owned();
                    directory.filters.lock().unwrap().push(filter.clone());
                    // The filter is BER: `(uid=alice)` is `04 03 uid 04 05 alice`,
                    // so there is no literal `=` to look for. The group search is
                    // the one selecting a `member` attribute, and an entry matches
                    // when the escaped value of its key attribute is in the filter.
                    let is_group_search = filter.contains("member");
                    let (entries, key) = if is_group_search {
                        (&directory.groups, "member")
                    } else {
                        (&directory.users, "uid")
                    };
                    for (dn, attributes) in entries {
                        let matches = attributes
                            .iter()
                            .any(|(name, value)| name == key && filter.contains(value.as_str()));
                        if !matches {
                            continue;
                        }
                        let attributes: Vec<(&str, &str)> = attributes
                            .iter()
                            .map(|(name, value)| (name.as_str(), value.as_str()))
                            .collect();
                        let response = search_entry(id, dn, &attributes);
                        if socket.write_all(&response).await.is_err() {
                            return;
                        }
                    }
                    if socket.write_all(&search_done(id)).await.is_err() {
                        return;
                    }
                    if is_group_search && directory.drop_after_group_search {
                        let _ = socket.shutdown().await;
                        return;
                    }
                }
                // unbindRequest
                0x42 => return,
                _ => return,
            }
        }
    }

    // ---- fixtures --------------------------------------------------------

    fn settings(uri: &str) -> LdapSettings {
        LdapSettings {
            uri: Some(uri.to_owned()),
            base_dn: BASE.to_owned(),
            ..LdapSettings::default()
        }
    }

    fn alice() -> (String, Vec<(String, String)>) {
        (
            USER_DN.to_owned(),
            vec![
                ("uid".to_owned(), "alice".to_owned()),
                ("mail".to_owned(), "alice@example.org".to_owned()),
                ("displayName".to_owned(), "Alice".to_owned()),
            ],
        )
    }

    fn staff() -> (String, Vec<(String, String)>) {
        (
            "cn=staff,ou=groups,dc=example,dc=org".to_owned(),
            vec![
                ("cn".to_owned(), "staff".to_owned()),
                ("member".to_owned(), USER_DN.to_owned()),
            ],
        )
    }

    fn directory() -> Directory {
        Directory {
            user_dn: USER_DN.to_owned(),
            user_password: USER_PASSWORD.to_owned(),
            users: vec![alice()],
            groups: vec![staff()],
            ..Directory::default()
        }
    }

    // ---- tests -----------------------------------------------------------

    #[test]
    fn filter_escaping_covers_every_special_byte() {
        assert_eq!(
            escape_filter_value("a*b(c)d\\e\0f"),
            "a\\2ab\\28c\\29d\\5ce\\00f"
        );
        assert_eq!(escape_filter_value("plain"), "plain");
    }

    #[test]
    fn dn_escaping_covers_the_specials() {
        assert_eq!(
            escape_dn_value(" #a,+\\\"<>;="),
            "\\ #a\\,\\+\\\\\\\"\\<\\>\\;\\="
        );
        assert_eq!(escape_dn_value("alice"), "alice");
    }

    #[tokio::test]
    async fn happy_path_returns_attributes_and_groups() {
        let mut fixture = directory();
        fixture.service = Some((SERVICE_DN.to_owned(), SERVICE_PASSWORD.to_owned()));
        let mock = Mock::start(fixture).await;
        let mut settings = settings(&mock.base);
        settings.bind_dn = Some(SERVICE_DN.to_owned());
        settings.bind_password = Some(SERVICE_PASSWORD.to_owned());

        let user = authenticate(&settings, "alice", USER_PASSWORD)
            .await
            .unwrap();

        assert_eq!(user.dn, USER_DN);
        assert_eq!(user.uid, "alice");
        assert_eq!(user.mail, "alice@example.org");
        assert_eq!(user.display_name, "Alice");
        assert_eq!(user.groups, vec!["staff".to_owned()]);
        assert_eq!(
            mock.binds(),
            vec![
                (SERVICE_DN.to_owned(), SERVICE_PASSWORD.to_owned()),
                (USER_DN.to_owned(), USER_PASSWORD.to_owned()),
            ]
        );
        // The captured filter is raw BER: the attribute name and value are
        // separate TLVs, so there is no literal `uid=`.
        assert!(mock.filters()[0].contains("uid"));
        assert!(mock.filters()[0].contains("alice"));
    }

    #[tokio::test]
    async fn wrong_password_is_forbidden() {
        let mock = Mock::start(directory()).await;

        let error = authenticate(&settings(&mock.base), "alice", "wrong")
            .await
            .unwrap_err();

        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn unknown_user_is_forbidden() {
        let mock = Mock::start(directory()).await;

        let error = authenticate(&settings(&mock.base), "nobody", USER_PASSWORD)
            .await
            .unwrap_err();

        assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
    }

    #[tokio::test]
    async fn empty_password_fails_without_binding() {
        let settings = settings("ldap://127.0.0.1:1");

        for (user, password) in [("alice", ""), ("", USER_PASSWORD)] {
            let error = authenticate(&settings, user, password).await.unwrap_err();
            assert_eq!(error.errcode().as_str(), "M_FORBIDDEN");
        }
    }

    #[tokio::test]
    async fn duplicate_matches_are_unknown() {
        let mut fixture = directory();
        fixture.users = vec![alice(), alice()];
        let mock = Mock::start(fixture).await;

        let error = authenticate(&settings(&mock.base), "alice", USER_PASSWORD)
            .await
            .unwrap_err();

        assert_eq!(error.errcode().as_str(), "M_UNKNOWN");
        let ruma::api::error::ErrorBody::Standard(body) = &error.0.body else {
            panic!("standard error body");
        };
        assert_eq!(
            body.message,
            "Multiple LDAP entries matched the user filter"
        );
    }

    #[tokio::test]
    async fn user_value_is_escaped_in_the_filter() {
        let tenant_dn = "uid=ali*ce,ou=people,dc=example,dc=org";
        let fixture = Directory {
            user_dn: tenant_dn.to_owned(),
            users: vec![(
                tenant_dn.to_owned(),
                vec![("uid".to_owned(), "ali*ce".to_owned())],
            )],
            groups: vec![staff()],
            ..directory()
        };
        let mock = Mock::start(fixture).await;

        let user = authenticate(&settings(&mock.base), "ali*ce", USER_PASSWORD)
            .await
            .unwrap();

        assert_eq!(user.uid, "ali*ce");
        // ldap3 re-encodes the escaped filter text into BER, so the captured
        // filter carries the literal `*`; the escape itself is pinned by
        // `filter_escaping_covers_every_special_byte`.
        assert!(mock.filters()[0].contains("ali*ce"));
    }

    #[tokio::test]
    async fn pooled_service_connection_is_reused() {
        let mock = Mock::start(directory()).await;
        let settings = settings(&mock.base);

        authenticate(&settings, "alice", USER_PASSWORD)
            .await
            .unwrap();
        authenticate(&settings, "alice", USER_PASSWORD)
            .await
            .unwrap();

        // One service connection reused, one connect per user bind.
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_broken_pooled_connection_is_retried_once() {
        let mut fixture = directory();
        fixture.drop_after_group_search = true;
        let mock = Mock::start(fixture).await;
        let settings = settings(&mock.base);

        authenticate(&settings, "alice", USER_PASSWORD)
            .await
            .unwrap();
        // The pooled service connection was closed by the server; the retry
        // opens a new one.
        let user = authenticate(&settings, "alice", USER_PASSWORD)
            .await
            .unwrap();

        assert_eq!(user.uid, "alice");
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn pool_size_zero_opens_a_connection_per_login() {
        let mock = Mock::start(directory()).await;
        let mut settings = settings(&mock.base);
        settings.pool_size = 0;

        authenticate(&settings, "alice", USER_PASSWORD)
            .await
            .unwrap();
        authenticate(&settings, "alice", USER_PASSWORD)
            .await
            .unwrap();

        assert_eq!(mock.accepts.load(Ordering::SeqCst), 4);
    }
}
