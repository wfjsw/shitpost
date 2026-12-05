//! Process configuration.
//!
//! Everything comes from `SHITPOST_*` environment variables. `Config` is built
//! once per process at startup and held in `Ctx`; nothing in an operation
//! mutates it. That is the other half of the stateless contract — an operation
//! sees the configuration it was handed, not whatever some earlier request
//! wrote into a process-local `HomeserverServerContext`.
//!
//! Sub-configs are plain structs so that a domain can name its own settings
//! without a flat bag of fields. They are not themselves caches: see
//! `docs/ARCHITECTURE.md` for the storage tiers.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ruma::OwnedServerName;

pub use crate::cluster::ClusterConfig;
use crate::types::Permission;

/// The error type from [`Config::from_env`].
pub type ConfigError = anyhow::Error;

/// Process-wide configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// The localpart-less name of this homeserver, e.g. `example.org`.
    pub server_name: OwnedServerName,
    /// Public client base URL, when this process serves client well-known.
    pub public_base_url: Option<String>,
    /// The address to bind the HTTP listener to.
    pub listen_addr: SocketAddr,
    /// Connection string for the shared durable database.
    pub database_url: String,
    /// Connection string for the temporary-state store, when one is configured.
    pub redis_url: Option<String>,
    /// Connection string for the cross-process cache, when one is configured.
    pub memcached_url: Option<String>,
    pub media: MediaConfig,
    pub registration: RegistrationConfig,
    pub turn: TurnConfig,
    pub ephemeral: EphemeralConfig,
    pub threepid: ThreepidConfig,
    pub idp: IdpConfig,
    pub ldap: LdapConfig,
    pub cluster: ClusterConfig,
}

impl Config {
    /// Build a configuration entirely from the environment.
    ///
    /// `bind_variable` and `default_bind` name the listener, because each
    /// generated service binds a address of its own and they must not collide.
    pub fn from_env(bind_variable: &str, default_bind: &str) -> anyhow::Result<Self> {
        let server_name = required_server_name("SHITPOST_SERVER_NAME")?;
        let public_base_url = match optional("SHITPOST_PUBLIC_BASE_URL")? {
            None => None,
            Some(url) if url.starts_with("https://") || url.starts_with("http://") => {
                Some(url.trim_end_matches('/').to_owned())
            }
            Some(url) => anyhow::bail!("SHITPOST_PUBLIC_BASE_URL is not an http(s) URL: {url}"),
        };
        let listen_addr = optional_with("SHITPOST_BIND", default_bind)?
            .parse()
            .map_err(|error| anyhow::anyhow!("{bind_variable}: {error}"))?;
        Ok(Self {
            server_name: server_name.clone(),
            public_base_url,
            listen_addr,
            database_url: required("SHITPOST_DATABASE_URL")?,
            redis_url: optional("SHITPOST_REDIS_URL")?,
            memcached_url: optional("SHITPOST_MEMCACHED_URL")?,
            media: MediaConfig::from_env()?,
            registration: RegistrationConfig::from_env()?,
            turn: TurnConfig::from_env()?,
            ephemeral: EphemeralConfig::from_env()?,
            threepid: ThreepidConfig::from_env()?,
            idp: IdpConfig::from_env()?,
            ldap: LdapConfig::from_env()?,
            cluster: crate::cluster::ClusterConfig::from_env(&server_name)?,
        })
    }
}

/// Media repository settings, matching `synapse/config/repository.py`.
/// `max_upload_size` is a hard cap the client will see as `413 M_TOO_LARGE`.
#[derive(Clone, Debug)]
pub struct MediaConfig {
    pub max_upload_size: u64,
    pub dynamic_thumbnails: bool,
    pub url_preview_enabled: bool,
    /// Synapse `unused_expiration_time` (default `24h`). The window a
    /// `createContent` media id may sit empty before `verify_can_upload` /
    /// `get_local_media_info` treat it as expired, and the `unused_expires_at`
    /// handed back by `createContent`.
    pub unused_expiration_time: Duration,
    /// Synapse `enable_authenticated_media` (default `true`). Rows written
    /// while true carry `authenticated = true` and are only served from the
    /// `/_matrix/client/v1/media/*` endpoints.
    pub enable_authenticated_media: bool,
    /// Synapse `max_pending_media_uploads` (default `5`): how many unfilled
    /// `createContent` ids one user may hold before the next create is a
    /// `429 M_LIMIT_EXCEEDED`.
    pub max_pending_media_uploads: u32,
    /// Synapse `rc_media_create` (default `per_second: 10`, `burst_count: 50`).
    pub rc_media_create: RcMediaCreate,
    /// Synapse `media_upload_limits`: per-user volume caps checked by
    /// `uploadContent` / `uploadContentToMXC` (empty = no limit).
    pub media_upload_limits: Vec<MediaUploadLimit>,
    /// Synapse `thumbnail_sizes` (default: 32x32 crop, 96x96 crop, 320x240
    /// scale, 640x480 scale, 800x600 scale). Replaces the invented
    /// `max_thumbnail_generations` count, which defined no geometry.
    pub thumbnail_sizes: Vec<ThumbnailSize>,
    /// Synapse `media_store_path` (default `media_store`): the root of the
    /// media filesystem that holds content bytes.
    pub media_store_path: PathBuf,
    /// Synapse `media_retention.local_media_lifetime` (default unset).
    pub local_media_lifetime: Option<Duration>,
    /// Synapse `media_retention.remote_media_lifetime` (default unset).
    pub remote_media_lifetime: Option<Duration>,
}

impl Default for MediaConfig {
    /// Synapse's stock `MediaRepositoryConfig` defaults.
    fn default() -> Self {
        Self {
            max_upload_size: 50 * 1024 * 1024,
            dynamic_thumbnails: false,
            url_preview_enabled: false,
            unused_expiration_time: Duration::from_secs(24 * 60 * 60),
            enable_authenticated_media: true,
            max_pending_media_uploads: 5,
            rc_media_create: RcMediaCreate::default(),
            media_upload_limits: Vec::new(),
            thumbnail_sizes: default_thumbnail_sizes(),
            media_store_path: PathBuf::from("media_store"),
            local_media_lifetime: None,
            remote_media_lifetime: None,
        }
    }
}

impl MediaConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            max_upload_size: optional_t("SHITPOST_MAX_UPLOAD_SIZE")?
                .unwrap_or(default.max_upload_size),
            dynamic_thumbnails: optional_t("SHITPOST_DYNAMIC_THUMBNAILS")?
                .unwrap_or(default.dynamic_thumbnails),
            url_preview_enabled: optional_t("SHITPOST_URL_PREVIEW_ENABLED")?
                .unwrap_or(default.url_preview_enabled),
            unused_expiration_time: Duration::from_secs(
                optional_t("SHITPOST_UNUSED_EXPIRATION_TIME_SECS")?
                    .unwrap_or(default.unused_expiration_time.as_secs()),
            ),
            enable_authenticated_media: optional_t("SHITPOST_ENABLE_AUTHENTICATED_MEDIA")?
                .unwrap_or(default.enable_authenticated_media),
            max_pending_media_uploads: optional_t("SHITPOST_MAX_PENDING_MEDIA_UPLOADS")?
                .unwrap_or(default.max_pending_media_uploads),
            rc_media_create: RcMediaCreate {
                burst_count: optional_t("SHITPOST_RC_MEDIA_CREATE_BURST_COUNT")?
                    .unwrap_or(default.rc_media_create.burst_count),
                per_second: optional_t("SHITPOST_RC_MEDIA_CREATE_PER_SECOND")?
                    .unwrap_or(default.rc_media_create.per_second),
            },
            media_upload_limits: match optional("SHITPOST_MEDIA_UPLOAD_LIMITS")? {
                Some(json) => parse_media_upload_limits(&json)?,
                None => Vec::new(),
            },
            thumbnail_sizes: match optional("SHITPOST_THUMBNAIL_SIZES")? {
                Some(spec) => parse_thumbnail_sizes(&spec)?,
                None => default.thumbnail_sizes,
            },
            media_store_path: optional("SHITPOST_MEDIA_STORE_PATH")?
                .map(PathBuf::from)
                .unwrap_or(default.media_store_path),
            local_media_lifetime: optional_t("SHITPOST_LOCAL_MEDIA_LIFETIME_SECS")?
                .map(Duration::from_secs),
            remote_media_lifetime: optional_t("SHITPOST_REMOTE_MEDIA_LIFETIME_SECS")?
                .map(Duration::from_secs),
        })
    }
}

/// Synapse `DEFAULT_THUMBNAIL_SIZES` (`config/repository.py`).
fn default_thumbnail_sizes() -> Vec<ThumbnailSize> {
    vec![
        ThumbnailSize {
            width: 32,
            height: 32,
            method: ThumbnailMethod::Crop,
        },
        ThumbnailSize {
            width: 96,
            height: 96,
            method: ThumbnailMethod::Crop,
        },
        ThumbnailSize {
            width: 320,
            height: 240,
            method: ThumbnailMethod::Scale,
        },
        ThumbnailSize {
            width: 640,
            height: 480,
            method: ThumbnailMethod::Scale,
        },
        ThumbnailSize {
            width: 800,
            height: 600,
            method: ThumbnailMethod::Scale,
        },
    ]
}

/// `WxH:method` entries separated by commas: `32x32:crop,320x240:scale`.
fn parse_thumbnail_sizes(spec: &str) -> anyhow::Result<Vec<ThumbnailSize>> {
    let mut sizes = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (geom, method) = match entry.split_once(':') {
            Some((geom, method)) => (geom, method.trim()),
            None => (entry, "scale"),
        };
        let (width, height) = geom.split_once('x').ok_or_else(|| {
            anyhow::anyhow!("SHITPOST_THUMBNAIL_SIZES: {entry:?} is not WxH[:method]")
        })?;
        let method = match method {
            "crop" => ThumbnailMethod::Crop,
            "scale" => ThumbnailMethod::Scale,
            other => anyhow::bail!("SHITPOST_THUMBNAIL_SIZES: unknown method {other:?}"),
        };
        sizes.push(ThumbnailSize {
            width: width
                .parse()
                .map_err(|error| anyhow::anyhow!("SHITPOST_THUMBNAIL_SIZES: {error}"))?,
            height: height
                .parse()
                .map_err(|error| anyhow::anyhow!("SHITPOST_THUMBNAIL_SIZES: {error}"))?,
            method,
        });
    }
    Ok(sizes)
}

/// A JSON array of Synapse `media_upload_limits` entries:
/// `[{"time_period_ms": 86400000, "max_bytes": 104857600, "info_uri": "...",
/// "can_upgrade": false}]`.
fn parse_media_upload_limits(json: &str) -> anyhow::Result<Vec<MediaUploadLimit>> {
    let entries: Vec<MediaUploadLimitEnv> = serde_json::from_str(json)
        .map_err(|error| anyhow::anyhow!("SHITPOST_MEDIA_UPLOAD_LIMITS: {error}"))?;
    Ok(entries
        .into_iter()
        .map(|entry| MediaUploadLimit {
            time_period: Duration::from_millis(entry.time_period_ms),
            max_bytes: entry.max_bytes,
            info_uri: entry.info_uri,
            can_upgrade: entry.can_upgrade.unwrap_or(false),
        })
        .collect())
}

#[derive(Debug, serde::Deserialize)]
struct MediaUploadLimitEnv {
    time_period_ms: u64,
    max_bytes: i64,
    #[serde(default)]
    info_uri: Option<String>,
    #[serde(default)]
    can_upgrade: Option<bool>,
}

/// How a configured thumbnail geometry is derived from the source image
/// (Synapse's `crop` / `scale` thumbnail methods).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailMethod {
    Crop,
    Scale,
}

impl ThumbnailMethod {
    /// The Synapse spelling used in `local_media_repository_thumbnails.thumbnail_method`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crop => "crop",
            Self::Scale => "scale",
        }
    }
}

/// One Synapse `thumbnail_sizes` entry: the geometry generated at upload time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThumbnailSize {
    pub width: u32,
    pub height: u32,
    pub method: ThumbnailMethod,
}

/// One Synapse `media_upload_limits` entry (`config/repository.py`
/// `MediaUploadLimit`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaUploadLimit {
    /// The window the cap applies to.
    pub time_period: Duration,
    /// Total bytes one user may upload in the window.
    pub max_bytes: i64,
    /// A page describing the limit, echoed in the 403 body.
    pub info_uri: Option<String>,
    /// Whether the user can upgrade to lift the limit.
    pub can_upgrade: bool,
}

/// Synapse `ratelimiting.rc_media_create` (`RatelimitSettings`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RcMediaCreate {
    pub burst_count: u32,
    pub per_second: f64,
}

impl Default for RcMediaCreate {
    fn default() -> Self {
        Self {
            burst_count: 50,
            per_second: 10.0,
        }
    }
}

/// Registration settings.
#[derive(Clone, Debug)]
pub struct RegistrationConfig {
    pub enable_registration: bool,
    pub enable_registration_without_verification: bool,
    pub enable_3pid_changes: bool,
    pub registration_shared_secret: Option<String>,
    pub registration_token_validity: Duration,
}

impl RegistrationConfig {
    fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            enable_registration: optional_t("SHITPOST_ENABLE_REGISTRATION")?.unwrap_or(true),
            enable_registration_without_verification: optional_t(
                "SHITPOST_ENABLE_REGISTRATION_WITHOUT_VERIFICATION",
            )?
            .unwrap_or(false),
            enable_3pid_changes: optional_t("SHITPOST_ENABLE_3PID_CHANGES")?.unwrap_or(true),
            registration_shared_secret: optional("SHITPOST_REGISTRATION_SHARED_SECRET")?,
            registration_token_validity: Duration::from_secs(
                optional_t("SHITPOST_REGISTRATION_TOKEN_VALIDITY_SECS")?.unwrap_or(24 * 60 * 60),
            ),
        })
    }
}

/// TURN credentials handed out by `/voip/turnServer`.
#[derive(Clone, Debug)]
pub struct TurnConfig {
    pub turn_uris: Vec<String>,
    pub turn_shared_secret: Option<String>,
    pub turn_username: Option<String>,
    pub turn_password: Option<String>,
    pub turn_allow_guests: bool,
    pub turn_user_lifetime: Duration,
}

impl Default for TurnConfig {
    /// Synapse's stock `VoipConfig` (`config/voip.py`): no TURN server
    /// configured, `turn_allow_guests = config.get("turn_allow_guests", True)`,
    /// `turn_user_lifetime = parse_duration(config.get("turn_user_lifetime", "1h"))`.
    fn default() -> Self {
        Self {
            turn_uris: Vec::new(),
            turn_shared_secret: None,
            turn_username: None,
            turn_password: None,
            turn_allow_guests: true,
            turn_user_lifetime: Duration::from_secs(60 * 60),
        }
    }
}

impl TurnConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            turn_uris: optional("SHITPOST_TURN_URIS")?
                .map(|uris| uris.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            turn_shared_secret: optional("SHITPOST_TURN_SHARED_SECRET")?,
            turn_username: optional("SHITPOST_TURN_USERNAME")?,
            turn_password: optional("SHITPOST_TURN_PASSWORD")?,
            // Synapse defaults this to `True` (`config/voip.py`): guests are
            // served TURN credentials unless the deployment opts out.
            turn_allow_guests: optional_t("SHITPOST_TURN_ALLOW_GUESTS")?
                .unwrap_or(default.turn_allow_guests),
            turn_user_lifetime: Duration::from_secs(
                optional_t("SHITPOST_TURN_USER_LIFETIME_SECS")?
                    .unwrap_or(default.turn_user_lifetime.as_secs()),
            ),
        })
    }
}

/// Temporary-state settings. These name the Redis tier, not the durable one.
#[derive(Clone, Debug)]
pub struct EphemeralConfig {
    /// How long a typing notification lives before it expires on its own.
    pub typing_timeout: Duration,
    /// How long a presence heartbeat keeps a user "online" without a new one.
    pub presence_timeout: Duration,
}

impl EphemeralConfig {
    fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            typing_timeout: Duration::from_millis(
                optional_t("SHITPOST_TYPING_TIMEOUT_MS")?.unwrap_or(2 * 60 * 1000),
            ),
            presence_timeout: Duration::from_secs(
                optional_t("SHITPOST_PRESENCE_TIMEOUT_SECS")?.unwrap_or(60),
            ),
        })
    }
}

/// Email / SMS validation gateways and identity-server binding.
///
/// Synapse `config/registration.py`: `threepid_validation_token_lifetime`,
/// `threepid_validation_session_lifetime` and `threepid_validation_max_attempts`.
/// Synapse names the delivery hop `account_threepid_delegate_{email,msisdn}`;
/// here it is one JSON gateway per medium, and a medium is disabled while its
/// gateway URL is unset (the same "no delegate" state Synapse refuses on).
#[derive(Clone, Debug)]
pub struct ThreepidConfig {
    /// Gateway that accepts the validation body as JSON and delivers the mail.
    pub email_gateway_url: Option<String>,
    /// `From:` header on validation mail.
    pub email_from: String,
    /// Gateway that accepts the validation body as JSON and delivers the SMS.
    pub sms_gateway_url: Option<String>,
    /// Sender field on validation SMS.
    pub sms_from: String,
    /// Identity server base URL for `_matrix/identity/v2/3pid/{bind,unbind}`.
    pub identity_server: Option<String>,
    /// How long an issued token stays valid.
    pub validation_token_lifetime: Duration,
    /// How long an unvalidated session is kept before a fresh one starts.
    pub validation_session_lifetime: Duration,
    /// Tokens one session may issue before it is abandoned for a new one.
    pub validation_max_attempts: u32,
}

impl Default for ThreepidConfig {
    /// Synapse's stock `RegistrationConfig`: 1h tokens, 24h sessions, 5
    /// attempts (`config/registration.py`), and no delegate configured.
    fn default() -> Self {
        Self {
            email_gateway_url: None,
            email_from: "Matrix <matrix@localhost>".to_owned(),
            sms_gateway_url: None,
            sms_from: "Matrix".to_owned(),
            identity_server: None,
            validation_token_lifetime: Duration::from_secs(60 * 60),
            validation_session_lifetime: Duration::from_secs(24 * 60 * 60),
            validation_max_attempts: 5,
        }
    }
}

impl ThreepidConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            email_gateway_url: optional("SHITPOST_EMAIL_GATEWAY_URL")?,
            email_from: optional("SHITPOST_EMAIL_FROM")?.unwrap_or(default.email_from),
            sms_gateway_url: optional("SHITPOST_SMS_GATEWAY_URL")?,
            sms_from: optional("SHITPOST_SMS_FROM")?.unwrap_or(default.sms_from),
            identity_server: optional("SHITPOST_IDENTITY_SERVER")?,
            validation_token_lifetime: Duration::from_secs(
                optional_t("SHITPOST_THREEPID_VALIDATION_TOKEN_LIFETIME_SECS")?
                    .unwrap_or(default.validation_token_lifetime.as_secs()),
            ),
            validation_session_lifetime: Duration::from_secs(
                optional_t("SHITPOST_THREEPID_VALIDATION_SESSION_LIFETIME_SECS")?
                    .unwrap_or(default.validation_session_lifetime.as_secs()),
            ),
            validation_max_attempts: optional_t("SHITPOST_THREEPID_VALIDATION_MAX_ATTEMPTS")?
                .unwrap_or(default.validation_max_attempts),
        })
    }
}

/// LDAP directory settings, named like Synapse's `ldap_*` options.
///
/// Used for `m.login.password` when the directory answers; the SSO providers
/// also fall back to it for group and account linking when both are enabled.
/// Disabled while `SHITPOST_LDAP_URI` is unset.
#[derive(Clone, Debug)]
pub struct LdapConfig {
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

impl Default for LdapConfig {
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

impl LdapConfig {
    fn from_env() -> anyhow::Result<Self> {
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

    /// Provider namespace for `user_external_ids` / groups.
    pub fn provider_id(&self) -> Option<String> {
        self.uri.as_deref().map(|uri| format!("ldap:{uri}"))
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

/// Identity-federation settings (`docs/design/identity-federation.md`).
///
/// Disabled while `SHITPOST_IDP_OIDC_ISSUER` is unset; the SSO endpoints keep
/// their `No SSO provider configured` seam in that state. `allowed_group_claim`
/// names the ID-token claim carrying groups, so an IdP with a non-standard
/// claim works without code changes.
#[derive(Clone, Debug)]
pub struct IdpConfig {
    /// OIDC issuer URL. Discovery is fetched under it (cached in `Cache`).
    pub oidc_issuer: Option<String>,
    /// SAML 2.0 IdP metadata URL. The SSO endpoint, entity id and signing
    /// certificates are read from it (cached in `Cache`). SAML is disabled
    /// while unset.
    pub saml_metadata_url: Option<String>,
    /// SP entity id. Defaults to the callback URL.
    pub saml_entity_id: Option<String>,
    /// Assertion attribute carrying group names.
    pub saml_group_attribute: String,
    /// `NameIDFormat` requested from the IdP.
    pub saml_name_id_format: String,
    /// OIDC client id.
    pub client_id: String,
    /// OIDC client secret (client_secret_basic at the token endpoint).
    pub client_secret: String,
    /// Scopes requested at the authorization endpoint.
    pub scopes: Vec<String>,
    /// Origin the callback lives under; also the redirect allowlist root.
    pub redirect_base: String,
    /// Create local accounts on first successful login.
    pub auto_provision: bool,
    /// Permissions granted to every auto-provisioned account.
    pub default_permissions: Vec<Permission>,
    /// ID-token claim that carries group names.
    pub allowed_group_claim: String,
    /// Provider label shown in `getLoginTypes`.
    pub display_name: String,
    /// Bearer token guarding the SCIM endpoints (disabled while unset).
    pub scim_token: Option<String>,
    /// How long an in-flight authorization may take.
    pub session_ttl: Duration,
    /// Minimum interval between group reconciliations for one account. Logins
    /// inside the window reuse the stored memberships.
    pub group_sync_ttl: Duration,
}

impl Default for IdpConfig {
    fn default() -> Self {
        Self {
            oidc_issuer: None,
            saml_metadata_url: None,
            saml_entity_id: None,
            saml_group_attribute: "groups".to_owned(),
            saml_name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".to_owned(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            redirect_base: "http://localhost".to_owned(),
            auto_provision: false,
            default_permissions: vec![Permission::CreateRooms, Permission::MediaUpload],
            allowed_group_claim: "groups".to_owned(),
            display_name: "SSO".to_owned(),
            scim_token: None,
            session_ttl: Duration::from_secs(15 * 60),
            group_sync_ttl: Duration::from_secs(60 * 60),
        }
    }
}

impl IdpConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        let config = Self {
            oidc_issuer: optional("SHITPOST_IDP_OIDC_ISSUER")?,
            saml_metadata_url: optional("SHITPOST_IDP_SAML_METADATA_URL")?,
            saml_entity_id: optional("SHITPOST_IDP_SAML_ENTITY_ID")?,
            saml_group_attribute: optional_with(
                "SHITPOST_IDP_SAML_GROUP_ATTRIBUTE",
                &default.saml_group_attribute,
            )?,
            saml_name_id_format: optional_with(
                "SHITPOST_IDP_SAML_NAME_ID_FORMAT",
                &default.saml_name_id_format,
            )?,
            client_id: optional("SHITPOST_IDP_OIDC_CLIENT_ID")?.unwrap_or_default(),
            client_secret: optional("SHITPOST_IDP_OIDC_CLIENT_SECRET")?.unwrap_or_default(),
            scopes: optional_with("SHITPOST_IDP_OIDC_SCOPES", &default.scopes.join(" "))?
                .split([' ', ','])
                .filter(|scope| !scope.is_empty())
                .map(str::to_owned)
                .collect(),
            redirect_base: optional_with("SHITPOST_IDP_REDIRECT_BASE", &default.redirect_base)?,
            auto_provision: optional_t("SHITPOST_IDP_AUTO_PROVISION")?.unwrap_or(false),
            default_permissions: parse_permissions(optional_with(
                "SHITPOST_IDP_DEFAULT_PERMISSIONS",
                "create_rooms,media_upload",
            )?)?,
            allowed_group_claim: optional_with(
                "SHITPOST_IDP_ALLOWED_GROUP_CLAIM",
                &default.allowed_group_claim,
            )?,
            display_name: optional_with("SHITPOST_IDP_DISPLAY_NAME", &default.display_name)?,
            scim_token: optional("SHITPOST_IDP_SCIM_TOKEN")?,
            session_ttl: optional_t("SHITPOST_IDP_SESSION_TTL_SECS")?
                .map(Duration::from_secs)
                .unwrap_or(default.session_ttl),
            group_sync_ttl: optional_t("SHITPOST_IDP_GROUP_SYNC_TTL_SECS")?
                .map(Duration::from_secs)
                .unwrap_or(default.group_sync_ttl),
        };
        if config.is_enabled() {
            config.validate()?;
        }
        Ok(config)
    }

    /// Whether OIDC login is configured.
    pub fn is_oidc_enabled(&self) -> bool {
        self.oidc_issuer.is_some()
    }

    /// Whether SAML login is configured.
    pub fn is_saml_enabled(&self) -> bool {
        self.saml_metadata_url.is_some()
    }

    /// Whether any SSO provider is configured.
    pub fn is_enabled(&self) -> bool {
        self.is_oidc_enabled() || self.is_saml_enabled()
    }

    /// The ACS URL for one provider id.
    pub fn callback_url(&self, idp_id: &str) -> String {
        format!(
            "{}/_matrix/client/v3/login/sso/callback/{idp_id}",
            self.redirect_base.trim_end_matches('/')
        )
    }

    /// The SP entity id, configured or the ACS URL.
    pub fn saml_sp_entity_id(&self) -> String {
        self.saml_entity_id
            .clone()
            .unwrap_or_else(|| self.callback_url("saml"))
    }

    /// The provider namespace stored in `user_external_ids.auth_provider` and
    /// on every group/ACL row, for SAML.
    pub fn saml_provider_id(&self) -> Option<String> {
        self.saml_metadata_url
            .as_ref()
            .map(|_| format!("saml:{}", self.saml_sp_entity_id()))
    }

    /// The provider namespace stored in `user_external_ids.auth_provider` and
    /// on every group/ACL row.
    pub fn provider_id(&self) -> Option<String> {
        self.oidc_issuer
            .as_deref()
            .map(|issuer| format!("oidc:{issuer}"))
    }

    fn validate(&self) -> anyhow::Result<()> {
        let redirect = self.redirect_base.as_str();
        if !(redirect.starts_with("https://") || redirect.starts_with("http://")) {
            anyhow::bail!("SHITPOST_IDP_REDIRECT_BASE must start with https:// or http://");
        }
        if let Some(issuer) = self.oidc_issuer.as_deref() {
            if !(issuer.starts_with("https://") || issuer.starts_with("http://")) {
                anyhow::bail!("SHITPOST_IDP_OIDC_ISSUER must start with https:// or http://");
            }
            if self.client_id.is_empty() {
                anyhow::bail!("SHITPOST_IDP_OIDC_CLIENT_ID is required when the issuer is set");
            }
            if self.client_secret.is_empty() {
                anyhow::bail!("SHITPOST_IDP_OIDC_CLIENT_SECRET is required when the issuer is set");
            }
        }
        if let Some(metadata) = self.saml_metadata_url.as_deref() {
            if !(metadata.starts_with("https://") || metadata.starts_with("http://")) {
                anyhow::bail!("SHITPOST_IDP_SAML_METADATA_URL must start with https:// or http://");
            }
            if self.saml_group_attribute.is_empty() {
                anyhow::bail!("SHITPOST_IDP_SAML_GROUP_ATTRIBUTE cannot be empty");
            }
            if self.saml_name_id_format.is_empty() {
                anyhow::bail!("SHITPOST_IDP_SAML_NAME_ID_FORMAT cannot be empty");
            }
        }
        if self.allowed_group_claim.is_empty() {
            anyhow::bail!("SHITPOST_IDP_ALLOWED_GROUP_CLAIM cannot be empty");
        }
        Ok(())
    }
}

/// Parse a comma/space-separated permission list, rejecting unknown names.
fn parse_permissions(spec: String) -> anyhow::Result<Vec<Permission>> {
    spec.split([',', ' '])
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            Permission::parse(entry).ok_or_else(|| {
                anyhow::anyhow!("SHITPOST_IDP_DEFAULT_PERMISSIONS: unknown permission {entry:?}")
            })
        })
        .collect()
}

fn required(name: &str) -> anyhow::Result<String> {
    env::var(name).map_err(|_| anyhow::anyhow!("environment variable {name} is not set"))
}

/// Read a required server name, validating it.
fn required_server_name(name: &str) -> anyhow::Result<OwnedServerName> {
    required(name)?
        .try_into()
        .map_err(|error| anyhow::anyhow!("{name}: {error}"))
}

/// Read a variable if present and non-empty.
fn optional(name: &str) -> anyhow::Result<Option<String>> {
    Ok(match env::var(name) {
        Ok(value) if !value.is_empty() => Some(value),
        _ => None,
    })
}

/// Read a variable with a fallback, then parse it as `T`.
fn optional_with(name: &str, default: &str) -> anyhow::Result<String> {
    Ok(match env::var(name) {
        Ok(value) if !value.is_empty() => value,
        _ => default.to_owned(),
    })
}

/// Read and parse an optional typed variable.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_treats_absent_and_empty_as_unset() {
        assert_eq!(optional("SHITPOST_DEFINITELY_NOT_SET").unwrap(), None);
    }

    #[test]
    fn optional_t_rejects_a_present_but_unparseable_value() {
        assert!(optional_t::<u64>("SHITPOST_DEFINITELY_NOT_SET").is_ok());
    }
}
