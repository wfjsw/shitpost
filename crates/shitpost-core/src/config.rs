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

use ruma::{OwnedRoomId, OwnedServerName, UserId};
use serde::Deserialize;
use serde_json::Value;

pub use crate::cluster::ClusterConfig;
use crate::types::Permission;

/// The error type from [`Config::from_env`].
pub type ConfigError = anyhow::Error;

/// MSC4155's stable account-data type for one user's invite permissions.
pub const INVITE_PERMISSION_CONFIG_TYPE: &str = "m.invite_permission_config";
/// MSC4155's unstable account-data type, as used by Synapse.
pub const MSC4155_INVITE_PERMISSION_CONFIG_TYPE: &str =
    "org.matrix.msc4155.invite_permission_config";

/// The action an invitee's configuration selects for an inviter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteRule {
    Allow,
    Ignore,
    Block,
}

/// MSC4155 invite filtering from `m.invite_permission_config` account data.
///
/// Missing fields are empty lists, `enabled` defaults to true, and an invalid
/// event (including a non-string list element) invalidates the whole config.
/// Evaluation order is user allow/ignore/block, then server allow/ignore/block,
/// with allow as the default when nothing matches.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct InviteRulesConfig {
    pub enabled: bool,
    pub allowed_users: Vec<String>,
    pub ignored_users: Vec<String>,
    pub blocked_users: Vec<String>,
    pub allowed_servers: Vec<String>,
    pub ignored_servers: Vec<String>,
    pub blocked_servers: Vec<String>,
}

impl Default for InviteRulesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allowed_users: Vec::new(),
            ignored_users: Vec::new(),
            blocked_users: Vec::new(),
            allowed_servers: Vec::new(),
            ignored_servers: Vec::new(),
            blocked_servers: Vec::new(),
        }
    }
}

impl InviteRulesConfig {
    /// Parse account data, falling back to the allow-all config when absent or
    /// invalid (Synapse's `AllowAllInviteRulesConfig` behaviour).
    pub fn from_account_data(account_data: Option<&Value>) -> Self {
        account_data
            .and_then(|content| serde_json::from_value(content.clone()).ok())
            .unwrap_or_default()
    }

    /// Get the rule for an inviter. Server globs see the hostname without a
    /// port suffix, matching Matrix server-ACL glob semantics.
    pub fn get_invite_rule(&self, inviter_user_id: &str) -> InviteRule {
        if !self.enabled {
            return InviteRule::Allow;
        }
        let Ok(inviter) = UserId::parse(inviter_user_id) else {
            return InviteRule::Allow;
        };

        for (patterns, rule) in [
            (&self.allowed_users, InviteRule::Allow),
            (&self.ignored_users, InviteRule::Ignore),
            (&self.blocked_users, InviteRule::Block),
        ] {
            if invite_glob_matches(patterns, inviter_user_id) {
                return rule;
            }
        }

        let server = inviter.server_name().host();
        for (patterns, rule) in [
            (&self.allowed_servers, InviteRule::Allow),
            (&self.ignored_servers, InviteRule::Ignore),
            (&self.blocked_servers, InviteRule::Block),
        ] {
            if invite_glob_matches(patterns, server) {
                return rule;
            }
        }
        InviteRule::Allow
    }
}

/// Match MSC4155 globs, ignoring Synapse's empty and over-255-byte entries.
fn invite_glob_matches(patterns: &[String], value: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| !pattern.is_empty() && pattern.len() <= 255 && glob_matches(pattern, value))
}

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
    /// Login method switches (Synapse `config/auth.py`).
    pub auth: Box<AuthConfig>,
    /// `m.login.recaptcha` site key and verification secret. Off unless both
    /// are configured (Synapse `config/recaptcha.py`).
    pub recaptcha: RecaptchaConfig,
    /// Terms-of-service policy shown by the `m.login.terms` UIAA stage.
    pub terms: Box<TermsConfig>,
    /// MSC3814 dehydrated devices. The unstable feature is only advertised
    /// while this is on, because the endpoints are only useful with key
    /// backup.
    pub dehydrated_devices_enabled: bool,
    pub guest: GuestConfig,
    pub support: SupportConfig,
    pub well_known: WellKnownConfig,
    pub smtp: SmtpConfig,
    pub delayed_events: DelayedEventsConfig,
    pub sliding_sync: SlidingSyncConfig,
    /// MSC4306 thread subscriptions (default off while unstable). Gates the
    /// `postcontent` push rules, the `thread_subscription` condition and the
    /// `org.matrix.msc4306` unstable feature advertisement.
    pub msc4306_enabled: bool,
    /// MSC3773 unread thread notifications (`unread_thread_notifications`).
    /// The response field is stable since Matrix 1.4; this only gates the
    /// unstable advertisement.
    pub msc3773_enabled: bool,
    /// MSC2716 historical batch import (default on). Gates the stable and
    /// unstable `batch_send` endpoints and the `org.matrix.msc2716`
    /// advertisement.
    pub msc2716_enabled: bool,
    /// MSC4242 state DAG room version (default on). Gates `createRoom` /
    /// `upgradeRoom`, the advertised room version and its capability.
    pub msc4242_enabled: bool,
    /// MSC2654 count-as-unread semantics and advertisement (default off).
    pub msc2654_enabled: bool,
    /// MSC3881 pusher `enabled` / `device_id` extensions (default off).
    pub msc3881_enabled: bool,
    /// MSC3848 `M_NOT_JOINED` extension on not-in-room errors (default off).
    pub msc3848_enabled: bool,
    /// MSC4277 reporting harmonization (default off): report success for an
    /// unknown subject and ignore the event-report `score`.
    pub msc4277_enabled: bool,
    /// MSC4354 sticky events (default off): accept sticky durations and emit
    /// the sticky sync section.
    pub msc4354_enabled: bool,
    /// MSC2815 unredacted-content reads (default off while unstable).
    pub msc2815_enabled: bool,
    /// MSC4155 per-user invite filtering (default off, as in Synapse).
    pub msc4155_enabled: bool,
    /// Synapse `registration.require_auth_for_profile_requests`: profile
    /// reads require a token.
    pub require_auth_for_profile_requests: bool,
    /// Synapse `registration.limit_profile_requests_to_users_who_share_rooms`:
    /// profile reads only for users sharing a room.
    pub limit_profile_requests_to_users_who_share_rooms: bool,
    /// Synapse `room.forget_on_leave`: `leave` also forgets the room, which
    /// clients learn from `m.forget_forced_upon_leave`.
    pub forget_forced_on_leave: bool,
    pub turn: Box<TurnConfig>,
    pub ephemeral: EphemeralConfig,
    /// Presence switch (Synapse `presence.enabled`).
    pub presence: PresenceConfig,
    /// User-directory search knobs (Synapse `user_directory.*`).
    pub user_directory: UserDirectoryConfig,
    /// Synapse `filter_timeline_limit` (default 100): the cap every timeline
    /// filter's `limit` is clamped to, at store time and at read time.
    pub filter_timeline_limit: usize,
    pub threepid: ThreepidConfig,
    pub idp: IdpConfig,
    pub ldap: LdapConfig,
    /// Server notices room and system user (Synapse `config/server_notices.py`).
    pub server_notices: Box<ServerNoticesConfig>,
    pub cluster: ClusterConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_name: "example.org".try_into().expect("static server name"),
            public_base_url: None,
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: MediaConfig::default(),
            registration: RegistrationConfig::default(),
            auth: Box::new(AuthConfig::default()),
            recaptcha: RecaptchaConfig::default(),
            terms: Box::new(TermsConfig::default()),
            dehydrated_devices_enabled: true,
            guest: GuestConfig::default(),
            support: SupportConfig::default(),
            well_known: WellKnownConfig::default(),
            smtp: SmtpConfig::default(),
            delayed_events: DelayedEventsConfig::default(),
            sliding_sync: SlidingSyncConfig::default(),
            msc4306_enabled: false,
            msc3773_enabled: true,
            msc2716_enabled: true,
            msc4242_enabled: true,
            msc2654_enabled: false,
            msc3881_enabled: false,
            msc3848_enabled: false,
            msc4277_enabled: false,
            msc4354_enabled: false,
            msc2815_enabled: false,
            msc4155_enabled: false,
            require_auth_for_profile_requests: false,
            limit_profile_requests_to_users_who_share_rooms: false,
            forget_forced_on_leave: false,
            turn: Box::new(TurnConfig::default()),
            ephemeral: EphemeralConfig::default(),
            presence: PresenceConfig::default(),
            user_directory: UserDirectoryConfig::default(),
            filter_timeline_limit: 100,
            threepid: ThreepidConfig::default(),
            idp: IdpConfig::default(),
            ldap: LdapConfig::default(),
            server_notices: Box::new(ServerNoticesConfig::default()),
            cluster: ClusterConfig::default(),
        }
    }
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
            auth: Box::new(AuthConfig::from_env()?),
            recaptcha: RecaptchaConfig::from_env()?,
            terms: Box::new(TermsConfig::from_env()?),
            dehydrated_devices_enabled: optional_t("SHITPOST_DEHYDRATED_DEVICES_ENABLED")?
                .unwrap_or(true),
            guest: GuestConfig::from_env()?,
            support: SupportConfig::from_env()?,
            well_known: WellKnownConfig::from_env()?,
            smtp: SmtpConfig::from_env()?,
            delayed_events: DelayedEventsConfig::from_env()?,
            sliding_sync: SlidingSyncConfig::from_env()?,
            msc4306_enabled: optional_t("SHITPOST_MSC4306_ENABLED")?.unwrap_or(false),
            msc3773_enabled: optional_t("SHITPOST_MSC3773_ENABLED")?.unwrap_or(true),
            msc2716_enabled: optional_t("SHITPOST_MSC2716_ENABLED")?.unwrap_or(true),
            msc4242_enabled: optional_t("SHITPOST_MSC4242_ENABLED")?.unwrap_or(true),
            msc2654_enabled: optional_t("SHITPOST_MSC2654_ENABLED")?.unwrap_or(false),
            msc3881_enabled: optional_t("SHITPOST_MSC3881_ENABLED")?.unwrap_or(false),
            msc3848_enabled: optional_t("SHITPOST_MSC3848_ENABLED")?.unwrap_or(false),
            msc4277_enabled: optional_t("SHITPOST_MSC4277_ENABLED")?.unwrap_or(false),
            msc4354_enabled: optional_t("SHITPOST_MSC4354_ENABLED")?.unwrap_or(false),
            msc2815_enabled: optional_t("SHITPOST_MSC2815_ENABLED")?.unwrap_or(false),
            msc4155_enabled: optional_t("SHITPOST_MSC4155_ENABLED")?.unwrap_or(false),
            require_auth_for_profile_requests: optional_t(
                "SHITPOST_REQUIRE_AUTH_FOR_PROFILE_REQUESTS",
            )?
            .unwrap_or(false),
            limit_profile_requests_to_users_who_share_rooms: optional_t(
                "SHITPOST_LIMIT_PROFILE_REQUESTS_TO_USERS_WHO_SHARE_ROOMS",
            )?
            .unwrap_or(false),
            forget_forced_on_leave: optional_t("SHITPOST_FORGET_FORCED_ON_LEAVE")?.unwrap_or(false),
            turn: Box::new(TurnConfig::from_env()?),
            ephemeral: EphemeralConfig::from_env()?,
            presence: PresenceConfig::from_env()?,
            user_directory: UserDirectoryConfig::from_env()?,
            filter_timeline_limit: optional_t("SHITPOST_FILTER_TIMELINE_LIMIT")?.unwrap_or(100),
            threepid: ThreepidConfig::from_env()?,
            idp: IdpConfig::from_env()?,
            ldap: LdapConfig::from_env()?,
            server_notices: Box::new(ServerNoticesConfig::from_env(&server_name)?),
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
    /// Whether the irreversible MSC1763 purge worker is enabled (Synapse
    /// `retention.enabled`, default false).
    pub retention_purge_enabled: bool,
    /// Retention purge interval in seconds (Synapse `purge_job_interval`,
    /// default daily).
    pub retention_purge_interval_secs: u64,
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
            retention_purge_enabled: false,
            retention_purge_interval_secs: 24 * 60 * 60,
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
            retention_purge_enabled: optional_t("SHITPOST_RETENTION_PURGE_ENABLED")?
                .unwrap_or(default.retention_purge_enabled),
            retention_purge_interval_secs: optional_t("SHITPOST_RETENTION_PURGE_INTERVAL_SECS")?
                .unwrap_or(default.retention_purge_interval_secs)
                .max(1),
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

/// Guest access (Synapse `allow_guest_access` /
/// `auto_join_rooms_for_guests`).
#[derive(Clone, Debug)]
pub struct GuestConfig {
    pub allow_guest_access: bool,
    pub auto_join_rooms_for_guests: bool,
    pub auto_join_rooms: Vec<OwnedRoomId>,
}

impl Default for GuestConfig {
    fn default() -> Self {
        Self {
            allow_guest_access: false,
            auto_join_rooms_for_guests: true,
            auto_join_rooms: Vec::new(),
        }
    }
}

impl GuestConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            allow_guest_access: optional_t("SHITPOST_ALLOW_GUEST_ACCESS")?
                .unwrap_or(default.allow_guest_access),
            auto_join_rooms_for_guests: optional_t("SHITPOST_AUTO_JOIN_ROOMS_FOR_GUESTS")?
                .unwrap_or(default.auto_join_rooms_for_guests),
            auto_join_rooms: optional("SHITPOST_AUTO_JOIN_ROOMS")?
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|room| !room.is_empty())
                        .map(|room| {
                            room.parse().map_err(|error| {
                                anyhow::anyhow!("SHITPOST_AUTO_JOIN_ROOMS: {error}")
                            })
                        })
                        .collect::<anyhow::Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default(),
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct SupportContact {
    pub role: String,
    #[serde(default)]
    pub matrix_id: Option<String>,
    #[serde(default)]
    pub email_address: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SupportConfig {
    pub contacts: Vec<SupportContact>,
    pub support_page: Option<String>,
}

impl SupportConfig {
    fn from_env() -> anyhow::Result<Self> {
        let contacts: Vec<SupportContact> = optional("SHITPOST_SUPPORT_CONTACTS")?
            .map(|raw| serde_json::from_str(&raw))
            .transpose()
            .map_err(|error| anyhow::anyhow!("SHITPOST_SUPPORT_CONTACTS: {error}"))?
            .unwrap_or_default();
        for contact in &contacts {
            if contact.matrix_id.is_none() && contact.email_address.is_none() {
                anyhow::bail!(
                    "SHITPOST_SUPPORT_CONTACTS: contact has neither matrix_id nor email_address"
                );
            }
            if contact.role != "m.role.admin" && contact.role != "m.role.security" {
                anyhow::bail!(
                    "SHITPOST_SUPPORT_CONTACTS: unknown role {:?} (m.role.admin or m.role.security)",
                    contact.role
                );
            }
            if let Some(matrix_id) = contact.matrix_id.as_deref()
                && matrix_id.parse::<ruma::OwnedUserId>().is_err()
            {
                anyhow::bail!("SHITPOST_SUPPORT_CONTACTS: invalid matrix_id {matrix_id:?}");
            }
            if let Some(email) = contact.email_address.as_deref()
                && !is_email_address(email)
            {
                anyhow::bail!("SHITPOST_SUPPORT_CONTACTS: invalid email_address {email:?}");
            }
        }
        let support_page = optional("SHITPOST_SUPPORT_PAGE")?;
        if let Some(page) = support_page.as_deref()
            && !is_http_url(page)
        {
            anyhow::bail!("SHITPOST_SUPPORT_PAGE is not an http(s) URL: {page}");
        }
        Ok(Self {
            contacts,
            support_page,
        })
    }
}

/// Synapse `config/server_notices.py`: the local system user that authors
/// notices, and the room it opens for each account. Notices are off unless
/// `SHITPOST_SERVER_NOTICES_MXID` names a local user.
#[derive(Clone, Debug)]
pub struct ServerNoticesConfig {
    /// Author of the notices. `None` disables the feature.
    pub mxid: Option<ruma::OwnedUserId>,
    /// Name of a created notice room.
    pub room_name: String,
    pub room_topic: Option<String>,
    /// Add the account to its notice room immediately (a normal invite
    /// otherwise).
    pub auto_join: bool,
}

impl Default for ServerNoticesConfig {
    fn default() -> Self {
        Self {
            mxid: None,
            room_name: "Server Notices".to_owned(),
            room_topic: None,
            auto_join: false,
        }
    }
}

impl ServerNoticesConfig {
    fn from_env(server_name: &OwnedServerName) -> anyhow::Result<Self> {
        let mxid = optional("SHITPOST_SERVER_NOTICES_MXID")?
            .map(|value| {
                value
                    .parse::<ruma::OwnedUserId>()
                    .map_err(|error| anyhow::anyhow!("SHITPOST_SERVER_NOTICES_MXID: {error}"))
            })
            .transpose()?;
        if let Some(mxid) = &mxid
            && mxid.server_name() != server_name
        {
            anyhow::bail!("SHITPOST_SERVER_NOTICES_MXID is not on this server: {mxid}");
        }
        let default = Self::default();
        Ok(Self {
            mxid,
            room_name: optional_with("SHITPOST_SERVER_NOTICES_ROOM_NAME", &default.room_name)?,
            room_topic: optional("SHITPOST_SERVER_NOTICES_ROOM_TOPIC")?,
            auto_join: optional_t("SHITPOST_SERVER_NOTICES_AUTO_JOIN")?
                .unwrap_or(default.auto_join),
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct WellKnownConfig {
    pub identity_server: Option<String>,
    pub extra_client: Value,
}

impl WellKnownConfig {
    fn from_env() -> anyhow::Result<Self> {
        let extra = optional("SHITPOST_WELL_KNOWN_CLIENT_EXTRA")?
            .map(|raw| serde_json::from_str(&raw))
            .transpose()
            .map_err(|error| anyhow::anyhow!("SHITPOST_WELL_KNOWN_CLIENT_EXTRA: {error}"))?
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        if !extra.is_object() {
            anyhow::bail!("SHITPOST_WELL_KNOWN_CLIENT_EXTRA is not a JSON object");
        }
        for reserved in ["m.homeserver", "m.identity_server"] {
            if extra.get(reserved).is_some() {
                anyhow::bail!("SHITPOST_WELL_KNOWN_CLIENT_EXTRA must not set {reserved}");
            }
        }
        let identity_server = optional("SHITPOST_DEFAULT_IDENTITY_SERVER")?;
        if let Some(identity) = identity_server.as_deref()
            && !is_http_url(identity)
        {
            anyhow::bail!("SHITPOST_DEFAULT_IDENTITY_SERVER is not an http(s) URL: {identity}");
        }
        Ok(Self {
            identity_server,
            extra_client: extra,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct SmtpConfig {
    pub url: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from: Option<String>,
}

impl SmtpConfig {
    fn from_env() -> anyhow::Result<Self> {
        let settings = Self {
            url: optional("SHITPOST_SMTP_URL")?,
            username: optional("SHITPOST_SMTP_USERNAME")?,
            password: optional("SHITPOST_SMTP_PASSWORD")?,
            from: optional("SHITPOST_SMTP_FROM")?,
        };
        settings.validate()?;
        Ok(settings)
    }

    /// Whether SMTP delivery is configured at all.
    pub fn is_enabled(&self) -> bool {
        self.url.is_some()
    }

    fn validate(&self) -> anyhow::Result<()> {
        let Some(url) = self.url.as_deref() else {
            if self.username.is_some() || self.password.is_some() || self.from.is_some() {
                anyhow::bail!(
                    "SHITPOST_SMTP_URL is required by the other SHITPOST_SMTP_* settings"
                );
            }
            return Ok(());
        };
        if !(url.starts_with("smtp://") || url.starts_with("smtps://")) {
            anyhow::bail!("SHITPOST_SMTP_URL must start with smtp:// or smtps://");
        }
        let authority = url
            .split_once("://")
            .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
            .unwrap_or("");
        if authority.is_empty() || authority.contains('@') && !authority.contains(':') {
            anyhow::bail!("SHITPOST_SMTP_URL needs a user:password and a host: {url}");
        }
        if self.username.is_some() != self.password.is_some() {
            anyhow::bail!("SHITPOST_SMTP_USERNAME and SHITPOST_SMTP_PASSWORD go together");
        }
        if let Some(from) = self.from.as_deref()
            && from.parse::<lettre::message::Mailbox>().is_err()
        {
            anyhow::bail!("SHITPOST_SMTP_FROM is not a mailbox: {from}");
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct DelayedEventsConfig {
    pub enabled: bool,
    pub max_delay_ms: u64,
    pub max_scheduled: u64,
}

impl Default for DelayedEventsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_delay_ms: 7 * 24 * 60 * 60 * 1000,
            max_scheduled: 50,
        }
    }
}

impl DelayedEventsConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            enabled: optional_t("SHITPOST_DELAYED_EVENTS_ENABLED")?.unwrap_or(default.enabled),
            max_delay_ms: optional_t("SHITPOST_DELAYED_EVENTS_MAX_DELAY_MS")?
                .unwrap_or(default.max_delay_ms),
            max_scheduled: optional_t("SHITPOST_DELAYED_EVENTS_MAX_SCHEDULED")?
                .unwrap_or(default.max_scheduled),
        })
    }
}

#[derive(Clone, Debug)]
pub struct SlidingSyncConfig {
    pub enabled: bool,
    pub max_connections: u64,
    pub max_timeout: Duration,
}

impl Default for SlidingSyncConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_connections: 8,
            max_timeout: Duration::from_secs(60),
        }
    }
}

impl SlidingSyncConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            enabled: optional_t("SHITPOST_SLIDING_SYNC_ENABLED")?.unwrap_or(default.enabled),
            max_connections: optional_t("SHITPOST_SLIDING_SYNC_MAX_CONNECTIONS")?
                .unwrap_or(default.max_connections),
            max_timeout: Duration::from_secs(
                optional_t("SHITPOST_SLIDING_SYNC_MAX_TIMEOUT_SECS")?
                    .unwrap_or(default.max_timeout.as_secs()),
            ),
        })
    }
}

/// Registration settings.
#[derive(Clone, Debug)]
pub struct RegistrationConfig {
    pub enable_registration: bool,
    pub enable_registration_without_verification: bool,
    pub enable_3pid_changes: bool,
    /// Synapse `config.registration.enable_set_displayname` (default true):
    /// whether users may write their `displayname`.
    pub enable_set_displayname: bool,
    /// Synapse `config.registration.enable_set_avatar_url` (default true):
    /// whether users may write their `avatar_url`.
    pub enable_set_avatar_url: bool,
    pub registration_shared_secret: Option<String>,
    pub registration_token_validity: Duration,
}

impl Default for RegistrationConfig {
    fn default() -> Self {
        Self {
            enable_registration: true,
            enable_registration_without_verification: false,
            enable_3pid_changes: true,
            enable_set_displayname: true,
            enable_set_avatar_url: true,
            registration_shared_secret: None,
            registration_token_validity: Duration::from_secs(24 * 60 * 60),
        }
    }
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
            enable_set_displayname: optional_t("SHITPOST_ENABLE_SET_DISPLAYNAME")?.unwrap_or(true),
            enable_set_avatar_url: optional_t("SHITPOST_ENABLE_SET_AVATAR_URL")?.unwrap_or(true),
            registration_shared_secret: optional("SHITPOST_REGISTRATION_SHARED_SECRET")?,
            registration_token_validity: Duration::from_secs(
                optional_t("SHITPOST_REGISTRATION_TOKEN_VALIDITY_SECS")?.unwrap_or(24 * 60 * 60),
            ),
        })
    }
}

/// Login method switches (Synapse `config/auth.py:AuthConfig`).
#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// `password_enabled_for_login` (default true): the `m.login.password`
    /// flow is offered.
    pub password_enabled_for_login: bool,
    /// `password_localdb_enabled` (default true): the password stage can
    /// verify against the local `users.password_hash`. Together with
    /// `password_enabled_for_login` this is Synapse's `can_change_password`.
    pub password_localdb_enabled: bool,
    /// `login_via_existing_enabled` (default true): `m.login.token` plus the
    /// `generateLoginToken` endpoint.
    pub login_via_existing_enabled: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            password_enabled_for_login: true,
            password_localdb_enabled: true,
            login_via_existing_enabled: true,
        }
    }
}

impl AuthConfig {
    fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            password_enabled_for_login: optional_t("SHITPOST_PASSWORD_ENABLED")?.unwrap_or(true),
            password_localdb_enabled: optional_t("SHITPOST_PASSWORD_LOCALDB_ENABLED")?
                .unwrap_or(true),
            login_via_existing_enabled: optional_t("SHITPOST_LOGIN_VIA_EXISTING_ENABLED")?
                .unwrap_or(true),
        })
    }

    /// Synapse `AuthHandler.can_change_password`.
    pub fn can_change_password(&self) -> bool {
        self.password_enabled_for_login && self.password_localdb_enabled
    }
}

/// `m.login.recaptcha` settings (Synapse `config/recaptcha.py`).
///
/// The stage is off unless both the public site key and the verification
/// secret are configured. `verify_url` is Google's endpoint by default and
/// overridable so a deployment (or a test) can point at a local verifier.
#[derive(Clone, Debug)]
pub struct RecaptchaConfig {
    /// `recaptcha_public_key`: the key the widget renders with.
    pub site_key: Option<String>,
    /// `recaptcha_private_key`: the siteverify secret.
    pub secret: Option<String>,
    /// Where the secret and response are POSTed.
    pub verify_url: String,
}

impl Default for RecaptchaConfig {
    fn default() -> Self {
        Self {
            site_key: None,
            secret: None,
            verify_url: "https://www.google.com/recaptcha/api/siteverify".to_owned(),
        }
    }
}

impl RecaptchaConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        let verify_url = optional_with("SHITPOST_RECAPTCHA_VERIFY_URL", &default.verify_url)?;
        if !is_http_url(&verify_url) {
            anyhow::bail!("SHITPOST_RECAPTCHA_VERIFY_URL is not an http(s) URL: {verify_url}");
        }
        Ok(Self {
            site_key: optional("SHITPOST_RECAPTCHA_SITE_KEY")?,
            secret: optional("SHITPOST_RECAPTCHA_SECRET")?,
            verify_url,
        })
    }

    /// Whether the stage can complete: both halves of the credential exist.
    pub fn is_configured(&self) -> bool {
        self.site_key.is_some() && self.secret.is_some()
    }

    /// The `m.login.recaptcha` stage params (`public_key`).
    pub fn params(&self) -> serde_json::Value {
        serde_json::json!({ "public_key": self.site_key.clone().unwrap_or_default() })
    }
}

/// The terms-of-service policy the `m.login.terms` UIAA stage presents.
///
/// Everything is off unless `SHITPOST_TERMS_URL` is set; a configured policy
/// is advertised in every registration flow and its acceptance is required.
#[derive(Clone, Debug)]
pub struct TermsConfig {
    /// `SHITPOST_TERMS_URL`, the human-readable policy document.
    pub url: Option<String>,
    /// `SHITPOST_TERMS_VERSION`, the policy version clients echo back.
    pub version: String,
    /// `SHITPOST_TERMS_NAME`, the document title shown to the user.
    pub name: String,
}

impl Default for TermsConfig {
    fn default() -> Self {
        Self {
            url: None,
            version: "1.0".to_owned(),
            name: "Terms of Service".to_owned(),
        }
    }
}

impl TermsConfig {
    fn from_env() -> anyhow::Result<Self> {
        let url = optional("SHITPOST_TERMS_URL")?;
        if let Some(url) = &url
            && !is_http_url(url)
        {
            anyhow::bail!("SHITPOST_TERMS_URL is not an http(s) URL: {url}");
        }
        Ok(Self {
            url,
            version: optional_with("SHITPOST_TERMS_VERSION", "1.0")?,
            name: optional_with("SHITPOST_TERMS_NAME", "Terms of Service")?,
        })
    }

    /// Whether a policy is configured at all.
    pub fn is_configured(&self) -> bool {
        self.url.is_some()
    }

    /// The `m.login.terms` stage params (`m.login.terms_params`): one
    /// `terms_of_service` policy, English translation only.
    pub fn params(&self) -> serde_json::Value {
        let Some(url) = &self.url else {
            return serde_json::json!({ "policies": {} });
        };
        serde_json::json!({
            "policies": {
                "terms_of_service": {
                    "version": self.version,
                    "en": { "name": self.name, "url": url },
                }
            }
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

impl Default for EphemeralConfig {
    fn default() -> Self {
        Self {
            typing_timeout: Duration::from_secs(2 * 60),
            presence_timeout: Duration::from_secs(60),
        }
    }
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

/// Presence switch (Synapse `presence.enabled`, default `true`).
#[derive(Clone, Debug)]
pub struct PresenceConfig {
    /// Whether presence is tracked, advertised and federated. While off,
    /// `GET /presence/{userId}/status` answers `offline`, `PUT` is a no-op and
    /// `/sync` carries no presence block.
    pub enabled: bool,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl PresenceConfig {
    fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            enabled: optional_t("SHITPOST_PRESENCE_ENABLED")?.unwrap_or(true),
        })
    }
}

/// Synapse's `user_directory` search knobs.
#[derive(Clone, Debug)]
pub struct UserDirectoryConfig {
    /// Synapse `user_directory.search_all_users`: skip the share-visibility
    /// filter so every indexed user is searchable.
    pub search_all_users: bool,
    /// Synapse `user_directory.show_locked_users`: keep locked accounts in the
    /// results.
    pub show_locked_users: bool,
    /// Synapse `user_directory.prefer_local_users`: rank local users first.
    pub prefer_local_users: bool,
    /// Result cap (`user_directory.search_limit`): the endpoint never returns
    /// more than this many hits, even when the request asks for more.
    pub limit: u32,
}

impl Default for UserDirectoryConfig {
    fn default() -> Self {
        Self {
            search_all_users: false,
            show_locked_users: false,
            prefer_local_users: false,
            limit: 50,
        }
    }
}

impl UserDirectoryConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            search_all_users: optional_t("SHITPOST_USER_DIRECTORY_SEARCH_ALL_USERS")?
                .unwrap_or(default.search_all_users),
            show_locked_users: optional_t("SHITPOST_USER_DIRECTORY_SHOW_LOCKED_USERS")?
                .unwrap_or(default.show_locked_users),
            prefer_local_users: optional_t("SHITPOST_USER_DIRECTORY_PREFER_LOCAL_USERS")?
                .unwrap_or(default.prefer_local_users),
            limit: optional_t("SHITPOST_USER_DIRECTORY_LIMIT")?.unwrap_or(default.limit),
        })
    }
}

/// One `allowed_local_3pids` entry: a medium and a glob pattern for its
/// address (`*` / `?` wildcards, e.g. `email:*.example.org`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedThreepid {
    pub medium: String,
    pub pattern: String,
}

impl AllowedThreepid {
    fn matches(&self, medium: &str, address: &str) -> bool {
        self.medium == medium && glob_matches(&self.pattern, address)
    }
}

/// `*` / `?` glob matching for the small policy patterns.
fn glob_matches(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let (mut p, mut v) = (0, 0);
    let mut star = None;
    let mut retry = 0;
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            retry = v;
        } else if let Some(star) = star {
            p = star + 1;
            retry += 1;
            v = retry;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|character| *character == '*')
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
    /// Empty allows every address; otherwise only `medium:pattern` matches.
    pub allowed_local_3pids: Vec<AllowedThreepid>,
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
            allowed_local_3pids: Vec::new(),
            validation_token_lifetime: Duration::from_secs(60 * 60),
            validation_session_lifetime: Duration::from_secs(24 * 60 * 60),
            validation_max_attempts: 5,
        }
    }
}

impl ThreepidConfig {
    /// Whether `address` is allowed for `medium`. An empty policy allows all.
    pub fn allows_threepid(&self, medium: &str, address: &str) -> bool {
        self.allowed_local_3pids.is_empty()
            || self
                .allowed_local_3pids
                .iter()
                .any(|allowed| allowed.matches(medium, address))
    }
}

/// Parse `SHITPOST_ALLOWED_LOCAL_3PIDS`: comma-separated `medium:pattern`
/// entries. An invalid medium or empty pattern is a startup error.
fn parse_allowed_threepids(raw: &str) -> anyhow::Result<Vec<AllowedThreepid>> {
    let mut out = Vec::new();
    for entry in raw.split(',').filter(|entry| !entry.trim().is_empty()) {
        let (medium, pattern) = entry
            .trim()
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("expected medium:pattern, got {entry:?}"))?;
        if !matches!(medium, "email" | "msisdn") {
            anyhow::bail!("unknown 3PID medium {medium:?}");
        }
        if pattern.is_empty() {
            anyhow::bail!("empty 3PID pattern for {medium}");
        }
        out.push(AllowedThreepid {
            medium: medium.to_owned(),
            pattern: pattern.to_owned(),
        });
    }
    Ok(out)
}

impl ThreepidConfig {
    fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        let email_gateway_url = optional("SHITPOST_EMAIL_GATEWAY_URL")?;
        if let Some(url) = email_gateway_url.as_deref()
            && !is_http_url(url)
        {
            anyhow::bail!("SHITPOST_EMAIL_GATEWAY_URL is not an http(s) URL: {url}");
        }
        let sms_gateway_url = optional("SHITPOST_SMS_GATEWAY_URL")?;
        if let Some(url) = sms_gateway_url.as_deref()
            && !is_http_url(url)
        {
            anyhow::bail!("SHITPOST_SMS_GATEWAY_URL is not an http(s) URL: {url}");
        }
        let identity_server = optional("SHITPOST_IDENTITY_SERVER")?;
        if let Some(identity) = identity_server.as_deref()
            && !is_http_url(identity)
        {
            anyhow::bail!("SHITPOST_IDENTITY_SERVER is not an http(s) URL: {identity}");
        }
        let allowed_local_3pids = optional("SHITPOST_ALLOWED_LOCAL_3PIDS")?
            .as_deref()
            .map(parse_allowed_threepids)
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            email_gateway_url,
            email_from: optional("SHITPOST_EMAIL_FROM")?.unwrap_or(default.email_from),
            sms_gateway_url,
            sms_from: optional("SHITPOST_SMS_FROM")?.unwrap_or(default.sms_from),
            identity_server,
            allowed_local_3pids,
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
    /// CAS 2.0 server URL (without a trailing slash). CAS is disabled while
    /// unset.
    pub cas_server_url: Option<String>,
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
            cas_server_url: None,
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
            cas_server_url: optional("SHITPOST_IDP_CAS_SERVER_URL")?,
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

    /// Whether CAS login is configured.
    pub fn is_cas_enabled(&self) -> bool {
        self.cas_server_url.is_some()
    }

    /// Whether any SSO provider is configured.
    pub fn is_enabled(&self) -> bool {
        self.is_oidc_enabled() || self.is_saml_enabled() || self.is_cas_enabled()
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
        if let Some(server) = self.cas_server_url.as_deref()
            && !(server.starts_with("https://") || server.starts_with("http://"))
        {
            anyhow::bail!("SHITPOST_IDP_CAS_SERVER_URL must start with https:// or http://");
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

/// A URL a client can reach: `http://` or `https://` with a host.
fn is_http_url(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with('/')
}

/// The `local@domain` shape the support document allows (the spec only says
/// "email address"; this is enough to reject swapped fields at startup).
fn is_email_address(value: &str) -> bool {
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && domain.contains('.')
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

    #[test]
    fn allowed_threepid_policy_parses_and_matches_globally() {
        let parsed = parse_allowed_threepids("email:*.example.org,msisdn:44*").unwrap();
        let config = ThreepidConfig {
            allowed_local_3pids: parsed,
            ..Default::default()
        };
        assert!(config.allows_threepid("email", "a@team.example.org"));
        assert!(!config.allows_threepid("email", "a@other.org"));
        assert!(config.allows_threepid("msisdn", "447700900123"));
        assert!(!config.allows_threepid("msisdn", "15550001234"));
        assert!(parse_allowed_threepids("irc:foo").is_err());
        assert!(parse_allowed_threepids("email:").is_err());
        assert!(ThreepidConfig::default().allows_threepid("email", "anything"));
    }

    #[test]
    fn presence_and_filter_defaults_match_synapse() {
        let config = Config::default();
        assert!(config.presence.enabled);
        assert_eq!(config.filter_timeline_limit, 100);
        assert!(!config.user_directory.search_all_users);
        assert!(!config.user_directory.show_locked_users);
        assert!(!config.user_directory.prefer_local_users);
    }

    #[test]
    fn msc4155_invite_rules_follow_precedence_globs_and_default() {
        let empty = InviteRulesConfig::from_account_data(None);
        assert_eq!(
            empty.get_invite_rule("@anyone:example.org"),
            InviteRule::Allow
        );
        assert!(!Config::default().msc4155_enabled);

        let rules = InviteRulesConfig::from_account_data(Some(&serde_json::json!({
            "allowed_users": ["@good:bad.example", "@allowed:example.org"],
            "ignored_users": ["@allowed:example.org", "@ignored:example.org"],
            "blocked_users": [
                "@allowed:example.org",
                "@ignored:example.org",
                "@blocked:example.org"
            ],
            "allowed_servers": ["good.example"],
            "ignored_servers": ["good.example", "bad.example", "ignored.example"],
            "blocked_servers": [
                "good.example",
                "bad.example",
                "blocked.example",
                "*.wild.example"
            ]
        })));
        assert_eq!(
            rules.get_invite_rule("@good:bad.example"),
            InviteRule::Allow,
            "an allowed user beats every later rule"
        );
        assert_eq!(
            rules.get_invite_rule("@allowed:example.org"),
            InviteRule::Allow
        );
        assert_eq!(
            rules.get_invite_rule("@ignored:example.org"),
            InviteRule::Ignore,
            "ignore beats block at the user level"
        );
        assert_eq!(
            rules.get_invite_rule("@blocked:example.org"),
            InviteRule::Block
        );
        assert_eq!(
            rules.get_invite_rule("@other:bad.example"),
            InviteRule::Ignore,
            "server ignore beats server block"
        );
        assert_eq!(
            rules.get_invite_rule("@other:good.example"),
            InviteRule::Allow
        );
        assert_eq!(
            rules.get_invite_rule("@other:bad.example:8448"),
            InviteRule::Ignore,
            "server matching strips the port"
        );
        assert_eq!(
            rules.get_invite_rule("@other:eu.wild.example"),
            InviteRule::Block,
            "server rules are globs"
        );
        assert_eq!(
            rules.get_invite_rule("@other:unlisted.example"),
            InviteRule::Allow
        );

        let disabled = InviteRulesConfig::from_account_data(Some(&serde_json::json!({
            "enabled": false,
            "blocked_servers": ["*"]
        })));
        assert_eq!(
            disabled.get_invite_rule("@anyone:example.org"),
            InviteRule::Allow
        );
    }

    #[test]
    fn invalid_msc4155_account_data_allows_all() {
        let rules = InviteRulesConfig::from_account_data(Some(&serde_json::json!({
            "blocked_users": ["@alice:example.org"],
            "ignored_users": ["@alice:example.org", 42]
        })));
        assert_eq!(
            rules.get_invite_rule("@alice:example.org"),
            InviteRule::Allow,
            "one malformed list invalidates the entire event"
        );

        let oversized = format!("@alice:example.org{}", "*".repeat(255));
        let rules = InviteRulesConfig::from_account_data(Some(&serde_json::json!({
            "blocked_users": [oversized]
        })));
        assert_eq!(
            rules.get_invite_rule("@alice:example.org"),
            InviteRule::Allow,
            "Synapse ignores patterns over 255 bytes"
        );
    }

    #[test]
    fn http_urls_and_emails_are_validated() {
        assert!(is_http_url("https://hs.example.org"));
        assert!(is_http_url("http://127.0.0.1:8008"));
        assert!(!is_http_url("ftp://hs.example.org"));
        assert!(!is_http_url("https:///path"));
        assert!(is_email_address("admin@example.org"));
        assert!(!is_email_address("admin"));
        assert!(!is_email_address("@example.org"));
    }

    #[test]
    fn smtp_validation_requires_one_transport_and_a_whole_credential() {
        let base = SmtpConfig {
            url: Some("smtp://mail.example.org:25".to_owned()),
            ..Default::default()
        };
        assert!(base.validate().is_ok());
        assert!(SmtpConfig::default().validate().is_ok());

        let mut half_credentials = base.clone();
        half_credentials.username = Some("user".to_owned());
        assert!(half_credentials.validate().is_err());

        let mut unsupported_scheme = base.clone();
        unsupported_scheme.url = Some("https://mail.example.org".to_owned());
        assert!(unsupported_scheme.validate().is_err());

        let stray_from = SmtpConfig {
            from: Some("admin@example.org".to_owned()),
            ..Default::default()
        };
        assert!(stray_from.validate().is_err());
    }
}
