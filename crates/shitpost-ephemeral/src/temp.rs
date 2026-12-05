//! The Redis handle.
//!
//! One `Temp` per process, held in `Ctx`. It holds a connection manager rather
//! than a connection, so a handler never has to think about reconnection —
//! which is the point, since a handler is not allowed to hold anything else.

use std::fmt;
use std::time::Duration;

use redis::AsyncCommands;
use redis::aio::ConnectionManager;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// The error type from [`Temp`].
///
/// [`Error::Unavailable`] is the interesting variant: Redis is optional in the
/// configuration, and a process that has no Redis has nowhere to put typing or
/// rate-limit state. Callers decide what that means at the HTTP edge rather
/// than being told here.
#[derive(Debug)]
pub enum Error {
    /// The store is not configured, and this operation needs it.
    Unavailable(&'static str),
    /// The store rejected the request or returned something unparseable.
    Store(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(what) => write!(f, "{what} is not available"),
            Self::Store(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

impl From<redis::RedisError> for Error {
    fn from(error: redis::RedisError) -> Self {
        Self::Store(error.to_string())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The temporary-state store.
pub struct Temp {
    redis: Option<ConnectionManager>,
}

impl Temp {
    /// Connect to the temporary-state store.
    ///
    /// `url` of `None` produces a handle whose operations all fail with
    /// [`Error::Unavailable`]; it does not silently keep state in memory, which
    /// would be the very bug this module exists to prevent.
    pub async fn connect(url: Option<&str>) -> Result<Self> {
        let Some(url) = url else {
            return Ok(Self { redis: None });
        };
        let client = redis::Client::open(url)
            .map_err(|error| Error::Store(format!("redis url: {error}")))?;
        let redis = ConnectionManager::new(client)
            .await
            .map_err(|error| Error::Store(format!("cannot connect to redis: {error}")))?;
        Ok(Self { redis: Some(redis) })
    }

    /// Whether the handle can reach Redis.
    pub fn is_available(&self) -> bool {
        self.redis.is_some()
    }

    /// Read one JSON session value.
    pub async fn session_get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let mut redis = self.redis("session")?.clone();
        let raw: Option<String> = redis.get(key).await?;
        raw.map(|raw| {
            serde_json::from_str(&raw)
                .map_err(|error| Error::Store(format!("session JSON: {error}")))
        })
        .transpose()
    }

    /// Write one JSON session value with an absolute TTL from now.
    pub async fn session_set<T: Serialize>(
        &self,
        key: &str,
        value: &T,
        ttl: Duration,
    ) -> Result<()> {
        let mut redis = self.redis("session")?.clone();
        let raw = serde_json::to_string(value)
            .map_err(|error| Error::Store(format!("session JSON: {error}")))?;
        let millis = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        let _: () = redis.set_ex(key, raw, millis as u64 / 1000 + 1).await?;
        Ok(())
    }

    pub async fn session_delete(&self, key: &str) -> Result<()> {
        let mut redis = self.redis("session")?.clone();
        let _: () = redis.del(key).await?;
        Ok(())
    }

    /// Atomically read and delete one JSON session value.
    pub async fn session_take<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let mut redis = self.redis("session")?.clone();
        let raw: Option<String> = redis.get_del(key).await?;
        raw.map(|raw| {
            serde_json::from_str(&raw)
                .map_err(|error| Error::Store(format!("session JSON: {error}")))
        })
        .transpose()
    }

    /// The connection, or [`Error::Unavailable`] naming the feature that needs
    /// one. Callers pass the feature name so the failure is actionable.
    pub(super) fn redis(&self, feature: &'static str) -> Result<&ConnectionManager> {
        self.redis.as_ref().ok_or(Error::Unavailable(feature))
    }
}
