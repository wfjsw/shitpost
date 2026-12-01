//! The cross-process cache.
//!
//! memcached holds the `@cached`-equivalent lookups that Synapse keeps in
//! per-process LRU dicts. Same invariants as Synapse's: never a source of
//! truth, invalidated on write, and a miss costs a recomputation from SQL
//! rather than a loss of information.
//!
//! This module is the only thing allowed to talk to memcached. Synapse's
//! equivalent is `synapse/replication/tcp/external_cache.py`, which uses the
//! same `cache_v1:{cache}:{key}` layout.

use std::time::Duration;

use serde::{Serialize, de::DeserializeOwned};

use crate::memcached::Client;
use crate::temp::{Error, Result};

/// TTL used when a caller does not care.
///
/// Long enough that a hit is cheaper than the query it replaces, short enough
/// that a missed invalidation cannot pin a stale value forever.
const DEFAULT_TTL: Duration = Duration::from_secs(30 * 60);

/// The cache handle. Held in `Ctx`; see [`crate::Temp`] for the matching
/// temporary-state handle.
pub struct Cache {
    client: Option<Client>,
}

impl Cache {
    /// Connect to the cache.
    ///
    /// `url` of `None` produces a handle whose reads all miss and whose writes
    /// are discarded — which is the documented default ("have no cache and
    /// query the database"), not a silent correctness hole.
    pub async fn connect(url: Option<&str>) -> Result<Self> {
        let Some(url) = url else {
            return Ok(Self { client: None });
        };
        let client = Client::connect(url)
            .await
            .map_err(|error| Error::Store(format!("cannot connect to memcached: {error}")))?;
        Ok(Self {
            client: Some(client),
        })
    }

    /// Whether the handle can reach memcached.
    pub fn is_available(&self) -> bool {
        self.client.is_some()
    }

    /// Look up one entry. A miss and an unreachable cache are both `None`, so
    /// callers cannot accidentally treat a cache outage as a data loss.
    pub async fn get<T: DeserializeOwned>(&self, cache: &str, key: &str) -> Option<T> {
        let client = self.client.as_ref()?;
        let bytes = client.get(&namespaced(cache, key)).await.ok()??;
        match serde_json::from_slice(&bytes) {
            Ok(value) => Some(value),
            Err(error) => {
                tracing::warn!(%error, cache, key, "ignoring corrupt cache entry");
                None
            }
        }
    }

    /// Store one entry, overwriting any previous value.
    pub async fn set<T: Serialize>(
        &self,
        cache: &str,
        key: &str,
        value: &T,
        ttl: Option<Duration>,
    ) -> Result<()> {
        let Some(client) = self.client.as_ref() else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(value)
            .map_err(|error| Error::Store(format!("cannot encode cache entry: {error}")))?;
        let ttl = ttl.unwrap_or(DEFAULT_TTL);
        client
            .set(&namespaced(cache, key), bytes.as_slice(), ttl.as_secs())
            .await
            .map_err(|error| Error::Store(format!("cannot write cache entry: {error}")))
    }

    /// Drop one entry. Must be called on every write to the underlying row —
    /// there is no other invalidation path across processes.
    pub async fn delete(&self, cache: &str, key: &str) -> Result<()> {
        let Some(client) = self.client.as_ref() else {
            return Ok(());
        };
        client
            .delete(&namespaced(cache, key))
            .await
            .map_err(|error| Error::Store(format!("cannot delete cache entry: {error}")))
    }
}

/// Prefix a cache name and key the way Synapse's external cache does.
fn namespaced(cache: &str, key: &str) -> String {
    format!("cache_v1:{cache}:{key}")
}

impl Cache {
    /// Take a single-flight lease on `key`. `true` means this caller owns the
    /// recomputation; `false` means another process already holds it (or the
    /// cache is absent, in which case every caller recomputes — the documented
    /// degraded mode, rate-limited by the caller).
    pub async fn lease(&self, cache: &str, key: &str, ttl: Duration) -> bool {
        let Some(client) = self.client.as_ref() else {
            return false;
        };
        client
            .add(&namespaced(cache, key), b"1", ttl.as_secs().max(1))
            .await
            .unwrap_or(false)
    }

    /// Publish `value` and give the lease up.
    pub async fn publish<T: Serialize>(
        &self,
        cache: &str,
        key: &str,
        value: &T,
        ttl: Duration,
    ) -> Result<()> {
        let result = self.set(cache, key, value, Some(ttl)).await;
        let _ = self.delete(cache, &format!("lease:{key}")).await;
        result
    }
}
