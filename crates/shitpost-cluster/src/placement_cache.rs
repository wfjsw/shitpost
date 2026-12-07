//! Bounded, short-lived placement cache with stale-on-error fallback.
//!
//! The directory is authoritative; an edge may cache a row for a few seconds
//! (see `docs/design/clustering.md`, "Placement, fencing and the directory").
//! When the directory loses quorum the cached row is served past its fresh
//! window for a bounded stale period instead of failing the request, and an
//! unknown answer is cached too so a burst of misses does not turn into a
//! burst of directory reads. Callers still fence-check the row they get back.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;

use crate::directory::{Directory, Placement};

const DEFAULT_FRESH: Duration = Duration::from_secs(5);
const DEFAULT_STALE: Duration = Duration::from_secs(60);
const DEFAULT_CAPACITY: usize = 4096;

/// The three directory reads an edge needs to route a request.
#[async_trait]
pub trait PlacementSource: Send + Sync {
    async fn user(&self, user_id: &str) -> Result<Option<Placement>>;
    async fn room(&self, room_id: &str) -> Result<Option<Placement>>;
    async fn alias(&self, alias: &str) -> Result<Option<String>>;
}

#[async_trait]
impl<T: Directory + ?Sized> PlacementSource for T {
    async fn user(&self, user_id: &str) -> Result<Option<Placement>> {
        self.get_user(user_id).await
    }

    async fn room(&self, room_id: &str) -> Result<Option<Placement>> {
        self.get_room(room_id).await
    }

    async fn alias(&self, alias: &str) -> Result<Option<String>> {
        self.get_alias(alias).await
    }
}

#[async_trait]
impl PlacementSource for Arc<dyn Directory> {
    async fn user(&self, user_id: &str) -> Result<Option<Placement>> {
        self.as_ref().get_user(user_id).await
    }

    async fn room(&self, room_id: &str) -> Result<Option<Placement>> {
        self.as_ref().get_room(room_id).await
    }

    async fn alias(&self, alias: &str) -> Result<Option<String>> {
        self.as_ref().get_alias(alias).await
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    User(String),
    Room(String),
    Alias(String),
}

#[derive(Clone, Debug)]
enum Cached {
    Placement(Placement),
    Room(String),
}

struct Entry {
    value: Option<Cached>,
    fresh_until: Instant,
    stale_until: Instant,
    last_used: u64,
}

struct Inner {
    entries: BTreeMap<Key, Entry>,
    capacity: usize,
    clock: u64,
}

impl Inner {
    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.stale_until > now);
    }

    fn touch(&mut self, key: &Key, now: Instant) -> Option<Option<Cached>> {
        self.prune(now);
        self.clock += 1;
        let clock = self.clock;
        let entry = self.entries.get_mut(key)?;
        if entry.fresh_until <= now {
            return None;
        }
        entry.last_used = clock;
        Some(entry.value.clone())
    }

    fn stale(&mut self, key: &Key, now: Instant) -> Option<Option<Cached>> {
        self.prune(now);
        self.clock += 1;
        let clock = self.clock;
        let entry = self.entries.get_mut(key)?;
        entry.last_used = clock;
        Some(entry.value.clone())
    }

    fn insert(&mut self, key: Key, value: Option<Cached>, fresh: Duration, stale: Duration) {
        let now = Instant::now();
        self.prune(now);
        self.clock += 1;
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.capacity
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        let last_used = self.clock;
        self.entries.insert(
            key,
            Entry {
                value,
                fresh_until: now + fresh,
                stale_until: now + fresh + stale,
                last_used,
            },
        );
    }
}

/// Edge-local placement cache. Construct one per process and share it.
pub struct PlacementCache {
    source: Arc<dyn PlacementSource>,
    fresh: Duration,
    stale: Duration,
    inner: Mutex<Inner>,
}

impl PlacementCache {
    /// Cache for `source` with the 5 s fresh / 60 s stale defaults.
    pub fn new(source: Arc<dyn PlacementSource>) -> Arc<Self> {
        Self::with_limits(source, DEFAULT_FRESH, DEFAULT_STALE, DEFAULT_CAPACITY)
    }

    pub fn with_limits(
        source: Arc<dyn PlacementSource>,
        fresh: Duration,
        stale: Duration,
        capacity: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            source,
            fresh,
            stale,
            inner: Mutex::new(Inner {
                entries: BTreeMap::new(),
                capacity: capacity.max(1),
                clock: 0,
            }),
        })
    }

    pub async fn user(&self, user_id: &str) -> Result<Option<Placement>> {
        let key = Key::User(user_id.to_owned());
        let load = async { Ok(self.source.user(user_id).await?.map(Cached::Placement)) };
        Ok(match self.resolve(key, load).await? {
            Some(Cached::Placement(placement)) => Some(placement),
            _ => None,
        })
    }

    pub async fn room(&self, room_id: &str) -> Result<Option<Placement>> {
        let key = Key::Room(room_id.to_owned());
        let load = async { Ok(self.source.room(room_id).await?.map(Cached::Placement)) };
        Ok(match self.resolve(key, load).await? {
            Some(Cached::Placement(placement)) => Some(placement),
            _ => None,
        })
    }

    pub async fn alias(&self, alias: &str) -> Result<Option<String>> {
        let key = Key::Alias(alias.to_owned());
        let load = async { Ok(self.source.alias(alias).await?.map(Cached::Room)) };
        Ok(match self.resolve(key, load).await? {
            Some(Cached::Room(room_id)) => Some(room_id),
            _ => None,
        })
    }

    async fn resolve(
        &self,
        key: Key,
        load: impl Future<Output = Result<Option<Cached>>>,
    ) -> Result<Option<Cached>> {
        let now = Instant::now();
        if let Some(hit) = self.inner.lock().unwrap().touch(&key, now) {
            return Ok(hit);
        }
        match load.await {
            Ok(value) => {
                self.inner
                    .lock()
                    .unwrap()
                    .insert(key, value.clone(), self.fresh, self.stale);
                Ok(value)
            }
            Err(error) => match self.inner.lock().unwrap().stale(&key, Instant::now()) {
                Some(stale) => Ok(stale),
                None => Err(error),
            },
        }
    }

    /// Replace the cached row after a local write.
    pub fn insert_user(&self, user_id: &str, placement: Placement) {
        self.put(
            Key::User(user_id.to_owned()),
            Some(Cached::Placement(placement)),
        );
    }

    pub fn insert_room(&self, room_id: &str, placement: Placement) {
        self.put(
            Key::Room(room_id.to_owned()),
            Some(Cached::Placement(placement)),
        );
    }

    pub fn insert_alias(&self, alias: &str, room_id: &str) {
        self.put(
            Key::Alias(alias.to_owned()),
            Some(Cached::Room(room_id.to_owned())),
        );
    }

    pub fn invalidate_user(&self, user_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .entries
            .remove(&Key::User(user_id.to_owned()));
    }

    pub fn invalidate_room(&self, room_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .entries
            .remove(&Key::Room(room_id.to_owned()));
    }

    pub fn invalidate_alias(&self, alias: &str) {
        self.inner
            .lock()
            .unwrap()
            .entries
            .remove(&Key::Alias(alias.to_owned()));
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().entries.clear();
    }

    /// Drop every entry whose stale window has passed.
    pub fn prune(&self) {
        self.inner.lock().unwrap().prune(Instant::now());
    }

    pub fn len(&self) -> usize {
        self.prune();
        self.inner.lock().unwrap().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn put(&self, key: Key, value: Option<Cached>) {
        self.inner
            .lock()
            .unwrap()
            .insert(key, value, self.fresh, self.stale);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::directory::PlacementState;

    #[derive(Default)]
    struct Source {
        users: Mutex<BTreeMap<String, Placement>>,
        rooms: Mutex<BTreeMap<String, Placement>>,
        aliases: Mutex<BTreeMap<String, String>>,
        loads: AtomicUsize,
        down: AtomicBool,
    }

    impl Source {
        fn placement(region: &str) -> Placement {
            Placement {
                region: region.to_owned(),
                fence: 1,
                state: PlacementState::Settled,
                updated_at: 0,
            }
        }

        fn fail(&self) -> Result<()> {
            if self.down.load(Ordering::Relaxed) {
                anyhow::bail!("directory quorum lost");
            }
            self.loads.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[async_trait]
    impl PlacementSource for Source {
        async fn user(&self, user_id: &str) -> Result<Option<Placement>> {
            self.fail()?;
            Ok(self.users.lock().unwrap().get(user_id).cloned())
        }

        async fn room(&self, room_id: &str) -> Result<Option<Placement>> {
            self.fail()?;
            Ok(self.rooms.lock().unwrap().get(room_id).cloned())
        }

        async fn alias(&self, alias: &str) -> Result<Option<String>> {
            self.fail()?;
            Ok(self.aliases.lock().unwrap().get(alias).cloned())
        }
    }

    fn cache(
        source: &Arc<Source>,
        fresh_ms: u64,
        stale_ms: u64,
        capacity: usize,
    ) -> Arc<PlacementCache> {
        PlacementCache::with_limits(
            source.clone(),
            Duration::from_millis(fresh_ms),
            Duration::from_millis(stale_ms),
            capacity,
        )
    }

    #[tokio::test]
    async fn fresh_rows_are_served_without_a_directory_read() {
        let source = Arc::new(Source::default());
        source
            .users
            .lock()
            .unwrap()
            .insert("@a:example.org".into(), Source::placement("fra1"));
        let cache = cache(&source, 1000, 60_000, 8);

        assert_eq!(
            cache.user("@a:example.org").await.unwrap().unwrap().region,
            "fra1"
        );
        assert_eq!(
            cache.user("@a:example.org").await.unwrap().unwrap().region,
            "fra1"
        );
        assert_eq!(source.loads.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_quorum_loss_serves_the_stale_row() {
        let source = Arc::new(Source::default());
        source
            .rooms
            .lock()
            .unwrap()
            .insert("!room:example.org".into(), Source::placement("iad1"));
        let cache = cache(&source, 5, 60_000, 8);

        assert_eq!(
            cache
                .room("!room:example.org")
                .await
                .unwrap()
                .unwrap()
                .region,
            "iad1"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
        source.down.store(true, Ordering::Relaxed);

        assert_eq!(
            cache
                .room("!room:example.org")
                .await
                .unwrap()
                .unwrap()
                .region,
            "iad1",
            "a stale placement must survive directory loss"
        );
    }

    #[tokio::test]
    async fn an_error_without_a_cached_row_is_returned() {
        let source = Arc::new(Source::default());
        let cache = cache(&source, 5, 1000, 8);
        source.down.store(true, Ordering::Relaxed);
        assert!(cache.user("@a:example.org").await.is_err());
    }

    #[tokio::test]
    async fn aliases_are_cached_and_negative_answers_are_remembered() {
        let source = Arc::new(Source::default());
        source
            .aliases
            .lock()
            .unwrap()
            .insert("#a:example.org".into(), "!room:example.org".into());
        let cache = cache(&source, 1000, 1000, 8);

        assert_eq!(
            cache.alias("#a:example.org").await.unwrap().as_deref(),
            Some("!room:example.org")
        );
        assert_eq!(cache.alias("#missing:example.org").await.unwrap(), None);
        assert_eq!(cache.alias("#missing:example.org").await.unwrap(), None);
        assert_eq!(source.loads.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn writes_refresh_the_cache_and_invalidation_drops_it() {
        let source = Arc::new(Source::default());
        let cache = cache(&source, 1000, 1000, 8);

        cache.insert_user("@a:example.org", Source::placement("fra1"));
        assert_eq!(
            cache.user("@a:example.org").await.unwrap().unwrap().region,
            "fra1"
        );
        assert_eq!(source.loads.load(Ordering::Relaxed), 0);

        cache.invalidate_user("@a:example.org");
        assert!(cache.user("@a:example.org").await.unwrap().is_none());
        assert_eq!(source.loads.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn the_cache_stays_within_its_bound() {
        let source = Arc::new(Source::default());
        let cache = cache(&source, 1000, 1000, 2);
        for index in 0..5 {
            cache.insert_user(&format!("@u{index}:example.org"), Source::placement("fra1"));
        }
        assert!(cache.len() <= 2);
    }

    #[tokio::test]
    async fn stale_entries_expire() {
        let source = Arc::new(Source::default());
        source
            .users
            .lock()
            .unwrap()
            .insert("@a:example.org".into(), Source::placement("fra1"));
        let cache = cache(&source, 5, 20, 8);

        assert!(cache.user("@a:example.org").await.unwrap().is_some());
        tokio::time::sleep(Duration::from_millis(40)).await;
        source.down.store(true, Ordering::Relaxed);
        assert!(cache.user("@a:example.org").await.is_err());
        assert_eq!(cache.len(), 0);
    }
}
