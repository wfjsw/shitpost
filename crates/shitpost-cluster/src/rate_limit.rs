//! Origin-sharded federation rate limits in the shared ephemeral store.
//!
//! Every edge must charge the same origin against the same budget, or an
//! origin multiplies its allowance by choosing edges. The store is the
//! directory's TTL key space (the cluster-wide ephemeral primitive): one
//! counter per origin, a fixed one-minute window, and a lease no longer than
//! the remaining window. Local tracking only drives pruning; the counters are
//! never authoritative in the process.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::directory::Directory;

const KEY_PREFIX: &str = "rate-limit:origin:";
/// Kept keys let `prune` expire locally even though the store expires alone.
const MAX_TRACKED: usize = 4096;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Window {
    starts_at: i64,
    count: u32,
}

/// The verdict for one origin's request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub allowed: bool,
    /// Requests left in the current window after this check.
    pub remaining: u32,
    /// How long until the window resets, when the request was refused.
    pub retry_after: Option<Duration>,
}

/// Per-origin fixed-window limiter shared through the directory.
pub struct OriginRateLimit {
    directory: Arc<dyn Directory>,
    limit: u32,
    window: Duration,
    /// Origin → window end in Unix ms. Capped; only used for pruning.
    tracked: Mutex<BTreeMap<String, i64>>,
}

impl OriginRateLimit {
    /// `limit` requests per `window`; a limit of zero disables limiting.
    pub fn new(directory: Arc<dyn Directory>, limit: u32, window: Duration) -> Arc<Self> {
        Arc::new(Self {
            directory,
            limit,
            window: window.max(Duration::from_millis(1)),
            tracked: Mutex::new(BTreeMap::new()),
        })
    }

    /// Limits use the production one-minute window.
    pub fn per_minute(directory: Arc<dyn Directory>, limit: u32) -> Arc<Self> {
        Self::new(directory, limit, Duration::from_secs(60))
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Charge one request to `origin`.
    pub async fn check(&self, origin: &str) -> Result<Verdict> {
        self.check_n(origin, 1).await
    }

    /// Charge `n` requests at once, refusing the whole charge if it does not
    /// fit. Used for batched federation transactions.
    pub async fn check_n(&self, origin: &str, n: u32) -> Result<Verdict> {
        if self.limit == 0 {
            return Ok(Verdict {
                allowed: true,
                remaining: 0,
                retry_after: None,
            });
        }
        if n > self.limit {
            bail!("charge {n} exceeds the per-window limit {}", self.limit);
        }

        let key = format!("{KEY_PREFIX}{origin}");
        let now = now_ms();
        let window_ms = self.window.as_millis() as i64;
        // The directory has no atomic increment, so CAS the whole window.
        // Contention retries; a burst cannot pass on one stale count. After
        // repeated collisions, refuse with a short retry rather than letting
        // uncharged requests through.
        for attempt in 0..32 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_micros(200 * attempt as u64)).await;
            }
            let stored = self.directory.get_remote_key(&key).await?;
            let mut expected = stored.clone();
            let mut window = match stored {
                Some(value) => serde_json::from_value::<Window>(value).unwrap_or_else(|_| {
                    expected = None;
                    Window {
                        starts_at: now,
                        count: 0,
                    }
                }),
                None => Window {
                    starts_at: now,
                    count: 0,
                },
            };
            if window.starts_at + window_ms <= now {
                expected = None;
                window = Window {
                    starts_at: now,
                    count: 0,
                };
            }

            let ends_at = window.starts_at + window_ms;
            if window.count + n > self.limit {
                self.track(origin, ends_at, now);
                return Ok(Verdict {
                    allowed: false,
                    remaining: self.limit.saturating_sub(window.count),
                    retry_after: Some(Duration::from_millis((ends_at - now).max(0) as u64)),
                });
            }
            window.count += n;
            let remaining = Duration::from_millis((ends_at - now).max(1) as u64);
            if self
                .directory
                .cas_remote_key(&key, expected.as_ref(), json!(window), remaining)
                .await?
            {
                self.track(origin, ends_at, now);
                return Ok(Verdict {
                    allowed: true,
                    remaining: self.limit.saturating_sub(window.count),
                    retry_after: None,
                });
            }
        }
        // A persistently contended window should not turn into a 500 or a
        // free request.
        Ok(Verdict {
            allowed: false,
            remaining: 0,
            retry_after: Some(Duration::from_millis(50)),
        })
    }

    /// Forget expired local bookkeeping. The store's own TTL is authoritative.
    pub fn prune(&self) {
        let now = now_ms();
        self.tracked
            .lock()
            .unwrap()
            .retain(|_, ends_at| *ends_at > now);
    }

    /// Number of origins currently tracked locally (not the store size).
    pub fn tracked(&self) -> usize {
        self.prune();
        self.tracked.lock().unwrap().len()
    }

    fn track(&self, origin: &str, ends_at: i64, now: i64) {
        let mut tracked = self.tracked.lock().unwrap();
        tracked.retain(|_, ends_at| *ends_at > now);
        if tracked.len() >= MAX_TRACKED {
            tracked.clear();
        }
        tracked.insert(origin.to_owned(), ends_at);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::directory::MemoryDirectory;

    fn limiter(
        directory: &Arc<MemoryDirectory>,
        limit: u32,
        window_ms: u64,
    ) -> Arc<OriginRateLimit> {
        OriginRateLimit::new(directory.clone(), limit, Duration::from_millis(window_ms))
    }

    #[tokio::test]
    async fn a_budget_is_shared_across_edges() {
        let directory = Arc::new(MemoryDirectory::default());
        let edge_a = limiter(&directory, 3, 60_000);
        let edge_b = limiter(&directory, 3, 60_000);

        assert!(edge_a.check("remote.example").await.unwrap().allowed);
        assert!(edge_a.check("remote.example").await.unwrap().allowed);
        assert_eq!(edge_b.check("remote.example").await.unwrap().remaining, 0);
        let refused = edge_b.check("remote.example").await.unwrap();
        assert!(!refused.allowed);
        assert!(refused.retry_after.unwrap() > Duration::ZERO);
    }

    #[tokio::test]
    async fn origins_do_not_spend_each_others_budget() {
        let directory = Arc::new(MemoryDirectory::default());
        let limit = limiter(&directory, 1, 60_000);

        assert!(limit.check("a.example").await.unwrap().allowed);
        assert!(!limit.check("a.example").await.unwrap().allowed);
        assert!(limit.check("b.example").await.unwrap().allowed);
    }

    #[tokio::test]
    async fn the_window_expires_and_bookkeeping_is_pruned() {
        let directory = Arc::new(MemoryDirectory::default());
        let limit = limiter(&directory, 2, 40);

        assert!(limit.check("a.example").await.unwrap().allowed);
        assert!(limit.check("a.example").await.unwrap().allowed);
        assert!(!limit.check("a.example").await.unwrap().allowed);
        assert_eq!(limit.tracked(), 1);

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(limit.check("a.example").await.unwrap().allowed);
        limit.prune();
        tokio::time::sleep(Duration::from_millis(60)).await;
        limit.prune();
        assert_eq!(limit.tracked(), 0);
    }

    #[tokio::test]
    async fn a_batch_must_fit_whole() {
        let directory = Arc::new(MemoryDirectory::default());
        let limit = limiter(&directory, 4, 60_000);

        assert_eq!(limit.check_n("a.example", 3).await.unwrap().remaining, 1);
        assert!(!limit.check_n("a.example", 2).await.unwrap().allowed);
        assert!(limit.check_n("a.example", 1).await.unwrap().allowed);
        assert!(limit.check_n("a.example", 5).await.is_err());
    }

    #[tokio::test]
    async fn a_burst_cannot_spend_one_stale_count() {
        let directory = Arc::new(MemoryDirectory::default());
        let limit = limiter(&directory, 3, 60_000);
        let mut tasks = Vec::new();
        for _ in 0..24 {
            let limit = limit.clone();
            tasks.push(tokio::spawn(async move {
                limit.check("a.example").await.unwrap().allowed
            }));
        }
        let mut allowed = 0;
        for task in tasks {
            allowed += u32::from(task.await.unwrap());
        }
        assert_eq!(allowed, 3);
    }

    #[tokio::test]
    async fn a_zero_limit_disables_the_budget() {
        let directory = Arc::new(MemoryDirectory::default());
        let limit = limiter(&directory, 0, 60_000);
        for _ in 0..10 {
            assert!(limit.check("a.example").await.unwrap().allowed);
        }
    }
}
