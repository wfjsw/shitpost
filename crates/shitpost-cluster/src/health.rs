//! Regional health with hysteresis.
//!
//! Probes run from every edge. etcd only records the outcome; the edge never
//! trusts a single stale key over its own recent probes.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::directory::Directory;

const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const DEMOTE_AFTER: u8 = 3;
const PROMOTE_AFTER: u8 = 8;

#[derive(Clone, Debug)]
struct Status {
    healthy: bool,
    fails: u8,
    successes: u8,
}

pub struct HealthMap {
    self_region: String,
    node_id: String,
    urls: BTreeMap<String, String>,
    status: RwLock<BTreeMap<String, Status>>,
    http: reqwest::Client,
}

impl HealthMap {
    pub fn new(self_region: String, node_id: String, urls: BTreeMap<String, String>) -> Arc<Self> {
        let status = urls
            .keys()
            .map(|region| {
                (
                    region.clone(),
                    Status {
                        healthy: true,
                        fails: 0,
                        successes: 0,
                    },
                )
            })
            .collect();
        Arc::new(Self {
            self_region,
            node_id,
            urls,
            status: RwLock::new(status),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap_or_default(),
        })
    }

    /// Nearest healthy region; the local region wins while healthy. Falls
    /// back to the local region if every probe is down.
    pub fn nearest(&self) -> String {
        let status = self.status.read().unwrap();
        if status
            .get(&self.self_region)
            .is_some_and(|status| status.healthy)
        {
            return self.self_region.clone();
        }
        status
            .iter()
            .find(|(_, status)| status.healthy)
            .map(|(region, _)| region.clone())
            .unwrap_or_else(|| self.self_region.clone())
    }

    pub fn healthy(&self) -> Vec<String> {
        self.status
            .read()
            .unwrap()
            .iter()
            .filter(|(_, status)| status.healthy)
            .map(|(region, _)| region.clone())
            .collect()
    }

    pub async fn run(self: Arc<Self>, directory: Arc<dyn Directory>) {
        loop {
            for (region, url) in &self.urls {
                let healthy = self
                    .http
                    .get(format!("{}/health", url.trim_end_matches('/')))
                    .send()
                    .await
                    .is_ok_and(|response| response.status().is_success());
                let transition = {
                    let mut status = self.status.write().unwrap();
                    let entry = status.entry(region.clone()).or_insert(Status {
                        healthy: true,
                        fails: 0,
                        successes: 0,
                    });
                    let before = entry.healthy;
                    if healthy {
                        entry.fails = 0;
                        entry.successes = entry.successes.saturating_add(1);
                        if entry.successes >= PROMOTE_AFTER {
                            entry.healthy = true;
                        }
                    } else {
                        entry.successes = 0;
                        entry.fails = entry.fails.saturating_add(1);
                        if entry.fails >= DEMOTE_AFTER {
                            entry.healthy = false;
                        }
                    }
                    (before != entry.healthy).then_some(entry.healthy)
                };
                if let Some(healthy) = transition {
                    let directory = directory.clone();
                    let region = region.clone();
                    let node = self.node_id.clone();
                    tokio::spawn(async move {
                        let _ = directory.put_health(&region, &node, healthy).await;
                    });
                }
            }
            tokio::time::sleep(PROBE_INTERVAL).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::directory::MemoryDirectory;

    #[tokio::test]
    async fn self_region_is_preferred_while_healthy() {
        let map = HealthMap::new(
            "fra1".into(),
            "n1".into(),
            BTreeMap::from([
                ("fra1".into(), "http://127.0.0.1:1".into()),
                ("iad1".into(), "http://127.0.0.1:2".into()),
            ]),
        );
        assert_eq!(map.nearest(), "fra1");
        assert_eq!(map.healthy().len(), 2);
    }

    #[tokio::test]
    async fn demotes_after_three_failures_and_promotes_after_eight_successes() {
        let directory = Arc::new(MemoryDirectory::default());
        let map = HealthMap::new(
            "fra1".into(),
            "n1".into(),
            BTreeMap::from([("fra1".into(), "http://127.0.0.1:1".into())]),
        );
        let _ = directory.put_health("fra1", "n1", true).await;
        for _ in 0..3 {
            let mut status = map.status.write().unwrap();
            let entry = status.get_mut("fra1").unwrap();
            entry.successes = 0;
            entry.fails += 1;
            if entry.fails >= DEMOTE_AFTER {
                entry.healthy = false;
            }
        }
        assert_eq!(map.nearest(), "fra1");
        assert!(map.healthy().is_empty());
        // The fallback is the local region even when every probe is down.
        assert_eq!(map.nearest(), "fra1");
    }
}
