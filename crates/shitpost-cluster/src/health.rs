//! Regional health with hysteresis and cross-edge consensus.
//!
//! Probes run from every edge. The directory only records the consensus
//! outcome; the edge never trusts a single stale key over its own recent
//! probes. Opinions are kept per `(region, node)` so one edge going away does
//! not erase a region another edge still reaches: the region is written down
//! only while a majority of fresh observers agree, and an unhealthy observer
//! deletes the region key only when the consensus is unhealthy too.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::directory::Directory;

const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const DEMOTE_AFTER: u8 = 3;
const PROMOTE_AFTER: u8 = 8;
/// An observer's opinion stops counting towards the consensus after this long.
const OPINION_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
struct Status {
    healthy: bool,
    fails: u8,
    successes: u8,
    latency_ms: u64,
    observed: Instant,
}

impl Status {
    fn new(latency_ms: u64) -> Self {
        Self {
            healthy: true,
            fails: 0,
            successes: 0,
            latency_ms,
            observed: Instant::now(),
        }
    }
}

#[derive(Clone, Debug)]
struct Region {
    healthy: bool,
    nodes: BTreeMap<String, Status>,
}

impl Region {
    fn new() -> Self {
        Self {
            healthy: true,
            nodes: BTreeMap::new(),
        }
    }

    /// Ties and an empty observer set count as healthy, so a single edge
    /// losing a region never takes the region away from its peers.
    fn consensus(&self) -> bool {
        let mut up = 0_u32;
        let mut down = 0_u32;
        for status in self.nodes.values() {
            if status.healthy {
                up += 1;
            } else {
                down += 1;
            }
        }
        up >= down
    }
}

pub struct HealthMap {
    self_region: String,
    node_id: String,
    urls: BTreeMap<String, String>,
    regions: RwLock<BTreeMap<String, Region>>,
    http: reqwest::Client,
    #[cfg(test)]
    published: RwLock<Vec<(String, bool)>>,
}

impl HealthMap {
    pub fn new(self_region: String, node_id: String, urls: BTreeMap<String, String>) -> Arc<Self> {
        let regions = urls
            .keys()
            .map(|region| (region.clone(), Region::new()))
            .collect();
        Arc::new(Self {
            self_region,
            node_id,
            urls,
            regions: RwLock::new(regions),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap_or_default(),
            #[cfg(test)]
            published: RwLock::new(Vec::new()),
        })
    }

    /// Lowest-latency healthy region. The local region wins unless another
    /// probe is more than 50% (and 10 ms) faster; ties stay local. Falls back
    /// to the local region if every probe is down.
    pub fn nearest(&self) -> String {
        self.nearest_filtered(None)
    }

    /// Nearest healthy region among `allowed`; the local region wins unless
    /// another allowed probe is more than 50% (and 10 ms) faster.
    pub fn nearest_among(&self, allowed: &[String]) -> String {
        self.nearest_filtered(Some(allowed))
    }

    fn nearest_filtered(&self, allowed: Option<&[String]>) -> String {
        let regions = self.regions.read().unwrap();
        let permitted =
            |name: &str| allowed.is_none_or(|list| list.iter().any(|item| item == name));
        let latency = |region: &Region| {
            region
                .nodes
                .values()
                .filter(|status| status.healthy)
                .map(|status| status.latency_ms)
                .min()
        };
        let best = regions
            .iter()
            .filter(|(name, region)| region.healthy && permitted(name.as_str()))
            .map(|(name, region)| (name, latency(region).unwrap_or(0)))
            .min_by_key(|(region, latency)| (*latency, *region != &self.self_region))
            .map(|(region, latency)| (region.clone(), latency));
        let Some((best_region, best_latency)) = best else {
            return self.self_region.clone();
        };
        let Some(local) = regions
            .get(&self.self_region)
            .filter(|region| region.healthy && permitted(self.self_region.as_str()))
            .map(|region| latency(region).unwrap_or(0))
        else {
            return best_region;
        };
        if local <= best_latency + best_latency / 2 + 10 {
            self.self_region.clone()
        } else {
            best_region
        }
    }

    pub fn healthy(&self) -> Vec<String> {
        self.regions
            .read()
            .unwrap()
            .iter()
            .filter(|(_, region)| region.healthy)
            .map(|(region, _)| region.clone())
            .collect()
    }

    /// Record one observer's probe result and return the region consensus,
    /// but only when it changed. Only the probe loop publishes; tests and a
    /// future gossip input use this directly.
    fn observe(&self, region: &str, node: &str, healthy: bool, latency_ms: u64) -> Option<bool> {
        let now = Instant::now();
        let mut regions = self.regions.write().unwrap();
        for region in regions.values_mut() {
            region
                .nodes
                .retain(|_, status| now.duration_since(status.observed) <= OPINION_TTL);
            region.healthy = region.consensus();
        }
        let entry = regions.entry(region.to_owned()).or_insert_with(Region::new);
        let status = entry
            .nodes
            .entry(node.to_owned())
            .or_insert_with(|| Status::new(latency_ms));
        status.observed = now;
        if healthy {
            status.fails = 0;
            status.successes = status.successes.saturating_add(1);
            status.latency_ms = if status.latency_ms == 0 {
                latency_ms
            } else {
                (status.latency_ms * 7 + latency_ms) / 8
            };
            if status.successes >= PROMOTE_AFTER {
                status.healthy = true;
            }
        } else {
            status.successes = 0;
            status.fails = status.fails.saturating_add(1);
            if status.fails >= DEMOTE_AFTER {
                status.healthy = false;
            }
        }
        let consensus = entry.consensus();
        let before = entry.healthy;
        entry.healthy = consensus;
        (before != consensus).then_some(consensus)
    }

    /// Apply a probe result and update the directory.
    ///
    /// Every success refreshes the region lease inline, with or without a
    /// transition. Failures publish only on the consensus transition, so an
    /// edge that loses a region cannot delete a healthy peer's lease.
    pub async fn record_probe(
        &self,
        directory: Arc<dyn Directory>,
        region: &str,
        node: &str,
        healthy: bool,
        latency_ms: u64,
    ) {
        let _ = self.observe(region, node, healthy, latency_ms);
        let _ = directory.put_health(region, node, healthy).await;
        #[cfg(test)]
        self.published
            .write()
            .unwrap()
            .push((region.to_owned(), healthy));
    }

    pub async fn probe_once(&self, directory: Arc<dyn Directory>) {
        for (region, url) in &self.urls {
            let started = Instant::now();
            let healthy = self
                .http
                .get(format!("{}/health", url.trim_end_matches('/')))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success());
            let sample = started.elapsed().as_millis() as u64;
            self.record_probe(directory.clone(), region, &self.node_id, healthy, sample)
                .await;
        }
    }

    pub async fn run(self: Arc<Self>, directory: Arc<dyn Directory>) {
        loop {
            self.probe_once(directory.clone()).await;
            tokio::time::sleep(PROBE_INTERVAL).await;
        }
    }

    #[cfg(test)]
    fn published(&self) -> Vec<(String, bool)> {
        self.published.read().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::directory::MemoryDirectory;

    fn map(node: &str) -> Arc<HealthMap> {
        HealthMap::new(
            "fra1".into(),
            node.into(),
            BTreeMap::from([("fra1".into(), "http://127.0.0.1:1".into())]),
        )
    }

    async fn fail(map: &HealthMap, directory: &Arc<MemoryDirectory>, node: &str) {
        for _ in 0..DEMOTE_AFTER {
            map.record_probe(directory.clone(), "fra1", node, false, 5)
                .await;
        }
    }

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
    async fn nearest_among_skips_excluded_regions() {
        let map = HealthMap::new(
            "fra1".into(),
            "n1".into(),
            BTreeMap::from([
                ("fra1".into(), "http://127.0.0.1:1".into()),
                ("iad1".into(), "http://127.0.0.1:2".into()),
            ]),
        );
        assert_eq!(map.nearest_among(&["fra1".into(), "iad1".into()]), "fra1");
        assert_eq!(map.nearest_among(&["iad1".into()]), "iad1");
    }

    #[tokio::test]
    async fn every_successful_probe_refreshes_the_lease() {
        let directory = Arc::new(MemoryDirectory::default());
        let map = map("n1");
        for _ in 0..5 {
            map.record_probe(directory.clone(), "fra1", "n1", true, 3)
                .await;
        }
        assert_eq!(
            map.published(),
            vec![("fra1".to_owned(), true); 5],
            "a steady healthy region must keep refreshing, not only on transitions"
        );
        assert_eq!(directory.healthy_regions().await.unwrap(), vec!["fra1"]);
    }

    #[tokio::test]
    async fn one_unhealthy_edge_keeps_the_peers_health() {
        let directory = Arc::new(MemoryDirectory::default());
        let map = map("n1");
        map.record_probe(directory.clone(), "fra1", "n1", true, 3)
            .await;
        map.record_probe(directory.clone(), "fra1", "n2", true, 4)
            .await;
        fail(&map, &directory, "n1").await;
        tokio::task::yield_now().await;

        assert_eq!(map.nearest(), "fra1");
        assert!(
            map.published().iter().any(|(_, healthy)| !healthy),
            "the minority edge records its own fresh opinion"
        );
        assert_eq!(directory.healthy_regions().await.unwrap(), vec!["fra1"]);
    }

    #[tokio::test]
    async fn a_unanimous_outage_demotes_and_deletes() {
        let directory = Arc::new(MemoryDirectory::default());
        let map = map("n1");
        map.record_probe(directory.clone(), "fra1", "n1", true, 3)
            .await;
        fail(&map, &directory, "n1").await;
        tokio::task::yield_now().await;

        assert!(map.healthy().is_empty());
        assert_eq!(map.published().last(), Some(&("fra1".to_owned(), false)));
        assert!(directory.healthy_regions().await.unwrap().is_empty());
        // The fallback is the local region even when every probe is down.
        assert_eq!(map.nearest(), "fra1");
    }

    #[tokio::test]
    async fn promotion_needs_eight_successes() {
        let directory = Arc::new(MemoryDirectory::default());
        let map = map("n1");
        fail(&map, &directory, "n1").await;
        tokio::task::yield_now().await;
        assert!(map.healthy().is_empty());

        for _ in 0..PROMOTE_AFTER - 1 {
            map.record_probe(directory.clone(), "fra1", "n1", true, 3)
                .await;
        }
        assert!(map.healthy().is_empty());
        map.record_probe(directory.clone(), "fra1", "n1", true, 3)
            .await;
        assert_eq!(map.healthy(), vec!["fra1"]);
    }
}
