//! Cluster directory, signing, health and token routing.
//!
//! Contract: `docs/design/clustering.md`. Everything here is stateless; the
//! process holds handles only.

pub mod directory;
pub mod health;
pub mod signer;
pub mod token;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use shitpost_core::cluster::ClusterConfig;

pub use directory::{Directory, MemoryDirectory, Placement, PlacementKind, PlacementState};
pub use health::HealthMap;
pub use signer::{FederationSigner, key_document};

/// etcd transport settings (subset of [`ClusterConfig`]).
pub struct EtcdConfig {
    pub endpoints: Vec<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub peer_ca: Option<PathBuf>,
    pub node_cert: Option<PathBuf>,
    pub node_key: Option<PathBuf>,
}

/// Placement facade used by handlers and the edge.
pub struct Cluster {
    config: ClusterConfig,
    directory: Arc<dyn Directory>,
}

impl Cluster {
    pub async fn connect(config: ClusterConfig) -> Result<Arc<Self>> {
        let etcd = EtcdConfig {
            endpoints: config.etcd_endpoints.clone(),
            user: config.etcd_user.clone(),
            password: config.etcd_password.clone(),
            peer_ca: config.peer_ca.clone(),
            node_cert: config.node_cert.clone(),
            node_key: config.node_key.clone(),
        };
        let directory = directory::EtcdDirectory::connect(&etcd).await?;
        Ok(Self::from_directory(config, directory))
    }

    /// Build over an injected directory (tests, and alternate backends).
    pub fn from_directory(config: ClusterConfig, directory: Arc<dyn Directory>) -> Arc<Self> {
        Arc::new(Self { config, directory })
    }

    pub fn directory(&self) -> &Arc<dyn Directory> {
        &self.directory
    }

    pub fn config(&self) -> &ClusterConfig {
        &self.config
    }

    pub fn self_region(&self) -> &str {
        self.config.region().unwrap_or_default()
    }

    pub fn region_urls(&self) -> &BTreeMap<String, String> {
        &self.config.region_urls
    }

    pub fn self_url(&self) -> &str {
        self.config.self_url().unwrap_or_default()
    }

    pub fn client_base_url(&self, region: &str) -> String {
        self.config.client_base_url(region)
    }

    pub fn federation_host(&self, region: &str) -> String {
        self.config.federation_host(region)
    }

    /// Healthy regions in preference order; config order if etcd has no
    /// heartbeat yet.
    pub async fn healthy_regions(&self) -> Vec<String> {
        let mut healthy = self.directory.healthy_regions().await.unwrap_or_default();
        if healthy.is_empty() {
            healthy.extend(self.config.region_urls.keys().cloned());
        }
        healthy
    }

    /// Rendezvous over the healthy set. Stable for a seed, changes when the
    /// set changes.
    pub fn choose_region(&self, healthy: &[String], seed: &str) -> String {
        healthy
            .iter()
            .max_by_key(|region| {
                let mut digest = Sha256::new();
                digest.update(seed.as_bytes());
                digest.update(b"\0");
                digest.update(region.as_bytes());
                digest.finalize()
            })
            .cloned()
            .unwrap_or_else(|| self.self_region().to_owned())
    }

    pub async fn user_home(&self, user_id: &str) -> Result<Option<Placement>> {
        self.directory.get_user(user_id).await
    }

    /// Bind a newly registered user to this region.
    pub async fn place_user(&self, user_id: &str) -> Result<Placement> {
        self.directory
            .create_user(user_id, self.self_region())
            .await
    }

    /// Record a placement for a room created by this process. The local
    /// region already owns the write, so it is the placement.
    pub async fn place_room_created(&self, room_id: &str) -> Result<Placement> {
        self.directory
            .create_room(room_id, self.self_region())
            .await
    }

    pub async fn update_room(
        &self,
        room_id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement> {
        self.directory
            .update_placement(PlacementKind::Room, room_id, expected_fence, region, state)
            .await
    }

    pub async fn update_user(
        &self,
        user_id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement> {
        self.directory
            .update_placement(PlacementKind::User, user_id, expected_fence, region, state)
            .await
    }

    /// Existing placement, or the deterministic fallback for a room first
    /// seen from an invite/join.
    pub async fn ensure_room(&self, room_id: &str) -> Result<Placement> {
        if let Some(placement) = self.directory.get_room(room_id).await? {
            return Ok(placement);
        }
        let healthy = self.healthy_regions().await;
        let region = self.choose_region(&healthy, room_id);
        self.directory.create_room(room_id, &region).await
    }

    pub fn token_prefix(&self, kind: token::TokenKind, body: &str) -> String {
        token::mint(kind, self.self_region(), body)
    }

    pub fn token_prefix_for(&self, region: &str, kind: token::TokenKind, body: &str) -> String {
        token::mint(kind, region, body)
    }

    pub async fn token_region(&self, token: &str) -> Option<String> {
        token::parse(token).map(|(_, region, _)| region.to_owned())
    }

    pub fn region_for_token(&self, token: &str) -> Option<String> {
        token::parse(token).map(|(_, region, _)| region.to_owned())
    }
}

/// Wait for the first healthy placement directory at startup.
pub async fn connect_optional(config: &ClusterConfig) -> Result<Option<Arc<Cluster>>> {
    if !config.is_enabled() {
        return Ok(None);
    }
    Cluster::connect(config.clone())
        .await
        .context("connect cluster directory")
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ClusterConfig {
        ClusterConfig {
            region: Some("fra1".into()),
            node_id: Some("n1".into()),
            etcd_endpoints: vec!["http://127.0.0.1:1".into()],
            region_urls: BTreeMap::from([
                ("fra1".into(), "http://127.0.0.1:1".into()),
                ("iad1".into(), "http://127.0.0.1:2".into()),
            ]),
            ..Default::default()
        }
    }

    #[test]
    fn rendezvous_is_stable_and_in_set() {
        let cluster = Cluster {
            config: config(),
            directory: Arc::new(MemoryDirectory::default()),
        };
        let healthy = vec!["fra1".to_owned(), "iad1".to_owned()];
        let first = cluster.choose_region(&healthy, "!room");
        assert_eq!(first, cluster.choose_region(&healthy, "!room"));
        assert!(healthy.contains(&first));
        assert_eq!(cluster.choose_region(&[], "!room"), "fra1");
    }

    #[tokio::test]
    async fn room_placement_falls_back_to_hash_when_missing() {
        let cluster = Cluster {
            config: config(),
            directory: Arc::new(MemoryDirectory::default()),
        };
        let placement = cluster.ensure_room("!room:x").await.unwrap();
        assert!(["fra1", "iad1"].contains(&placement.region.as_str()));
        assert_eq!(
            placement.region,
            cluster.ensure_room("!room:x").await.unwrap().region
        );
    }
}
