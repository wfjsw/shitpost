//! Placement directory: etcd in production, an in-memory map in tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::EtcdConfig;

const USER_PREFIX: &str = "/placements/user/";
const ROOM_PREFIX: &str = "/placements/room/";
const TOKEN_PREFIX: &str = "/tokens/";
const HEALTH_PREFIX: &str = "/health/region/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementKind {
    User,
    Room,
}

impl PlacementKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::User => USER_PREFIX,
            Self::Room => ROOM_PREFIX,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementState {
    Settled,
    Moving,
    Copying,
    Draining,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    pub region: String,
    pub fence: i64,
    pub state: PlacementState,
}

impl Placement {
    fn new(region: &str) -> Self {
        Self {
            region: region.to_owned(),
            fence: 1,
            state: PlacementState::Settled,
        }
    }
}

#[async_trait]
pub trait Directory: Send + Sync {
    async fn get_user(&self, user_id: &str) -> Result<Option<Placement>>;
    async fn create_user(&self, user_id: &str, region: &str) -> Result<Placement>;
    async fn get_room(&self, room_id: &str) -> Result<Option<Placement>>;
    async fn create_room(&self, room_id: &str, region: &str) -> Result<Placement>;
    /// Compare-and-set a placement. Returns the current row when `expected`
    /// is stale (no write), otherwise the next fence.
    async fn update_placement(
        &self,
        kind: PlacementKind,
        id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement>;
    async fn set_token_region(&self, token_hash: &str, region: &str) -> Result<()>;
    async fn token_region(&self, token_hash: &str) -> Result<Option<String>>;
    async fn healthy_regions(&self) -> Result<Vec<String>>;
    async fn put_health(&self, region: &str, node: &str, healthy: bool) -> Result<()>;
}

fn key_b64(value: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(value)
}

fn value_b64(value: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(value)
}

fn decode_b64(value: &str) -> Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::STANDARD.decode(value)?)
}

// ---------------------------------------------------------------------------
// etcd JSON gateway
// ---------------------------------------------------------------------------

pub struct EtcdDirectory {
    endpoints: Vec<String>,
    client: reqwest::Client,
    auth: Mutex<Option<String>>,
    user: Option<String>,
    password: Option<String>,
    next: std::sync::atomic::AtomicUsize,
}

impl EtcdDirectory {
    pub async fn connect(config: &EtcdConfig) -> Result<Arc<dyn Directory>> {
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5));
        if let Some(ca) = &config.peer_ca {
            let pem = std::fs::read(ca).with_context(|| format!("read {}", ca.display()))?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        if let (Some(cert), Some(key)) = (&config.node_cert, &config.node_key) {
            let mut pem =
                std::fs::read(cert).with_context(|| format!("read {}", cert.display()))?;
            pem.extend_from_slice(
                &std::fs::read(key).with_context(|| format!("read {}", key.display()))?,
            );
            builder = builder.identity(reqwest::Identity::from_pem(&pem)?);
        }
        let client = builder.build()?;
        let directory = Arc::new(Self {
            endpoints: config.endpoints.clone(),
            client,
            auth: Mutex::new(None),
            user: config.user.clone(),
            password: config.password.clone(),
            next: Default::default(),
        });
        if directory.user.is_some() {
            directory.authenticate().await?;
        }
        Ok(directory)
    }

    fn endpoint(&self) -> &str {
        let index =
            self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.endpoints.len();
        &self.endpoints[index]
    }

    async fn authenticate(&self) -> Result<()> {
        let (Some(user), Some(password)) = (&self.user, &self.password) else {
            return Ok(());
        };
        let body: Value = Box::pin(self.post(
            "/v3/auth/authenticate",
            json!({"name": user, "password": password}),
            false,
        ))
        .await?;
        let token = body["token"]
            .as_str()
            .context("etcd authenticate returned no token")?
            .to_owned();
        *self.auth.lock().unwrap() = Some(token);
        Ok(())
    }

    async fn post(&self, path: &str, body: Value, retry_auth: bool) -> Result<Value> {
        let mut last = None;
        for _ in 0..self.endpoints.len().max(1) {
            let url = format!("{}{}", self.endpoint().trim_end_matches('/'), path);
            let mut request = self.client.post(&url).json(&body);
            if let Some(token) = self.auth.lock().unwrap().clone() {
                request = request.header("Authorization", token);
            }
            match request.send().await {
                Ok(response) if response.status().as_u16() == 401 && retry_auth => {
                    self.authenticate().await?;
                    return Box::pin(self.post(path, body, false)).await;
                }
                Ok(response) if response.status().is_success() => {
                    if response.status().as_u16() == 204 {
                        return Ok(Value::Null);
                    }
                    return Ok(response.json().await?);
                }
                Ok(response) => {
                    let status = response.status();
                    let text = response.text().await.unwrap_or_default();
                    last = Some(anyhow::anyhow!("etcd {status}: {text}"));
                }
                Err(error) => last = Some(error.into()),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no etcd endpoint")))
    }

    async fn range(&self, key: &str, prefix: bool) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut body = json!({"key": key_b64(key)});
        if prefix {
            body["range_end"] = Value::String(key_b64(&prefix_end(key)));
        }
        let response = self.post("/v3/kv/range", body, true).await?;
        let mut out = Vec::new();
        for kv in response["kvs"].as_array().into_iter().flatten() {
            out.push((
                decode_b64(kv["key"].as_str().unwrap_or_default())?,
                decode_b64(kv["value"].as_str().unwrap_or_default())?,
            ));
        }
        Ok(out)
    }

    async fn create(&self, key: &str, value: &[u8]) -> Result<Option<Placement>> {
        let response = self
            .post(
                "/v3/kv/txn",
                json!({
                    "compare": [{
                        "key": key_b64(key),
                        "target": "CREATE",
                        "result": "EQUAL",
                        "create_revision": "0"
                    }],
                    "success": [{"request_put": {
                        "key": key_b64(key),
                        "value": value_b64(value)
                    }}],
                    "failure": [{"request_range": {"key": key_b64(key)}}]
                }),
                true,
            )
            .await?;
        if response["succeeded"].as_bool() == Some(true) {
            return Ok(None);
        }
        let existing = response["responses"]
            .as_array()
            .and_then(|items| items.first())
            .and_then(|item| item["response_range"]["kvs"].as_array())
            .and_then(|items| items.first())
            .and_then(|kv| kv["value"].as_str())
            .map(decode_b64)
            .transpose()?;
        Ok(existing
            .as_deref()
            .and_then(|bytes| serde_json::from_slice(bytes).ok()))
    }

    async fn compare_put(&self, key: &str, old: &[u8], new: &[u8]) -> Result<Option<Vec<u8>>> {
        let response = self
            .post(
                "/v3/kv/txn",
                json!({
                    "compare": [{
                        "key": key_b64(key),
                        "target": "VALUE",
                        "result": "EQUAL",
                        "value": value_b64(old)
                    }],
                    "success": [{"request_put": {
                        "key": key_b64(key),
                        "value": value_b64(new)
                    }}],
                    "failure": [{"request_range": {"key": key_b64(key)}}]
                }),
                true,
            )
            .await?;
        if response["succeeded"].as_bool() == Some(true) {
            return Ok(None);
        }
        response["responses"]
            .as_array()
            .and_then(|items| items.first())
            .and_then(|item| item["response_range"]["kvs"].as_array())
            .and_then(|items| items.first())
            .and_then(|kv| kv["value"].as_str())
            .map(decode_b64)
            .transpose()
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .range(key, false)
            .await?
            .into_iter()
            .next()
            .map(|(_, value)| value))
    }
}

fn prefix_end(prefix: &str) -> String {
    let mut bytes = prefix.as_bytes().to_vec();
    while let Some(last) = bytes.last_mut() {
        if *last < 0xff {
            *last += 1;
            break;
        }
        bytes.pop();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[async_trait]
impl Directory for EtcdDirectory {
    async fn get_user(&self, user_id: &str) -> Result<Option<Placement>> {
        placement(self.get(&format!("{USER_PREFIX}{user_id}")).await?)
    }

    async fn create_user(&self, user_id: &str, region: &str) -> Result<Placement> {
        create_placement(self, &format!("{USER_PREFIX}{user_id}"), region).await
    }

    async fn get_room(&self, room_id: &str) -> Result<Option<Placement>> {
        placement(self.get(&format!("{ROOM_PREFIX}{room_id}")).await?)
    }

    async fn create_room(&self, room_id: &str, region: &str) -> Result<Placement> {
        create_placement(self, &format!("{ROOM_PREFIX}{room_id}"), region).await
    }

    async fn update_placement(
        &self,
        kind: PlacementKind,
        id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement> {
        let key = format!("{}{id}", kind.prefix());
        let Some(old) = self.get(&key).await? else {
            anyhow::bail!("no placement for {id}");
        };
        let current: Placement = serde_json::from_slice(&old).context("placement JSON")?;
        if current.fence != expected_fence {
            return Ok(current);
        }
        let next = Placement {
            region: region.to_owned(),
            fence: current.fence + 1,
            state,
        };
        let value = serde_json::to_vec(&next)?;
        if let Some(stale) = self.compare_put(&key, &old, &value).await? {
            return placement(Some(stale))?.context("stale placement JSON");
        }
        Ok(next)
    }

    async fn set_token_region(&self, token_hash: &str, region: &str) -> Result<()> {
        self.post(
            "/v3/kv/put",
            json!({"key": key_b64(&format!("{TOKEN_PREFIX}{token_hash}")), "value": value_b64(region.as_bytes())}),
            true,
        )
        .await?;
        Ok(())
    }

    async fn token_region(&self, token_hash: &str) -> Result<Option<String>> {
        Ok(self
            .get(&format!("{TOKEN_PREFIX}{token_hash}"))
            .await?
            .and_then(|value| String::from_utf8(value).ok()))
    }

    async fn healthy_regions(&self) -> Result<Vec<String>> {
        let mut regions: Vec<String> = self
            .range(HEALTH_PREFIX, true)
            .await?
            .into_iter()
            .filter_map(|(key, _)| {
                String::from_utf8(key)
                    .ok()?
                    .strip_prefix(HEALTH_PREFIX)
                    .map(str::to_owned)
            })
            .collect();
        regions.sort();
        Ok(regions)
    }

    async fn put_health(&self, region: &str, node: &str, healthy: bool) -> Result<()> {
        let key = format!("{HEALTH_PREFIX}{region}");
        if !healthy {
            self.post("/v3/kv/delete", json!({"key": key_b64(&key)}), true)
                .await?;
            return Ok(());
        }
        let lease: Value = self
            .post("/v3/lease/grant", json!({"TTL": 10}), true)
            .await?;
        self.post(
            "/v3/kv/put",
            json!({
                "key": key_b64(&key),
                "value": value_b64(node.as_bytes()),
                "lease": lease["ID"].as_str().unwrap_or_default()
            }),
            true,
        )
        .await?;
        Ok(())
    }
}

fn placement(bytes: Option<Vec<u8>>) -> Result<Option<Placement>> {
    bytes
        .map(|bytes| serde_json::from_slice(&bytes).context("placement JSON"))
        .transpose()
}

async fn create_placement(directory: &EtcdDirectory, key: &str, region: &str) -> Result<Placement> {
    let placement = Placement::new(region);
    let value = serde_json::to_vec(&placement)?;
    if let Some(existing) = directory.create(key, &value).await? {
        return Ok(existing);
    }
    Ok(placement)
}

// ---------------------------------------------------------------------------
// In-memory directory
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct MemoryDirectory {
    users: Mutex<BTreeMap<String, Placement>>,
    rooms: Mutex<BTreeMap<String, Placement>>,
    tokens: Mutex<BTreeMap<String, String>>,
    health: Mutex<BTreeMap<String, String>>,
}

#[async_trait]
impl Directory for MemoryDirectory {
    async fn get_user(&self, user_id: &str) -> Result<Option<Placement>> {
        Ok(self.users.lock().unwrap().get(user_id).cloned())
    }

    async fn create_user(&self, user_id: &str, region: &str) -> Result<Placement> {
        Ok(self
            .users
            .lock()
            .unwrap()
            .entry(user_id.to_owned())
            .or_insert_with(|| Placement::new(region))
            .clone())
    }

    async fn get_room(&self, room_id: &str) -> Result<Option<Placement>> {
        Ok(self.rooms.lock().unwrap().get(room_id).cloned())
    }

    async fn create_room(&self, room_id: &str, region: &str) -> Result<Placement> {
        Ok(self
            .rooms
            .lock()
            .unwrap()
            .entry(room_id.to_owned())
            .or_insert_with(|| Placement::new(region))
            .clone())
    }

    async fn update_placement(
        &self,
        kind: PlacementKind,
        id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement> {
        let map = match kind {
            PlacementKind::User => &self.users,
            PlacementKind::Room => &self.rooms,
        };
        let mut map = map.lock().unwrap();
        let current = map.get_mut(id).context("no placement")?;
        if current.fence != expected_fence {
            return Ok(current.clone());
        }
        current.region = region.to_owned();
        current.fence += 1;
        current.state = state;
        Ok(current.clone())
    }

    async fn set_token_region(&self, token_hash: &str, region: &str) -> Result<()> {
        self.tokens
            .lock()
            .unwrap()
            .insert(token_hash.to_owned(), region.to_owned());
        Ok(())
    }

    async fn token_region(&self, token_hash: &str) -> Result<Option<String>> {
        Ok(self.tokens.lock().unwrap().get(token_hash).cloned())
    }

    async fn healthy_regions(&self) -> Result<Vec<String>> {
        let mut regions: Vec<String> = self.health.lock().unwrap().keys().cloned().collect();
        regions.sort();
        Ok(regions)
    }

    async fn put_health(&self, region: &str, node: &str, healthy: bool) -> Result<()> {
        let mut health = self.health.lock().unwrap();
        if healthy {
            health.insert(region.to_owned(), node.to_owned());
        } else {
            health.remove(region);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn user_and_room_creates_are_idempotent() {
        let directory = MemoryDirectory::default();
        assert_eq!(
            directory.create_user("@a:x", "fra1").await.unwrap().region,
            "fra1"
        );
        assert_eq!(
            directory.create_user("@a:x", "iad1").await.unwrap().region,
            "fra1"
        );
        assert_eq!(
            directory.create_room("!r:x", "iad1").await.unwrap().region,
            "iad1"
        );
        assert_eq!(directory.get_room("!r:x").await.unwrap().unwrap().fence, 1);
    }
    #[tokio::test]
    async fn placement_update_is_fenced() {
        let directory = MemoryDirectory::default();
        directory.create_room("!r:x", "fra1").await.unwrap();
        let next = directory
            .update_placement(
                PlacementKind::Room,
                "!r:x",
                1,
                "iad1",
                PlacementState::Moving,
            )
            .await
            .unwrap();
        assert_eq!((next.region.as_str(), next.fence), ("iad1", 2));
        let stale = directory
            .update_placement(
                PlacementKind::Room,
                "!r:x",
                1,
                "fra1",
                PlacementState::Settled,
            )
            .await
            .unwrap();
        assert_eq!((stale.region.as_str(), stale.fence), ("iad1", 2));
    }
}
