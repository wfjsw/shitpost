//! Placement directory: etcd in production, an in-memory map in tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::EtcdConfig;

const USER_PREFIX: &str = "/placements/user/";
const ROOM_PREFIX: &str = "/placements/room/";
const TOKEN_PREFIX: &str = "/tokens/";
const PROMOTION_PREFIX: &str = "/promotions/";
const HEALTH_PREFIX: &str = "/health/region/";
const ALIAS_PREFIX: &str = "/aliases/";
const STREAM_PREFIX: &str = "/stream-instances/";
const MEDIA_PREFIX: &str = "/media/";
const REGISTRATION_PREFIX: &str = "/registrations/";
const APPSERVICE_PREFIX: &str = "/appservices/";
const APPSERVICE_TOKEN_PREFIX: &str = "/appservice-tokens/";
const FEDERATION_KEY_PREFIX: &str = "/federation-keys/";
const FEDERATION_COUNTER_PREFIX: &str = "/federation-counters/";
const FEDERATION_KEY_CAP: usize = 1024;
const FEDERATION_COUNTER_CAP: usize = 4096;
const FEDERATION_KEY_PRUNE_EVERY: usize = 32;
const FEDERATION_PRUNE_BATCH: usize = 64;
const LEGACY_CACHE_GRACE_MS: i64 = 60_000;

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
    /// Unix ms of the last placement write; `0` on rows written before the
    /// field existed.
    #[serde(default)]
    pub updated_at: i64,
}

impl Placement {
    fn new(region: &str) -> Self {
        Self {
            region: region.to_owned(),
            fence: 1,
            state: PlacementState::Settled,
            updated_at: now_ms(),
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
    async fn get_alias(&self, alias: &str) -> Result<Option<String>>;
    /// Returns the existing room on conflict.
    async fn create_alias(&self, alias: &str, room_id: &str) -> Result<Option<String>>;
    async fn delete_alias(&self, alias: &str, room_id: &str) -> Result<bool>;

    async fn next_stream_instance(&self, name: &str) -> Result<u64>;
    /// Seed a name with an id already embedded in issued tokens (create-only).
    async fn ensure_stream_instance(&self, name: &str, id: u64) -> Result<u64>;
    async fn list_stream_instances(&self) -> Result<Vec<(u64, String)>>;

    async fn get_media(&self, media_id: &str) -> Result<Option<Placement>>;
    async fn create_media(&self, media_id: &str, region: &str) -> Result<Placement>;
    async fn update_media(
        &self,
        media_id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement>;
    async fn delete_media(&self, media_id: &str, expected_fence: i64) -> Result<bool>;

    async fn put_registration_token(&self, token_hash: &str, value: Value) -> Result<()>;
    /// Create-only seed; returns the row already present on conflict.
    async fn create_registration_token(&self, token_hash: &str, value: Value) -> Result<Value>;
    async fn get_registration_token(&self, token_hash: &str) -> Result<Option<Value>>;
    async fn delete_registration_token(&self, token_hash: &str) -> Result<()>;
    /// Claim one pending use with CAS. `false` means gone/exhausted.
    async fn reserve_registration_token(&self, token_hash: &str) -> Result<bool>;
    /// Move one pending claim to completed.
    async fn complete_registration_token(&self, token_hash: &str) -> Result<bool>;
    async fn release_registration_token(&self, token_hash: &str, count: u64) -> Result<()>;

    async fn put_appservice(&self, as_id: &str, config: Value) -> Result<()>;
    async fn delete_appservice(&self, as_id: &str) -> Result<()>;
    async fn set_appservice_token(&self, token_hash: &str, as_id: &str) -> Result<()>;
    /// Keep only `new_hash` pointing at `as_id`.
    async fn replace_appservice_token(&self, as_id: &str, new_hash: &str) -> Result<()>;
    async fn delete_appservice_token(&self, token_hash: &str) -> Result<()>;
    async fn appservice_for_token(&self, token_hash: &str) -> Result<Option<Value>>;

    async fn delete_placement(
        &self,
        kind: PlacementKind,
        id: &str,
        expected_fence: i64,
    ) -> Result<bool>;
    async fn has_alias_for_room(&self, room_id: &str) -> Result<bool>;
    async fn list_room_placements(&self) -> Result<Vec<(String, Placement)>>;
    async fn list_user_placements(&self) -> Result<Vec<(String, Placement)>>;
    async fn list_media_placements(&self) -> Result<Vec<(String, Placement)>>;
    async fn set_token_region(&self, token_hash: &str, region: &str) -> Result<()>;
    async fn get_token_region(&self, token_hash: &str) -> Result<Option<String>>;
    async fn token_region(&self, token_hash: &str) -> Result<Option<String>>;
    async fn list_token_regions(&self) -> Result<Vec<(String, String)>>;
    async fn get_promotion(&self, source: &str) -> Result<Option<Value>>;
    async fn put_promotion(&self, source: &str, value: Value) -> Result<()>;
    async fn healthy_regions(&self) -> Result<Vec<String>>;
    async fn put_health(&self, region: &str, node: &str, healthy: bool) -> Result<()>;
    async fn put_remote_key(&self, server: &str, value: Value, ttl: Duration) -> Result<()>;
    async fn get_remote_key(&self, server: &str) -> Result<Option<Value>>;
    /// Compare-and-swap a TTL key. `expected=None` means create-only.
    async fn cas_remote_key(
        &self,
        server: &str,
        expected: Option<&Value>,
        value: Value,
        ttl: Duration,
    ) -> Result<bool>;
}

fn registration_valid(value: &Value) -> bool {
    if !value.is_object() {
        return false;
    }
    if value["expiry"]
        .as_i64()
        .is_some_and(|expiry| expiry < now_ms())
    {
        return false;
    }
    value["uses_allowed"].as_u64().is_none_or(|allowed| {
        value["pending"].as_u64().unwrap_or(0) + value["completed"].as_u64().unwrap_or(0) < allowed
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn cache_class(key: &str) -> (&'static str, usize, bool) {
    if key.starts_with("rate-limit:") {
        (FEDERATION_COUNTER_PREFIX, FEDERATION_COUNTER_CAP, true)
    } else {
        (FEDERATION_KEY_PREFIX, FEDERATION_KEY_CAP, false)
    }
}

/// Drop expired entries and keep one slot for `keep` when its class is full.
/// The oldest expiry goes first; `keep` is never evicted.
fn prune_federation_key_map(keys: &mut BTreeMap<String, (Value, i64)>, keep: &str) {
    let now = now_ms();
    let (_, cap, counter) = cache_class(keep);
    keys.retain(|server, (_, expiry)| {
        *expiry > now || server == keep || server.starts_with("rate-limit:") != counter
    });
    while !keys.contains_key(keep) {
        let matching = keys
            .keys()
            .filter(|server| server.starts_with("rate-limit:") == counter)
            .count();
        if matching < cap {
            break;
        }
        let victim = keys
            .iter()
            .filter(|(server, _)| server.starts_with("rate-limit:") == counter)
            .min_by_key(|(_, (_, expiry))| *expiry)
            .map(|(server, _)| server.clone());
        let Some(victim) = victim else {
            break;
        };
        keys.remove(&victim);
    }
}

fn key_b64(value: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(value)
}

/// Cache values carry their own expiry so the count cap can evict the oldest
/// entry without asking etcd for lease metadata. Old raw documents still read
/// as valid until their lease expires.
fn cached_key_value(doc: &Value, expires: i64) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(
        &json!({"v": 2, "expires": expires, "doc": doc}),
    )?)
}

fn cached_key_doc(raw: &[u8]) -> Result<(Value, i64)> {
    let value: Value = serde_json::from_slice(raw)?;
    if value.get("v").and_then(Value::as_u64) == Some(2)
        && let Some(expires) = value.get("expires").and_then(Value::as_i64)
        && value.get("doc").is_some()
    {
        return Ok((value["doc"].clone(), expires));
    }
    Ok((value, now_ms().saturating_add(LEGACY_CACHE_GRACE_MS)))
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
    next: AtomicUsize,
    federation_key_writes: AtomicUsize,
    streams: Mutex<BTreeMap<String, u64>>,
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
            federation_key_writes: Default::default(),
            streams: Mutex::new(BTreeMap::new()),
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
        self.range_limit(key, prefix, 0).await
    }

    async fn range_limit(
        &self,
        key: &str,
        prefix: bool,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut body = json!({"key": key_b64(key)});
        if prefix {
            body["range_end"] = Value::String(key_b64(&prefix_end(key)));
        }
        if limit > 0 {
            body["limit"] = json!(limit);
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

    async fn create_raw(&self, key: &str, value: &[u8]) -> Result<Option<Vec<u8>>> {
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
        response["responses"]
            .as_array()
            .and_then(|items| items.first())
            .and_then(|item| item["response_range"]["kvs"].as_array())
            .and_then(|items| items.first())
            .and_then(|kv| kv["value"].as_str())
            .map(decode_b64)
            .transpose()
    }

    async fn create(&self, key: &str, value: &[u8]) -> Result<Option<Placement>> {
        Ok(self
            .create_raw(key, value)
            .await?
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        self.post(
            "/v3/kv/put",
            json!({"key": key_b64(key), "value": value_b64(value)}),
            true,
        )
        .await?;
        Ok(())
    }

    async fn delete_raw(&self, key: &str, expected: &[u8]) -> Result<bool> {
        let response = self
            .post(
                "/v3/kv/txn",
                json!({
                    "compare": [{
                        "key": key_b64(key),
                        "target": "VALUE",
                        "result": "EQUAL",
                        "value": value_b64(expected)
                    }],
                    "success": [{"request_delete_range": {"key": key_b64(key)}}],
                    "failure": []
                }),
                true,
            )
            .await?;
        Ok(response["succeeded"].as_bool() == Some(true))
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

    async fn prune_federation_cache(&self, prefix: &str, cap: usize, keep: &str) -> Result<()> {
        let keep_key = format!("{prefix}{keep}");
        let mut entries = self
            .range_limit(prefix, true, cap + FEDERATION_PRUNE_BATCH)
            .await?;
        if !entries.iter().any(|(key, _)| key == keep_key.as_bytes())
            && let Some(raw) = self.get(&keep_key).await?
        {
            entries.push((keep_key.clone().into_bytes(), raw));
        }
        let now = now_ms();
        let mut budget = FEDERATION_PRUNE_BATCH;
        let mut alive = Vec::new();
        for (raw_key, raw) in entries {
            let key = String::from_utf8_lossy(&raw_key).into_owned();
            let server = key[prefix.len()..].to_owned();
            let expires = cached_key_doc(&raw)
                .map(|(_, expires)| expires)
                .unwrap_or(now.saturating_add(LEGACY_CACHE_GRACE_MS));
            if expires <= now && server != keep {
                if budget > 0 {
                    let _ = self.delete_raw(&key, &raw).await;
                    budget -= 1;
                }
                continue;
            }
            alive.push((server, expires, key, raw));
        }
        if alive.len() > cap {
            // `keep` sorts last so it survives this pass.
            alive.sort_by_key(|(server, expires, _, _)| (*server == keep, *expires));
            let excess = (alive.len() - cap).min(budget);
            for (_, _, key, raw) in alive.into_iter().take(excess) {
                let _ = self.delete_raw(&key, &raw).await;
            }
        }
        Ok(())
    }

    async fn maybe_prune_federation_keys(&self, keep: &str) {
        // A full prefix scan per write is too expensive on the hot rate-limit
        // path. Prune on the first write of a process, then every Nth write;
        // the soft cap can overshoot between passes.
        let writes = self.federation_key_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if writes == 1 || writes.is_multiple_of(FEDERATION_KEY_PRUNE_EVERY) {
            let (prefix, cap, _) = cache_class(keep);
            if let Err(error) = self.prune_federation_cache(prefix, cap, keep).await {
                tracing::warn!(%error, "federation cache prune");
            }
        }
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
            updated_at: now_ms(),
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
        let mut counts: std::collections::BTreeMap<String, (u32, u32)> =
            std::collections::BTreeMap::new();
        for (key, value) in self.range(HEALTH_PREFIX, true).await? {
            let Ok(key) = String::from_utf8(key) else {
                continue;
            };
            let Some((region, _observer)) = key
                .strip_prefix(HEALTH_PREFIX)
                .and_then(|rest| rest.split_once('/'))
            else {
                continue;
            };
            let entry = counts.entry(region.to_owned()).or_default();
            if value == b"1" {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
        Ok(counts
            .into_iter()
            .filter(|(_, (up, down))| up >= down)
            .map(|(region, _)| region)
            .collect())
    }

    async fn put_health(&self, region: &str, node: &str, healthy: bool) -> Result<()> {
        let key = format!("{HEALTH_PREFIX}{region}/{node}");
        let lease: Value = self
            .post("/v3/lease/grant", json!({"TTL": 10}), true)
            .await?;
        self.post(
            "/v3/kv/put",
            json!({
                "key": key_b64(&key),
                "value": value_b64(if healthy { b"1" } else { b"0" }),
                "lease": lease["ID"].as_str().unwrap_or_default()
            }),
            true,
        )
        .await?;
        Ok(())
    }

    async fn get_token_region(&self, token_hash: &str) -> Result<Option<String>> {
        Ok(self
            .get(&format!("{TOKEN_PREFIX}{token_hash}"))
            .await?
            .and_then(|value| String::from_utf8(value).ok()))
    }

    async fn list_token_regions(&self) -> Result<Vec<(String, String)>> {
        let mut rows = Vec::new();
        for (key, value) in self.range(TOKEN_PREFIX, true).await? {
            let Ok(key) = String::from_utf8(key) else {
                continue;
            };
            let Some(token_hash) = key.strip_prefix(TOKEN_PREFIX) else {
                continue;
            };
            let Ok(region) = String::from_utf8(value) else {
                continue;
            };
            rows.push((token_hash.to_owned(), region));
        }
        Ok(rows)
    }

    async fn get_promotion(&self, source: &str) -> Result<Option<Value>> {
        Ok(self
            .get(&format!("{PROMOTION_PREFIX}{source}"))
            .await?
            .map(|value| serde_json::from_slice(&value))
            .transpose()?)
    }

    async fn put_promotion(&self, source: &str, value: Value) -> Result<()> {
        self.put(
            &format!("{PROMOTION_PREFIX}{source}"),
            &serde_json::to_vec(&value)?,
        )
        .await
    }

    async fn put_remote_key(&self, server: &str, value: Value, ttl: Duration) -> Result<()> {
        let (prefix, _, _) = cache_class(server);
        let key = format!("{prefix}{server}");
        let expires = now_ms().saturating_add(ttl.as_millis() as i64);
        let payload = cached_key_value(&value, expires)?;
        let lease_seconds = ttl.as_millis().div_ceil(1000).max(1) as u64;
        let lease: Value = self
            .post("/v3/lease/grant", json!({"TTL": lease_seconds}), true)
            .await?;
        self.post(
            "/v3/kv/put",
            json!({
                "key": key_b64(&key),
                "value": value_b64(&payload),
                "lease": lease["ID"].as_str().unwrap_or_default()
            }),
            true,
        )
        .await?;
        self.maybe_prune_federation_keys(server).await;
        Ok(())
    }

    async fn get_remote_key(&self, server: &str) -> Result<Option<Value>> {
        let (prefix, _, _) = cache_class(server);
        let key = format!("{prefix}{server}");
        let Some(raw) = self.get(&key).await? else {
            return Ok(None);
        };
        let (doc, expires) = cached_key_doc(&raw)?;
        if expires <= now_ms() {
            let _ = self.delete_raw(&key, &raw).await;
            return Ok(None);
        }
        Ok(Some(doc))
    }

    async fn cas_remote_key(
        &self,
        server: &str,
        expected: Option<&Value>,
        value: Value,
        ttl: Duration,
    ) -> Result<bool> {
        let (prefix, _, _) = cache_class(server);
        let key = format!("{prefix}{server}");
        let current = self.get(&key).await?;
        let compare = match expected {
            Some(expected) => {
                let Some(raw) = &current else {
                    return Ok(false);
                };
                let (doc, _) = cached_key_doc(raw)?;
                if &doc != expected {
                    return Ok(false);
                }
                json!({
                    "key": key_b64(&key),
                    "target": "VALUE",
                    "result": "EQUAL",
                    "value": value_b64(raw)
                })
            }
            None => {
                if current.is_some() {
                    return Ok(false);
                }
                json!({
                    "key": key_b64(&key),
                    "target": "CREATE",
                    "result": "EQUAL",
                    "create_revision": "0"
                })
            }
        };
        let expires = now_ms().saturating_add(ttl.as_millis() as i64);
        let payload = cached_key_value(&value, expires)?;
        let lease_seconds = ttl.as_millis().div_ceil(1000).max(1) as u64;
        let lease: Value = self
            .post("/v3/lease/grant", json!({"TTL": lease_seconds}), true)
            .await?;
        let response = match self
            .post(
                "/v3/kv/txn",
                json!({
                    "compare": [compare],
                    "success": [{"request_put": {
                        "key": key_b64(&key),
                        "value": value_b64(&payload),
                        "lease": lease["ID"].as_str().unwrap_or_default()
                    }}],
                    "failure": []
                }),
                true,
            )
            .await
        {
            Ok(response) => response,
            Err(error) => {
                let _ = self
                    .post(
                        "/v3/lease/revoke",
                        json!({"ID": lease["ID"].as_str().unwrap_or_default()}),
                        true,
                    )
                    .await;
                return Err(error);
            }
        };
        if response["succeeded"].as_bool() == Some(true) {
            self.maybe_prune_federation_keys(server).await;
            return Ok(true);
        }
        let _ = self
            .post(
                "/v3/lease/revoke",
                json!({"ID": lease["ID"].as_str().unwrap_or_default()}),
                true,
            )
            .await;
        Ok(false)
    }

    async fn get_alias(&self, alias: &str) -> Result<Option<String>> {
        Ok(self
            .get(&format!("{ALIAS_PREFIX}{alias}"))
            .await?
            .and_then(|value| String::from_utf8(value).ok()))
    }

    async fn create_alias(&self, alias: &str, room_id: &str) -> Result<Option<String>> {
        Ok(self
            .create_raw(&format!("{ALIAS_PREFIX}{alias}"), room_id.as_bytes())
            .await?
            .and_then(|value| String::from_utf8(value).ok()))
    }

    async fn delete_alias(&self, alias: &str, room_id: &str) -> Result<bool> {
        self.delete_raw(&format!("{ALIAS_PREFIX}{alias}"), room_id.as_bytes())
            .await
    }

    async fn next_stream_instance(&self, name: &str) -> Result<u64> {
        if let Some(id) = self.streams.lock().unwrap().get(name).copied() {
            return Ok(id);
        }
        let key = format!("{STREAM_PREFIX}{name}");
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("getrandom: {error}"))?;
        let id = u64::from_be_bytes(bytes) & i64::MAX as u64;
        bytes = id.to_be_bytes();
        let id = match self.create_raw(&key, &bytes).await? {
            Some(existing) => u64::from_be_bytes(
                existing
                    .get(..8)
                    .context("stream instance id")?
                    .try_into()
                    .unwrap(),
            ),
            None => id,
        };
        self.streams.lock().unwrap().insert(name.to_owned(), id);
        Ok(id)
    }

    async fn ensure_stream_instance(&self, name: &str, id: u64) -> Result<u64> {
        if let Some(id) = self.streams.lock().unwrap().get(name).copied() {
            return Ok(id);
        }
        let bytes = id.to_be_bytes();
        let id = match self
            .create_raw(&format!("{STREAM_PREFIX}{name}"), &bytes)
            .await?
        {
            Some(existing) => u64::from_be_bytes(
                existing
                    .get(..8)
                    .context("stream instance id")?
                    .try_into()
                    .unwrap(),
            ),
            None => id,
        };
        self.streams.lock().unwrap().insert(name.to_owned(), id);
        Ok(id)
    }

    async fn list_stream_instances(&self) -> Result<Vec<(u64, String)>> {
        let mut rows = Vec::new();
        for (key, value) in self.range(STREAM_PREFIX, true).await? {
            let Ok(name) = String::from_utf8(key) else {
                continue;
            };
            let Some(name) = name.strip_prefix(STREAM_PREFIX) else {
                continue;
            };
            let id = u64::from_be_bytes(
                value
                    .get(..8)
                    .context("stream instance id")?
                    .try_into()
                    .unwrap(),
            );
            self.streams.lock().unwrap().insert(name.to_owned(), id);
            rows.push((id, name.to_owned()));
        }
        Ok(rows)
    }

    async fn get_media(&self, media_id: &str) -> Result<Option<Placement>> {
        placement(self.get(&format!("{MEDIA_PREFIX}{media_id}")).await?)
    }

    async fn create_media(&self, media_id: &str, region: &str) -> Result<Placement> {
        create_placement(self, &format!("{MEDIA_PREFIX}{media_id}"), region).await
    }

    async fn update_media(
        &self,
        media_id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement> {
        let key = format!("{MEDIA_PREFIX}{media_id}");
        let Some(old) = self.get(&key).await? else {
            anyhow::bail!("no media {media_id}");
        };
        let current: Placement = serde_json::from_slice(&old).context("media JSON")?;
        if current.fence != expected_fence {
            return Ok(current);
        }
        let next = Placement {
            region: region.to_owned(),
            fence: current.fence + 1,
            state,
            updated_at: now_ms(),
        };
        if let Some(stale) = self
            .compare_put(&key, &old, &serde_json::to_vec(&next)?)
            .await?
        {
            return placement(Some(stale))?.context("stale media JSON");
        }
        Ok(next)
    }

    async fn delete_media(&self, media_id: &str, expected_fence: i64) -> Result<bool> {
        let key = format!("{MEDIA_PREFIX}{media_id}");
        let Some(old) = self.get(&key).await? else {
            return Ok(false);
        };
        let current: Placement = serde_json::from_slice(&old).context("media JSON")?;
        if current.fence != expected_fence {
            return Ok(false);
        }
        self.delete_raw(&key, &old).await
    }

    async fn put_registration_token(&self, token_hash: &str, value: Value) -> Result<()> {
        self.put(
            &format!("{REGISTRATION_PREFIX}{token_hash}"),
            &serde_json::to_vec(&value)?,
        )
        .await
    }

    async fn create_registration_token(&self, token_hash: &str, value: Value) -> Result<Value> {
        let bytes = serde_json::to_vec(&value)?;
        match self
            .create_raw(&format!("{REGISTRATION_PREFIX}{token_hash}"), &bytes)
            .await?
        {
            Some(existing) => Ok(serde_json::from_slice(&existing)?),
            None => Ok(value),
        }
    }

    async fn get_registration_token(&self, token_hash: &str) -> Result<Option<Value>> {
        Ok(self
            .get(&format!("{REGISTRATION_PREFIX}{token_hash}"))
            .await?
            .map(|value| serde_json::from_slice(&value))
            .transpose()?)
    }

    async fn delete_registration_token(&self, token_hash: &str) -> Result<()> {
        self.post(
            "/v3/kv/delete",
            json!({"key": key_b64(&format!("{REGISTRATION_PREFIX}{token_hash}"))}),
            true,
        )
        .await?;
        Ok(())
    }

    async fn reserve_registration_token(&self, token_hash: &str) -> Result<bool> {
        let key = format!("{REGISTRATION_PREFIX}{token_hash}");
        for _ in 0..4 {
            let Some(old) = self.get(&key).await? else {
                return Ok(false);
            };
            let mut value: Value = serde_json::from_slice(&old)?;
            if !registration_valid(&value) {
                return Ok(false);
            }
            value["pending"] = json!(value["pending"].as_u64().unwrap_or(0) + 1);
            if self
                .compare_put(&key, &old, &serde_json::to_vec(&value)?)
                .await?
                .is_none()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn complete_registration_token(&self, token_hash: &str) -> Result<bool> {
        let key = format!("{REGISTRATION_PREFIX}{token_hash}");
        for _ in 0..4 {
            let Some(old) = self.get(&key).await? else {
                return Ok(false);
            };
            let mut value: Value = serde_json::from_slice(&old)?;
            let pending = value["pending"].as_u64().unwrap_or(0).saturating_sub(1);
            value["pending"] = json!(pending);
            value["completed"] = json!(value["completed"].as_u64().unwrap_or(0) + 1);
            if self
                .compare_put(&key, &old, &serde_json::to_vec(&value)?)
                .await?
                .is_none()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn release_registration_token(&self, token_hash: &str, count: u64) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let key = format!("{REGISTRATION_PREFIX}{token_hash}");
        for _ in 0..4 {
            let Some(old) = self.get(&key).await? else {
                return Ok(());
            };
            let mut value: Value = serde_json::from_slice(&old)?;
            value["pending"] = json!(value["pending"].as_u64().unwrap_or(0).saturating_sub(count));
            if self
                .compare_put(&key, &old, &serde_json::to_vec(&value)?)
                .await?
                .is_none()
            {
                return Ok(());
            }
        }
        Ok(())
    }

    async fn put_appservice(&self, as_id: &str, config: Value) -> Result<()> {
        self.put(
            &format!("{APPSERVICE_PREFIX}{as_id}"),
            &serde_json::to_vec(&config)?,
        )
        .await
    }

    async fn delete_appservice(&self, as_id: &str) -> Result<()> {
        self.post(
            "/v3/kv/delete",
            json!({"key": key_b64(&format!("{APPSERVICE_PREFIX}{as_id}"))}),
            true,
        )
        .await?;
        Ok(())
    }

    async fn set_appservice_token(&self, token_hash: &str, as_id: &str) -> Result<()> {
        self.put(
            &format!("{APPSERVICE_TOKEN_PREFIX}{token_hash}"),
            as_id.as_bytes(),
        )
        .await
    }

    async fn replace_appservice_token(&self, as_id: &str, new_hash: &str) -> Result<()> {
        let keep = format!("{APPSERVICE_TOKEN_PREFIX}{new_hash}");
        for (key, value) in self.range(APPSERVICE_TOKEN_PREFIX, true).await? {
            if value == as_id.as_bytes() && key != keep.as_bytes() {
                let key = String::from_utf8(key).context("appservice token key")?;
                self.post("/v3/kv/delete", json!({"key": key_b64(&key)}), true)
                    .await?;
            }
        }
        Ok(())
    }

    async fn delete_appservice_token(&self, token_hash: &str) -> Result<()> {
        self.post(
            "/v3/kv/delete",
            json!({"key": key_b64(&format!("{APPSERVICE_TOKEN_PREFIX}{token_hash}"))}),
            true,
        )
        .await?;
        Ok(())
    }

    async fn appservice_for_token(&self, token_hash: &str) -> Result<Option<Value>> {
        let Some(as_id) = self
            .get(&format!("{APPSERVICE_TOKEN_PREFIX}{token_hash}"))
            .await?
            .and_then(|value| String::from_utf8(value).ok())
        else {
            return Ok(None);
        };
        Ok(self
            .get(&format!("{APPSERVICE_PREFIX}{as_id}"))
            .await?
            .map(|value| serde_json::from_slice(&value))
            .transpose()?)
    }

    async fn has_alias_for_room(&self, room_id: &str) -> Result<bool> {
        Ok(self
            .range(ALIAS_PREFIX, true)
            .await?
            .iter()
            .any(|(_, value)| value == room_id.as_bytes()))
    }

    async fn list_room_placements(&self) -> Result<Vec<(String, Placement)>> {
        let mut out = Vec::new();
        for (key, value) in self.range(ROOM_PREFIX, true).await? {
            let Ok(key) = String::from_utf8(key) else {
                continue;
            };
            let Some(room_id) = key.strip_prefix(ROOM_PREFIX) else {
                continue;
            };
            if let Ok(placement) = serde_json::from_slice(&value) {
                out.push((room_id.to_owned(), placement));
            }
        }
        Ok(out)
    }

    async fn list_user_placements(&self) -> Result<Vec<(String, Placement)>> {
        let mut out = Vec::new();
        for (key, value) in self.range(USER_PREFIX, true).await? {
            let Ok(key) = String::from_utf8(key) else {
                continue;
            };
            let Some(user_id) = key.strip_prefix(USER_PREFIX) else {
                continue;
            };
            if let Ok(placement) = serde_json::from_slice(&value) {
                out.push((user_id.to_owned(), placement));
            }
        }
        Ok(out)
    }

    async fn list_media_placements(&self) -> Result<Vec<(String, Placement)>> {
        let mut out = Vec::new();
        for (key, value) in self.range(MEDIA_PREFIX, true).await? {
            let Ok(key) = String::from_utf8(key) else {
                continue;
            };
            let Some(media_id) = key.strip_prefix(MEDIA_PREFIX) else {
                continue;
            };
            if let Ok(placement) = serde_json::from_slice(&value) {
                out.push((media_id.to_owned(), placement));
            }
        }
        Ok(out)
    }

    async fn delete_placement(
        &self,
        kind: PlacementKind,
        id: &str,
        expected_fence: i64,
    ) -> Result<bool> {
        let key = format!("{}{id}", kind.prefix());
        let Some(old) = self.get(&key).await? else {
            return Ok(false);
        };
        let current: Placement = serde_json::from_slice(&old)?;
        if current.fence != expected_fence {
            return Ok(false);
        }
        self.delete_raw(&key, &old).await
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
    promotions: Mutex<BTreeMap<String, Value>>,
    health: Mutex<BTreeMap<(String, String), bool>>,
    aliases: Mutex<BTreeMap<String, String>>,
    streams: Mutex<BTreeMap<String, u64>>,
    media: Mutex<BTreeMap<String, Placement>>,
    registrations: Mutex<BTreeMap<String, Value>>,
    appservices: Mutex<BTreeMap<String, Value>>,
    appservice_tokens: Mutex<BTreeMap<String, String>>,
    federation_keys: Mutex<BTreeMap<String, (Value, i64)>>,
}

#[async_trait]
impl Directory for MemoryDirectory {
    async fn ensure_stream_instance(&self, name: &str, id: u64) -> Result<u64> {
        Ok(*self
            .streams
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_insert(id))
    }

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

    async fn get_token_region(&self, token_hash: &str) -> Result<Option<String>> {
        Ok(self.tokens.lock().unwrap().get(token_hash).cloned())
    }

    async fn get_alias(&self, alias: &str) -> Result<Option<String>> {
        Ok(self.aliases.lock().unwrap().get(alias).cloned())
    }

    async fn create_alias(&self, alias: &str, room_id: &str) -> Result<Option<String>> {
        let mut aliases = self.aliases.lock().unwrap();
        if let Some(existing) = aliases.get(alias) {
            return Ok(Some(existing.clone()));
        }
        aliases.insert(alias.to_owned(), room_id.to_owned());
        Ok(None)
    }

    async fn delete_alias(&self, alias: &str, room_id: &str) -> Result<bool> {
        let mut aliases = self.aliases.lock().unwrap();
        if aliases
            .get(alias)
            .is_some_and(|existing| existing == room_id)
        {
            aliases.remove(alias);
            return Ok(true);
        }
        Ok(false)
    }

    async fn next_stream_instance(&self, name: &str) -> Result<u64> {
        let mut streams = self.streams.lock().unwrap();
        if let Some(id) = streams.get(name) {
            return Ok(*id);
        }
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("getrandom: {error}"))?;
        let id = u64::from_be_bytes(bytes) & i64::MAX as u64;
        streams.insert(name.to_owned(), id);
        Ok(id)
    }

    async fn list_stream_instances(&self) -> Result<Vec<(u64, String)>> {
        Ok(self
            .streams
            .lock()
            .unwrap()
            .iter()
            .map(|(name, id)| (*id, name.clone()))
            .collect())
    }

    async fn get_media(&self, media_id: &str) -> Result<Option<Placement>> {
        Ok(self.media.lock().unwrap().get(media_id).cloned())
    }

    async fn create_media(&self, media_id: &str, region: &str) -> Result<Placement> {
        Ok(self
            .media
            .lock()
            .unwrap()
            .entry(media_id.to_owned())
            .or_insert_with(|| Placement::new(region))
            .clone())
    }

    async fn update_media(
        &self,
        media_id: &str,
        expected_fence: i64,
        region: &str,
        state: PlacementState,
    ) -> Result<Placement> {
        let mut media = self.media.lock().unwrap();
        let current = media.get_mut(media_id).context("no media")?;
        if current.fence != expected_fence {
            return Ok(current.clone());
        }
        current.region = region.to_owned();
        current.fence += 1;
        current.state = state;
        current.updated_at = now_ms();
        Ok(current.clone())
    }

    async fn delete_media(&self, media_id: &str, expected_fence: i64) -> Result<bool> {
        let mut media = self.media.lock().unwrap();
        if media
            .get(media_id)
            .is_some_and(|row| row.fence == expected_fence)
        {
            media.remove(media_id);
            return Ok(true);
        }
        Ok(false)
    }

    async fn put_registration_token(&self, token_hash: &str, value: Value) -> Result<()> {
        self.registrations
            .lock()
            .unwrap()
            .insert(token_hash.to_owned(), value);
        Ok(())
    }

    async fn create_registration_token(&self, token_hash: &str, value: Value) -> Result<Value> {
        Ok(self
            .registrations
            .lock()
            .unwrap()
            .entry(token_hash.to_owned())
            .or_insert(value)
            .clone())
    }

    async fn get_registration_token(&self, token_hash: &str) -> Result<Option<Value>> {
        Ok(self.registrations.lock().unwrap().get(token_hash).cloned())
    }

    async fn delete_registration_token(&self, token_hash: &str) -> Result<()> {
        self.registrations.lock().unwrap().remove(token_hash);
        Ok(())
    }

    async fn reserve_registration_token(&self, token_hash: &str) -> Result<bool> {
        let mut registrations = self.registrations.lock().unwrap();
        let Some(value) = registrations.get_mut(token_hash) else {
            return Ok(false);
        };
        if !registration_valid(value) {
            return Ok(false);
        }
        value["pending"] = json!(value["pending"].as_u64().unwrap_or(0) + 1);
        Ok(true)
    }

    async fn complete_registration_token(&self, token_hash: &str) -> Result<bool> {
        let mut registrations = self.registrations.lock().unwrap();
        let Some(value) = registrations.get_mut(token_hash) else {
            return Ok(false);
        };
        let pending = value["pending"].as_u64().unwrap_or(0).saturating_sub(1);
        value["pending"] = json!(pending);
        value["completed"] = json!(value["completed"].as_u64().unwrap_or(0) + 1);
        Ok(true)
    }

    async fn release_registration_token(&self, token_hash: &str, count: u64) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let mut registrations = self.registrations.lock().unwrap();
        if let Some(value) = registrations.get_mut(token_hash) {
            value["pending"] = json!(value["pending"].as_u64().unwrap_or(0).saturating_sub(count));
        }
        Ok(())
    }

    async fn put_appservice(&self, as_id: &str, config: Value) -> Result<()> {
        self.appservices
            .lock()
            .unwrap()
            .insert(as_id.to_owned(), config);
        Ok(())
    }

    async fn delete_appservice(&self, as_id: &str) -> Result<()> {
        self.appservices.lock().unwrap().remove(as_id);
        Ok(())
    }

    async fn set_appservice_token(&self, token_hash: &str, as_id: &str) -> Result<()> {
        self.appservice_tokens
            .lock()
            .unwrap()
            .insert(token_hash.to_owned(), as_id.to_owned());
        Ok(())
    }

    async fn replace_appservice_token(&self, as_id: &str, new_hash: &str) -> Result<()> {
        self.appservice_tokens
            .lock()
            .unwrap()
            .retain(|hash, mapped| mapped != as_id || hash == new_hash);
        Ok(())
    }

    async fn delete_appservice_token(&self, token_hash: &str) -> Result<()> {
        self.appservice_tokens.lock().unwrap().remove(token_hash);
        Ok(())
    }

    async fn appservice_for_token(&self, token_hash: &str) -> Result<Option<Value>> {
        let Some(as_id) = self
            .appservice_tokens
            .lock()
            .unwrap()
            .get(token_hash)
            .cloned()
        else {
            return Ok(None);
        };
        Ok(self.appservices.lock().unwrap().get(&as_id).cloned())
    }

    async fn has_alias_for_room(&self, room_id: &str) -> Result<bool> {
        Ok(self
            .aliases
            .lock()
            .unwrap()
            .values()
            .any(|value| value == room_id))
    }

    async fn list_room_placements(&self) -> Result<Vec<(String, Placement)>> {
        Ok(self
            .rooms
            .lock()
            .unwrap()
            .iter()
            .map(|(room, placement)| (room.clone(), placement.clone()))
            .collect())
    }

    async fn list_user_placements(&self) -> Result<Vec<(String, Placement)>> {
        Ok(self
            .users
            .lock()
            .unwrap()
            .iter()
            .map(|(user, placement)| (user.clone(), placement.clone()))
            .collect())
    }

    async fn list_media_placements(&self) -> Result<Vec<(String, Placement)>> {
        Ok(self
            .media
            .lock()
            .unwrap()
            .iter()
            .map(|(id, placement)| (id.clone(), placement.clone()))
            .collect())
    }

    async fn delete_placement(
        &self,
        kind: PlacementKind,
        id: &str,
        expected_fence: i64,
    ) -> Result<bool> {
        let map = match kind {
            PlacementKind::User => &self.users,
            PlacementKind::Room => &self.rooms,
        };
        let mut map = map.lock().unwrap();
        if map.get(id).is_some_and(|row| row.fence == expected_fence) {
            map.remove(id);
            return Ok(true);
        }
        Ok(false)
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

    async fn list_token_regions(&self) -> Result<Vec<(String, String)>> {
        Ok(self
            .tokens
            .lock()
            .unwrap()
            .iter()
            .map(|(token_hash, region)| (token_hash.clone(), region.clone()))
            .collect())
    }

    async fn get_promotion(&self, source: &str) -> Result<Option<Value>> {
        Ok(self.promotions.lock().unwrap().get(source).cloned())
    }

    async fn put_promotion(&self, source: &str, value: Value) -> Result<()> {
        self.promotions
            .lock()
            .unwrap()
            .insert(source.to_owned(), value);
        Ok(())
    }

    async fn healthy_regions(&self) -> Result<Vec<String>> {
        let mut counts: BTreeMap<String, (u32, u32)> = BTreeMap::new();
        for ((region, _), healthy) in self.health.lock().unwrap().iter() {
            let entry = counts.entry(region.clone()).or_default();
            if *healthy {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
        Ok(counts
            .into_iter()
            .filter(|(_, (up, down))| up >= down)
            .map(|(region, _)| region)
            .collect())
    }

    async fn put_health(&self, region: &str, node: &str, healthy: bool) -> Result<()> {
        self.health
            .lock()
            .unwrap()
            .insert((region.to_owned(), node.to_owned()), healthy);
        Ok(())
    }

    async fn put_remote_key(&self, server: &str, value: Value, ttl: Duration) -> Result<()> {
        let mut keys = self.federation_keys.lock().unwrap();
        prune_federation_key_map(&mut keys, server);
        keys.insert(
            server.to_owned(),
            (value, now_ms().saturating_add(ttl.as_millis() as i64)),
        );
        Ok(())
    }

    async fn get_remote_key(&self, server: &str) -> Result<Option<Value>> {
        let mut keys = self.federation_keys.lock().unwrap();
        match keys.get(server) {
            Some((value, expiry)) if *expiry > now_ms() => Ok(Some(value.clone())),
            Some(_) => {
                keys.remove(server);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    async fn cas_remote_key(
        &self,
        server: &str,
        expected: Option<&Value>,
        value: Value,
        ttl: Duration,
    ) -> Result<bool> {
        let mut keys = self.federation_keys.lock().unwrap();
        let current = keys
            .get(server)
            .filter(|(_, expiry)| *expiry > now_ms())
            .map(|(value, _)| value.clone());
        if current.as_ref() != expected {
            return Ok(false);
        }
        prune_federation_key_map(&mut keys, server);
        keys.insert(
            server.to_owned(),
            (value, now_ms().saturating_add(ttl.as_millis() as i64)),
        );
        Ok(true)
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

    #[tokio::test]
    async fn aliases_are_create_only_and_value_checked() {
        let directory = MemoryDirectory::default();
        assert_eq!(directory.create_alias("#a:x", "!r1:x").await.unwrap(), None);
        assert_eq!(
            directory.create_alias("#a:x", "!r2:x").await.unwrap(),
            Some("!r1:x".to_owned())
        );
        assert!(!directory.delete_alias("#a:x", "!r2:x").await.unwrap());
        assert!(directory.delete_alias("#a:x", "!r1:x").await.unwrap());
        assert_eq!(directory.get_alias("#a:x").await.unwrap(), None);
    }

    #[tokio::test]
    async fn stream_instances_are_stable_per_name() {
        let directory = MemoryDirectory::default();
        let first = directory.next_stream_instance("events").await.unwrap();
        assert_eq!(
            directory.next_stream_instance("events").await.unwrap(),
            first
        );
        assert_ne!(
            directory.next_stream_instance("other").await.unwrap(),
            first
        );
    }

    #[tokio::test]
    async fn legacy_stream_id_wins_over_a_new_one() {
        let directory = MemoryDirectory::default();
        assert_eq!(
            directory.ensure_stream_instance("events", 7).await.unwrap(),
            7
        );
        assert_eq!(directory.next_stream_instance("events").await.unwrap(), 7);
    }

    #[tokio::test]
    async fn media_index_is_fenced() {
        let directory = MemoryDirectory::default();
        let row = directory.create_media("m1", "fra1").await.unwrap();
        let row = directory
            .update_media("m1", row.fence, "iad1", PlacementState::Moving)
            .await
            .unwrap();
        assert_eq!((row.region.as_str(), row.fence), ("iad1", 2));
        assert!(!directory.delete_media("m1", 1).await.unwrap());
        assert!(directory.delete_media("m1", 2).await.unwrap());
        assert!(directory.get_media("m1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn registration_uses_are_consumed() {
        let directory = MemoryDirectory::default();
        directory
            .put_registration_token(
                "h",
                json!({"uses_allowed": 1, "pending": 0, "completed": 0, "expiry": 9999999999999i64}),
            )
            .await
            .unwrap();
        assert!(directory.reserve_registration_token("h").await.unwrap());
        assert!(!directory.reserve_registration_token("h").await.unwrap());
        assert!(directory.complete_registration_token("h").await.unwrap());
        assert_eq!(
            directory
                .get_registration_token("h")
                .await
                .unwrap()
                .unwrap()["completed"],
            1
        );
    }

    #[tokio::test]
    async fn registration_seed_is_create_only() {
        let directory = MemoryDirectory::default();
        let first =
            json!({"uses_allowed": 1, "pending": 0, "completed": 0, "expiry": 9999999999999i64});
        let second = json!({"uses_allowed": 5, "pending": 0, "completed": 0, "expiry": 99});
        assert_eq!(
            directory
                .create_registration_token("h", first.clone())
                .await
                .unwrap(),
            first
        );
        assert_eq!(
            directory
                .create_registration_token("h", second)
                .await
                .unwrap(),
            first
        );
        assert!(directory.reserve_registration_token("h").await.unwrap());
        assert!(!directory.reserve_registration_token("h").await.unwrap());
        directory
            .put_registration_token("h", Value::Null)
            .await
            .unwrap();
        assert!(!directory.reserve_registration_token("h").await.unwrap());
    }

    #[tokio::test]
    async fn appservice_tokens_resolve_to_namespaces() {
        let directory = MemoryDirectory::default();
        directory
            .put_appservice("as1", json!({"namespaces": {"users": ["@bot_.*"]}}))
            .await
            .unwrap();
        directory.set_appservice_token("th", "as1").await.unwrap();
        assert_eq!(
            directory.appservice_for_token("th").await.unwrap().unwrap()["namespaces"]["users"][0],
            "@bot_.*"
        );
        directory.delete_appservice_token("th").await.unwrap();
        assert!(
            directory
                .appservice_for_token("th")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn promotion_documents_round_trip_and_replace() {
        let directory = MemoryDirectory::default();
        assert_eq!(directory.get_promotion("fra1").await.unwrap(), None);

        let original = json!({"state": "copying", "fence": 7});
        directory
            .put_promotion("fra1", original.clone())
            .await
            .unwrap();
        assert_eq!(
            directory.get_promotion("fra1").await.unwrap(),
            Some(original)
        );
        assert_eq!(directory.get_promotion("iad1").await.unwrap(), None);

        let replacement = json!({"state": "promoted", "fence": 8});
        directory
            .put_promotion("fra1", replacement.clone())
            .await
            .unwrap();
        assert_eq!(
            directory.get_promotion("fra1").await.unwrap(),
            Some(replacement)
        );
    }

    #[tokio::test]
    async fn promotion_token_regions_include_current_mappings() {
        let directory = MemoryDirectory::default();
        assert!(directory.list_token_regions().await.unwrap().is_empty());
        directory.set_token_region("hash-b", "iad1").await.unwrap();
        directory.set_token_region("hash-a", "fra1").await.unwrap();
        directory.set_token_region("hash-b", "fra2").await.unwrap();

        assert_eq!(
            directory.list_token_regions().await.unwrap(),
            vec![
                ("hash-a".to_owned(), "fra1".to_owned()),
                ("hash-b".to_owned(), "fra2".to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn federation_key_cache_prunes_expired_and_caps() {
        let directory = MemoryDirectory::default();
        directory
            .put_remote_key("expired", json!({"expired": true}), Duration::ZERO)
            .await
            .unwrap();
        assert!(directory.get_remote_key("expired").await.unwrap().is_none());

        for index in 0..FEDERATION_KEY_CAP + 8 {
            directory
                .put_remote_key(
                    &format!("s{index:04}"),
                    json!({"index": index}),
                    Duration::from_secs(60),
                )
                .await
                .unwrap();
        }
        assert!(
            directory.federation_keys.lock().unwrap().len() <= FEDERATION_KEY_CAP,
            "cache stayed at or below the cap"
        );
        assert!(
            directory.get_remote_key("s0000").await.unwrap().is_none(),
            "oldest entry was evicted"
        );
        assert!(
            directory
                .get_remote_key(&format!("s{:04}", FEDERATION_KEY_CAP + 7))
                .await
                .unwrap()
                .is_some(),
            "newest entry survived"
        );
    }

    #[tokio::test]
    async fn federation_key_cache_keeps_the_touched_entry() {
        let directory = MemoryDirectory::default();
        for index in 0..FEDERATION_KEY_CAP {
            directory
                .put_remote_key(
                    &format!("s{index:04}"),
                    json!({"index": index}),
                    Duration::from_secs(60),
                )
                .await
                .unwrap();
        }
        directory
            .put_remote_key("s0000", json!({"touched": true}), Duration::ZERO)
            .await
            .unwrap();
        let keys = directory.federation_keys.lock().unwrap();
        assert!(
            keys.contains_key("s0000"),
            "the expired entry being written is retained"
        );
        assert!(
            keys.contains_key("s0001"),
            "another entry is the eviction victim"
        );
        assert!(keys.len() <= FEDERATION_KEY_CAP, "cache stayed bounded");
    }

    #[test]
    fn cached_key_envelope_round_trips_and_reads_legacy_docs() {
        let doc = json!({"server_name": "x.example"});
        let raw = cached_key_value(&doc, 123).unwrap();
        let (parsed, expires) = cached_key_doc(&raw).unwrap();
        assert_eq!(parsed, doc);
        assert_eq!(expires, 123);

        let legacy = serde_json::to_vec(&doc).unwrap();
        let (parsed, expires) = cached_key_doc(&legacy).unwrap();
        assert_eq!(parsed, doc);
        let now = now_ms();
        assert!(expires > now && expires <= now + LEGACY_CACHE_GRACE_MS);
    }

    #[tokio::test]
    async fn placement_delete_is_fenced() {
        let directory = MemoryDirectory::default();
        directory.create_room("!r:x", "fra1").await.unwrap();
        assert!(
            !directory
                .delete_placement(PlacementKind::Room, "!r:x", 2)
                .await
                .unwrap()
        );
        assert!(
            directory
                .delete_placement(PlacementKind::Room, "!r:x", 1)
                .await
                .unwrap()
        );
    }
}
