//! Federation signing backends.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};

use shitpost_core::cluster::SignerConfig;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD_NO_PAD;

#[derive(Clone, Debug)]
pub struct Signature {
    pub key_id: String,
    pub signature: String,
}

/// Result of a key rotation. The old verification key must remain in
/// `old_verify_keys` until its cache window expires.
#[derive(Clone, Debug)]
pub struct KeyMaterial {
    pub key_id: String,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct OldKey {
    pub id: String,
    pub public_key: Vec<u8>,
    pub expired_ts: i64,
}

#[async_trait]
pub trait FederationSigner: Send + Sync {
    fn key_id(&self) -> String;
    async fn sign(&self, bytes: &[u8]) -> Result<Signature>;
    async fn public_key(&self) -> Result<Vec<u8>>;
    /// Keys that may appear in `verify_keys`. While a rotation is staged this
    /// is the current signing key plus the published successor.
    fn verify_keys(&self) -> Vec<KeyMaterial>;
    /// Publish a new verify key without switching signing yet.
    async fn rotate(&self) -> Result<KeyMaterial>;
    /// Switch signing to the published key and retire the previous one.
    async fn activate_rotation(&self) -> Result<()>;
    fn old_keys(&self) -> Vec<OldKey>;
}

/// Verify a raw signature with a public key returned by a signer. Internal
/// assertions use the same key set as federation.
pub fn verify_signature(public_key: &[u8], message: &[u8], signature_b64: &str) -> Result<()> {
    let key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| anyhow::anyhow!("signer public key is not 32 bytes"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key)?;
    let signature = B64.decode(signature_b64)?;
    let signature = ed25519_dalek::Signature::from_slice(&signature)?;
    key.verify_strict(message, &signature)?;
    Ok(())
}

pub async fn build_signer(
    config: &SignerConfig,
    node_cert: Option<&std::path::Path>,
    node_key: Option<&std::path::Path>,
) -> Result<Arc<dyn FederationSigner>> {
    let kind = config
        .kind
        .context("SHITPOST_FEDERATION_SIGNER is not set")?;
    match kind {
        shitpost_core::cluster::SignerKind::File => Ok(Arc::new(FileSigner::load(
            config.file.as_deref().context("signer file is not set")?,
            &config.key_id,
            &config.old_keys,
        )?)),
        shitpost_core::cluster::SignerKind::Kms => Ok(Arc::new(
            KmsSigner::new(
                config.kms_key_id.clone().context("KMS key id is not set")?,
                config.kms_region.clone().context("KMS region is not set")?,
                &config.key_id,
                &config.old_keys,
            )
            .await?,
        )),
        shitpost_core::cluster::SignerKind::Remote => Ok(Arc::new(
            RemoteSigner::new(
                config
                    .remote_url
                    .clone()
                    .context("remote signer URL is not set")?,
                config.remote_ca.as_deref(),
                node_cert,
                node_key,
                &config.key_id,
                &config.old_keys,
            )
            .await?,
        )),
    }
}

fn initial_old(old: &[(String, String)]) -> Vec<OldKey> {
    let now = now_ms();
    old.iter()
        .map(|(id, public)| OldKey {
            id: id.clone(),
            public_key: B64.decode(public).unwrap_or_default(),
            expired_ts: now,
        })
        .collect()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

struct FileSigner {
    path: PathBuf,
    signing: RwLock<SigningKey>,
    signing_id: RwLock<String>,
    published: RwLock<String>,
    published_public: RwLock<Vec<u8>>,
    previous: RwLock<Option<KeyMaterial>>,
    pending: RwLock<Option<SigningKey>>,
    old: Mutex<Vec<OldKey>>,
}

impl FileSigner {
    fn load(path: &std::path::Path, key_id: &str, old: &[(String, String)]) -> Result<Self> {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("read signer key {}", path.display()))?;
        let key = SigningKey::from_pkcs8_pem(&pem).context("decode signer PKCS#8 key")?;
        let public = key.verifying_key().to_bytes().to_vec();
        Ok(Self {
            path: path.to_owned(),
            signing: RwLock::new(key),
            signing_id: RwLock::new(key_id.to_owned()),
            published: RwLock::new(key_id.to_owned()),
            published_public: RwLock::new(public),
            previous: RwLock::new(None),
            pending: RwLock::new(None),
            old: Mutex::new(initial_old(old)),
        })
    }
}

#[async_trait]
impl FederationSigner for FileSigner {
    fn key_id(&self) -> String {
        self.published.read().unwrap().clone()
    }

    async fn sign(&self, bytes: &[u8]) -> Result<Signature> {
        use ed25519_dalek::Signer as _;
        Ok(Signature {
            key_id: format!("ed25519:{}", self.signing_id.read().unwrap()),
            signature: B64.encode(self.signing.read().unwrap().sign(bytes).to_bytes()),
        })
    }

    async fn public_key(&self) -> Result<Vec<u8>> {
        Ok(self.published_public.read().unwrap().clone())
    }

    fn verify_keys(&self) -> Vec<KeyMaterial> {
        let signing_id = self.signing_id.read().unwrap().clone();
        let signing_public = self
            .signing
            .read()
            .unwrap()
            .verifying_key()
            .to_bytes()
            .to_vec();
        let mut keys = vec![KeyMaterial {
            key_id: format!("ed25519:{signing_id}"),
            public_key: signing_public,
        }];
        if self.pending.read().unwrap().is_some() {
            let published = self.published.read().unwrap().clone();
            if published != signing_id {
                keys.push(KeyMaterial {
                    key_id: format!("ed25519:{published}"),
                    public_key: self.published_public.read().unwrap().clone(),
                });
            }
        }
        keys
    }

    async fn rotate(&self) -> Result<KeyMaterial> {
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let id = format!("{}_{}", self.published.read().unwrap(), now_ms());
        let public_key = key.verifying_key().to_bytes().to_vec();
        *self.previous.write().unwrap() = Some(KeyMaterial {
            key_id: format!("ed25519:{}", self.published.read().unwrap()),
            public_key: self.published_public.read().unwrap().clone(),
        });
        *self.pending.write().unwrap() = Some(key);
        *self.published.write().unwrap() = id.clone();
        *self.published_public.write().unwrap() = public_key.clone();
        Ok(KeyMaterial {
            key_id: format!("ed25519:{id}"),
            public_key,
        })
    }

    async fn activate_rotation(&self) -> Result<()> {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let key = self
            .pending
            .write()
            .unwrap()
            .take()
            .context("no pending rotation")?;
        let pem = key.to_pkcs8_pem(Default::default())?;
        let tmp = self.path.with_extension("new");
        std::fs::write(&tmp, pem.as_bytes())?;
        std::fs::rename(&tmp, &self.path)?;
        if let Some(previous) = self.previous.write().unwrap().take() {
            self.old.lock().unwrap().push(OldKey {
                id: previous.key_id.trim_start_matches("ed25519:").to_owned(),
                public_key: previous.public_key,
                expired_ts: now_ms() + 600_000,
            });
        }
        *self.signing.write().unwrap() = key;
        *self.signing_id.write().unwrap() = self.published.read().unwrap().clone();
        Ok(())
    }

    fn old_keys(&self) -> Vec<OldKey> {
        self.old.lock().unwrap().clone()
    }
}

struct KmsSigner {
    client: aws_sdk_kms::Client,
    signing_arn: RwLock<String>,
    signing_id: RwLock<String>,
    signing_public: RwLock<Vec<u8>>,
    published: RwLock<String>,
    published_public: RwLock<Vec<u8>>,
    previous: RwLock<Option<KeyMaterial>>,
    pending: RwLock<Option<String>>,
    old: Mutex<Vec<OldKey>>,
}

impl KmsSigner {
    async fn new(
        key_arn: String,
        region: String,
        key_id: &str,
        old: &[(String, String)],
    ) -> Result<Self> {
        let shared = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let region = aws_sdk_kms::config::Region::new(region);
        let config = aws_sdk_kms::config::Builder::from(&shared)
            .region(region)
            .build();
        let client = aws_sdk_kms::Client::from_conf(config);
        let response = client
            .get_public_key()
            .key_id(&key_arn)
            .send()
            .await
            .context("KMS get_public_key")?;
        let der = response
            .public_key()
            .context("KMS returned no public key")?;
        let key = VerifyingKey::from_public_key_der(der.as_ref())
            .context("KMS public key is not an Ed25519 SPKI")?;
        Ok(Self {
            client,
            signing_arn: RwLock::new(key_arn),
            signing_id: RwLock::new(key_id.to_owned()),
            signing_public: RwLock::new(key.to_bytes().to_vec()),
            published: RwLock::new(key_id.to_owned()),
            published_public: RwLock::new(key.to_bytes().to_vec()),
            previous: RwLock::new(None),
            pending: RwLock::new(None),
            old: Mutex::new(initial_old(old)),
        })
    }
}

#[async_trait]
impl FederationSigner for KmsSigner {
    fn key_id(&self) -> String {
        self.published.read().unwrap().clone()
    }

    async fn sign(&self, bytes: &[u8]) -> Result<Signature> {
        let key_arn = self.signing_arn.read().unwrap().clone();
        let response = self
            .client
            .sign()
            .key_id(&key_arn)
            .message(aws_sdk_kms::primitives::Blob::new(bytes))
            .message_type(aws_sdk_kms::types::MessageType::Raw)
            .signing_algorithm(aws_sdk_kms::types::SigningAlgorithmSpec::Ed25519Sha512)
            .send()
            .await
            .context("KMS sign")?;
        let signature = response.signature().context("KMS returned no signature")?;
        Ok(Signature {
            key_id: format!("ed25519:{}", self.signing_id.read().unwrap()),
            signature: B64.encode(signature.as_ref()),
        })
    }

    async fn public_key(&self) -> Result<Vec<u8>> {
        Ok(self.published_public.read().unwrap().clone())
    }

    fn verify_keys(&self) -> Vec<KeyMaterial> {
        let signing_id = self.signing_id.read().unwrap().clone();
        let mut keys = vec![KeyMaterial {
            key_id: format!("ed25519:{signing_id}"),
            public_key: self.signing_public.read().unwrap().clone(),
        }];
        if self.pending.read().unwrap().is_some() {
            let published = self.published.read().unwrap().clone();
            if published != signing_id {
                keys.push(KeyMaterial {
                    key_id: format!("ed25519:{published}"),
                    public_key: self.published_public.read().unwrap().clone(),
                });
            }
        }
        keys
    }

    async fn rotate(&self) -> Result<KeyMaterial> {
        let response = self
            .client
            .create_key()
            .key_spec(aws_sdk_kms::types::KeySpec::EccNistEdwards25519)
            .key_usage(aws_sdk_kms::types::KeyUsageType::SignVerify)
            .send()
            .await
            .context("KMS create key")?;
        let arn = response
            .key_metadata()
            .map(|meta| meta.key_id())
            .context("KMS returned no key id")?
            .to_owned();
        let response = self
            .client
            .get_public_key()
            .key_id(&arn)
            .send()
            .await
            .context("KMS get_public_key")?;
        let key = VerifyingKey::from_public_key_der(
            response
                .public_key()
                .context("KMS returned no public key")?
                .as_ref(),
        )
        .context("KMS public key is not an Ed25519 SPKI")?;
        let public_key = key.to_bytes().to_vec();
        let id = format!("{}_{}", self.published.read().unwrap(), now_ms());
        *self.previous.write().unwrap() = Some(KeyMaterial {
            key_id: format!("ed25519:{}", self.published.read().unwrap()),
            public_key: self.published_public.read().unwrap().clone(),
        });
        *self.pending.write().unwrap() = Some(arn);
        *self.published.write().unwrap() = id.clone();
        *self.published_public.write().unwrap() = public_key.clone();
        Ok(KeyMaterial {
            key_id: format!("ed25519:{id}"),
            public_key,
        })
    }

    async fn activate_rotation(&self) -> Result<()> {
        let arn = self
            .pending
            .write()
            .unwrap()
            .take()
            .context("no pending rotation")?;
        if let Some(previous) = self.previous.write().unwrap().take() {
            self.old.lock().unwrap().push(OldKey {
                id: previous.key_id.trim_start_matches("ed25519:").to_owned(),
                public_key: previous.public_key,
                expired_ts: now_ms() + 600_000,
            });
        }
        *self.signing_arn.write().unwrap() = arn;
        *self.signing_id.write().unwrap() = self.published.read().unwrap().clone();
        Ok(())
    }

    fn old_keys(&self) -> Vec<OldKey> {
        let mut keys = self.old.lock().unwrap().clone();
        if let Some(previous) = &*self.previous.read().unwrap() {
            keys.push(OldKey {
                id: previous.key_id.trim_start_matches("ed25519:").to_owned(),
                public_key: previous.public_key.clone(),
                expired_ts: now_ms() + 600_000,
            });
        }
        keys
    }
}

struct RemoteSigner {
    client: reqwest::Client,
    url: String,
    key_id: RwLock<String>,
    public: RwLock<Vec<u8>>,
    signing_id: RwLock<String>,
    signing_public: RwLock<Vec<u8>>,
    pending: RwLock<bool>,
    previous: RwLock<Option<KeyMaterial>>,
    old: Mutex<Vec<OldKey>>,
}

impl RemoteSigner {
    async fn new(
        url: String,
        ca: Option<&std::path::Path>,
        node_cert: Option<&std::path::Path>,
        node_key: Option<&std::path::Path>,
        key_id: &str,
        old: &[(String, String)],
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5));
        if let Some(ca) = ca {
            let pem = std::fs::read(ca).with_context(|| format!("read {}", ca.display()))?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        if let (Some(cert), Some(key)) = (node_cert, node_key) {
            let mut pem =
                std::fs::read(cert).with_context(|| format!("read {}", cert.display()))?;
            pem.extend_from_slice(
                &std::fs::read(key).with_context(|| format!("read {}", key.display()))?,
            );
            builder = builder.identity(reqwest::Identity::from_pem(&pem)?);
        }
        let signer = Self {
            client: builder.build()?,
            url: url.trim_end_matches('/').to_owned(),
            key_id: RwLock::new(key_id.to_owned()),
            public: RwLock::new(Vec::new()),
            signing_id: RwLock::new(key_id.to_owned()),
            signing_public: RwLock::new(Vec::new()),
            pending: RwLock::new(false),
            previous: RwLock::new(None),
            old: Mutex::new(initial_old(old)),
        };
        signer.fetch_public().await?;
        Ok(signer)
    }

    /// Fetch and cache the published public key from the remote signer.
    async fn fetch_public(&self) -> Result<()> {
        let response: Value = self
            .client
            .get(format!("{}/public_key", self.url))
            .send()
            .await
            .context("remote signer public key request")?
            .error_for_status()
            .context("remote signer public key status")?
            .json()
            .await?;
        let key = response["key"]
            .as_str()
            .context("remote signer returned no public key")?;
        let public = B64.decode(key)?;
        if let Some(key_id) = response["key_id"].as_str() {
            let key_id = key_id.trim_start_matches("ed25519:").to_owned();
            *self.key_id.write().unwrap() = key_id.clone();
            *self.signing_id.write().unwrap() = key_id;
        }
        *self.signing_public.write().unwrap() = public.clone();
        *self.public.write().unwrap() = public;
        Ok(())
    }
}

#[async_trait]
impl FederationSigner for RemoteSigner {
    fn key_id(&self) -> String {
        self.key_id.read().unwrap().clone()
    }

    async fn sign(&self, bytes: &[u8]) -> Result<Signature> {
        let response: Value = self
            .client
            .post(format!("{}/sign", self.url))
            .json(&json!({"bytes": B64.encode(bytes)}))
            .send()
            .await
            .context("remote signer request")?
            .error_for_status()
            .context("remote signer status")?
            .json()
            .await?;
        let key_id = response["key_id"]
            .as_str()
            .context("remote signer returned no key_id")?;
        let signature = response["signature"]
            .as_str()
            .context("remote signer returned no signature")?;
        Ok(Signature {
            key_id: key_id.to_owned(),
            signature: signature.to_owned(),
        })
    }

    async fn public_key(&self) -> Result<Vec<u8>> {
        let public = self.public.read().unwrap().clone();
        if !public.is_empty() {
            return Ok(public);
        }
        self.fetch_public().await?;
        Ok(self.public.read().unwrap().clone())
    }

    fn verify_keys(&self) -> Vec<KeyMaterial> {
        let signing_id = self.signing_id.read().unwrap().clone();
        let mut keys = vec![KeyMaterial {
            key_id: format!("ed25519:{signing_id}"),
            public_key: self.signing_public.read().unwrap().clone(),
        }];
        if *self.pending.read().unwrap() {
            let published = self.key_id.read().unwrap().clone();
            if published != signing_id {
                keys.push(KeyMaterial {
                    key_id: format!("ed25519:{published}"),
                    public_key: self.public.read().unwrap().clone(),
                });
            }
        }
        keys
    }

    async fn rotate(&self) -> Result<KeyMaterial> {
        let response: Value = self
            .client
            .post(format!("{}/rotate", self.url))
            .send()
            .await
            .context("remote signer rotate")?
            .error_for_status()
            .context("remote signer rotate status")?
            .json()
            .await?;
        let key = response["key"]
            .as_str()
            .context("remote signer rotate returned no public key")?;
        let public_key = B64.decode(key)?;
        let key_id = response["key_id"]
            .as_str()
            .context("remote signer rotate returned no key_id")?
            .trim_start_matches("ed25519:")
            .to_owned();
        *self.previous.write().unwrap() = Some(KeyMaterial {
            key_id: format!("ed25519:{}", self.signing_id.read().unwrap()),
            public_key: self.signing_public.read().unwrap().clone(),
        });
        *self.key_id.write().unwrap() = key_id.clone();
        *self.public.write().unwrap() = public_key.clone();
        *self.pending.write().unwrap() = true;
        Ok(KeyMaterial {
            key_id: format!("ed25519:{key_id}"),
            public_key,
        })
    }

    async fn activate_rotation(&self) -> Result<()> {
        let previous = self.previous.write().unwrap().take();
        if !std::mem::replace(&mut *self.pending.write().unwrap(), false) {
            anyhow::bail!("no pending rotation");
        }
        if let Some(previous) = previous {
            self.old.lock().unwrap().push(OldKey {
                id: previous.key_id.trim_start_matches("ed25519:").to_owned(),
                public_key: previous.public_key,
                expired_ts: now_ms() + 600_000,
            });
        }
        let published = self.key_id.read().unwrap().clone();
        *self.signing_id.write().unwrap() = published;
        *self.signing_public.write().unwrap() = self.public.read().unwrap().clone();
        Ok(())
    }

    fn old_keys(&self) -> Vec<OldKey> {
        self.old.lock().unwrap().clone()
    }
}

/// Sign a JSON object for `entity_id`, inserting the signature.
pub async fn sign_json(
    signer: &dyn FederationSigner,
    entity_id: &str,
    object: &mut Map<String, Value>,
) -> Result<()> {
    let canonical: ruma::canonical_json::CanonicalJsonObject =
        serde_json::from_value(Value::Object(object.clone()))?;
    let bytes = ruma::signatures::to_canonical_json_string_for_signing(&canonical)?;
    let signature = signer.sign(bytes.as_bytes()).await?;
    let signatures = object
        .entry("signatures")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .context("signatures is not an object")?;
    let entity = signatures
        .entry(entity_id.to_owned())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .context("signature entity is not an object")?;
    entity.insert(signature.key_id, Value::String(signature.signature));
    Ok(())
}

/// Build the `X-Matrix` authorization header for one request.
///
/// `content` is omitted from the signed object when it is an empty object,
/// matching requests whose body is empty.
pub async fn sign_request(
    signer: &dyn FederationSigner,
    origin: &str,
    destination: &str,
    method: &str,
    uri: &str,
    content: &serde_json::Value,
) -> Result<String> {
    let mut value = serde_json::json!({
        "method": method,
        "uri": uri,
        "origin": origin,
        "destination": destination,
    });
    if !content.is_null() {
        value["content"] = content.clone();
    }
    sign_header(signer, value).await
}

/// Build the `X-Matrix` header for a request without a body.
pub async fn sign_request_get(
    signer: &dyn FederationSigner,
    origin: &str,
    destination: &str,
    method: &str,
    uri: &str,
) -> Result<String> {
    let value = serde_json::json!({
        "method": method,
        "uri": uri,
        "origin": origin,
        "destination": destination,
    });
    sign_header(signer, value).await
}

async fn sign_header(signer: &dyn FederationSigner, value: serde_json::Value) -> Result<String> {
    let canonical: ruma::canonical_json::CanonicalJsonObject = serde_json::from_value(value)?;
    let bytes = ruma::signatures::to_canonical_json_string_for_signing(&canonical)?;
    let signature = signer.sign(bytes.as_bytes()).await?;
    let origin = canonical["origin"].as_str().unwrap_or_default();
    let destination = canonical["destination"].as_str().unwrap_or_default();
    Ok(format!(
        "X-Matrix origin=\"{origin}\",destination=\"{destination}\",key=\"{}\",sig=\"{}\"",
        signature.key_id, signature.signature
    ))
}

/// Build and sign `/_matrix/key/v2/server`.
///
/// Every key that may still sign while a rotation is staged is listed as a
/// `verify_key`; `old_verify_keys` only ever holds retired keys, which are
/// valid for events alone.
pub async fn key_document(
    signer: &dyn FederationSigner,
    server_name: &str,
    valid_until_ts: i64,
) -> Result<Value> {
    let mut document = Map::new();
    document.insert("server_name".to_owned(), json!(server_name));
    let mut verify = Map::new();
    for key in signer.verify_keys() {
        verify.insert(key.key_id, json!({"key": B64.encode(key.public_key)}));
    }
    document.insert("verify_keys".to_owned(), Value::Object(verify));
    let mut old = Map::new();
    for key in signer.old_keys() {
        old.insert(
            format!("ed25519:{}", key.id),
            json!({"key": B64.encode(key.public_key), "expired_ts": key.expired_ts}),
        );
    }
    document.insert("old_verify_keys".to_owned(), Value::Object(old));
    document.insert("valid_until_ts".to_owned(), json!(valid_until_ts));
    sign_json(signer, server_name, &mut document).await?;
    Ok(Value::Object(document))
}

#[cfg(test)]
mod tests {
    use axum::{Json, Router};
    use ed25519_dalek::Signer as _;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn file_signer_produces_and_signs_the_key_document() {
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let dir = std::env::temp_dir().join(format!("signer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.pem");
        std::fs::write(
            &path,
            key.to_pkcs8_pem(Default::default()).unwrap().as_bytes(),
        )
        .unwrap();
        let signer = FileSigner::load(&path, "1", &[]).unwrap();

        let document = key_document(&signer, "example.org", 1).await.unwrap();
        let canonical: ruma::canonical_json::CanonicalJsonObject =
            serde_json::from_value(document.clone()).unwrap();
        let bytes = ruma::signatures::to_canonical_json_string_for_signing(&canonical).unwrap();
        let signature = document["signatures"]["example.org"]["ed25519:1"]
            .as_str()
            .unwrap();
        let signature: ruma::serde::Base64 = ruma::serde::Base64::parse(signature).unwrap();
        ruma::signatures::verify_canonical_json_bytes(
            &ruma::SigningKeyAlgorithm::Ed25519,
            &key.verifying_key().to_bytes(),
            signature.as_bytes(),
            bytes.as_bytes(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn remote_signer_fetches_and_caches_its_public_key() {
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let public = key.verifying_key().to_bytes().to_vec();
        let body = json!({"key": B64.encode(&public), "key_id": "ed25519:remote"});
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(0usize));
        let counter = hits.clone();
        let app = Router::new()
            .route(
                "/public_key",
                axum::routing::get(move || {
                    *counter.lock().unwrap() += 1;
                    let body = body.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/sign",
                axum::routing::post(move |Json(request): Json<Value>| {
                    let key = key.clone();
                    async move {
                        let bytes = B64.decode(request["bytes"].as_str().unwrap()).unwrap();
                        let signature = key.sign(&bytes);
                        Json(json!({
                            "key_id": "ed25519:remote",
                            "signature": B64.encode(signature.to_bytes()),
                        }))
                    }
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let signer = RemoteSigner::new(format!("http://{address}"), None, None, None, "1", &[])
            .await
            .unwrap();
        assert_eq!(signer.key_id(), "remote");
        assert_eq!(signer.public_key().await.unwrap(), public);
        // The fetch is cached rather than repeated per document.
        assert_eq!(signer.public_key().await.unwrap(), public);
        assert_eq!(*hits.lock().unwrap(), 1);

        let document = key_document(&signer, "example.org", 1).await.unwrap();
        assert!(document["verify_keys"]["ed25519:remote"].is_object());
    }
}

#[cfg(test)]
mod rotation_tests {
    use ed25519_dalek::pkcs8::EncodePrivateKey;

    use super::*;

    #[tokio::test]
    async fn file_rotation_publishes_then_activates_the_signing_key() {
        let dir = std::env::temp_dir().join(format!("rotate-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.pem");
        std::fs::write(
            &path,
            SigningKey::generate(&mut rand_core::OsRng)
                .to_pkcs8_pem(Default::default())
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let signer = FileSigner::load(&path, "1", &[]).unwrap();
        let before = signer.public_key().await.unwrap();
        let old_signature = signer.sign(b"message").await.unwrap();
        let old_key_id = signer.key_id();
        let material = signer.rotate().await.unwrap();
        assert_ne!(material.key_id, old_key_id);
        assert_ne!(material.public_key, before);

        // Published, but signing still uses the old key.
        let after = signer.public_key().await.unwrap();
        assert_eq!(material.public_key, after);
        let signature = signer.sign(b"message").await.unwrap();
        assert_eq!(signature.key_id, old_signature.key_id);
        verify_signature(&before, b"message", &signature.signature).unwrap();

        // While staged, both the still-signing old key and the new key are
        // verify keys; old_verify_keys stays empty for events.
        let document = key_document(&signer, "example.org", 1).await.unwrap();
        let new_id = material.key_id.trim_start_matches("ed25519:");
        assert!(document["verify_keys"][format!("ed25519:{new_id}")].is_object());
        assert!(document["verify_keys"][format!("ed25519:{old_key_id}")].is_object());
        assert!(document["old_verify_keys"].as_object().unwrap().is_empty());

        signer.activate_rotation().await.unwrap();
        let signature = signer.sign(b"message").await.unwrap();
        assert_eq!(signature.key_id, material.key_id);
        verify_signature(&after, b"message", &signature.signature).unwrap();
        assert!(verify_signature(&after, b"message", &old_signature.signature).is_err());
        let old = signer.old_keys();
        assert_eq!(old.len(), 1);
        assert!(old[0].expired_ts > now_ms());

        // After activation only the new key verifies, and the old key moved to
        // the event-only list.
        let document = key_document(&signer, "example.org", 1).await.unwrap();
        assert_eq!(document["verify_keys"].as_object().unwrap().len(), 1);
        assert!(document["verify_keys"][format!("ed25519:{new_id}")].is_object());
        assert!(document["old_verify_keys"][format!("ed25519:{}", old[0].id)].is_object());
        std::fs::remove_dir_all(dir).ok();
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or_default()
    }
}
