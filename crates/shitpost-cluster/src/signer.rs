//! Federation signing backends.

use std::sync::Arc;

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

#[async_trait]
pub trait FederationSigner: Send + Sync {
    fn key_id(&self) -> &str;
    async fn sign(&self, bytes: &[u8]) -> Result<Signature>;
    async fn public_key(&self) -> Result<Vec<u8>>;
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
        )?)),
        shitpost_core::cluster::SignerKind::Kms => Ok(Arc::new(
            KmsSigner::new(
                config.kms_key_id.clone().context("KMS key id is not set")?,
                config.kms_region.clone().context("KMS region is not set")?,
                &config.key_id,
            )
            .await?,
        )),
        shitpost_core::cluster::SignerKind::Remote => Ok(Arc::new(RemoteSigner::new(
            config
                .remote_url
                .clone()
                .context("remote signer URL is not set")?,
            config.remote_ca.as_deref(),
            node_cert,
            node_key,
            &config.key_id,
        )?)),
    }
}

struct FileSigner {
    key: SigningKey,
    key_id: String,
}

impl FileSigner {
    fn load(path: &std::path::Path, key_id: &str) -> Result<Self> {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("read signer key {}", path.display()))?;
        let key = SigningKey::from_pkcs8_pem(&pem).context("decode signer PKCS#8 key")?;
        Ok(Self {
            key,
            key_id: key_id.to_owned(),
        })
    }
}

#[async_trait]
impl FederationSigner for FileSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn sign(&self, bytes: &[u8]) -> Result<Signature> {
        use ed25519_dalek::Signer as _;
        Ok(Signature {
            key_id: format!("ed25519:{}", self.key_id),
            signature: B64.encode(self.key.sign(bytes).to_bytes()),
        })
    }

    async fn public_key(&self) -> Result<Vec<u8>> {
        Ok(self.key.verifying_key().to_bytes().to_vec())
    }
}

struct KmsSigner {
    client: aws_sdk_kms::Client,
    key_arn: String,
    key_id: String,
}

impl KmsSigner {
    async fn new(key_arn: String, region: String, key_id: &str) -> Result<Self> {
        let shared = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let region = aws_sdk_kms::config::Region::new(region);
        let config = aws_sdk_kms::config::Builder::from(&shared)
            .region(region)
            .build();
        Ok(Self {
            client: aws_sdk_kms::Client::from_conf(config),
            key_arn,
            key_id: key_id.to_owned(),
        })
    }
}

#[async_trait]
impl FederationSigner for KmsSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn sign(&self, bytes: &[u8]) -> Result<Signature> {
        let response = self
            .client
            .sign()
            .key_id(&self.key_arn)
            .message(aws_sdk_kms::primitives::Blob::new(bytes))
            .message_type(aws_sdk_kms::types::MessageType::Raw)
            .signing_algorithm(aws_sdk_kms::types::SigningAlgorithmSpec::Ed25519Sha512)
            .send()
            .await
            .context("KMS sign")?;
        let signature = response.signature().context("KMS returned no signature")?;
        Ok(Signature {
            key_id: format!("ed25519:{}", self.key_id),
            signature: B64.encode(signature.as_ref()),
        })
    }

    async fn public_key(&self) -> Result<Vec<u8>> {
        let response = self
            .client
            .get_public_key()
            .key_id(&self.key_arn)
            .send()
            .await
            .context("KMS get_public_key")?;
        let der = response
            .public_key()
            .context("KMS returned no public key")?;
        let key = VerifyingKey::from_public_key_der(der.as_ref())
            .context("KMS public key is not an Ed25519 SPKI")?;
        Ok(key.to_bytes().to_vec())
    }
}

struct RemoteSigner {
    client: reqwest::Client,
    url: String,
    key_id: String,
}

impl RemoteSigner {
    fn new(
        url: String,
        ca: Option<&std::path::Path>,
        node_cert: Option<&std::path::Path>,
        node_key: Option<&std::path::Path>,
        key_id: &str,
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
        Ok(Self {
            client: builder.build()?,
            url: url.trim_end_matches('/').to_owned(),
            key_id: key_id.to_owned(),
        })
    }
}

#[async_trait]
impl FederationSigner for RemoteSigner {
    fn key_id(&self) -> &str {
        &self.key_id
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
        let response: Value = self
            .client
            .get(format!("{}/public-key", self.url))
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
        Ok(B64.decode(key)?)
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

/// Build and sign `/_matrix/key/v2/server`.
pub async fn key_document(
    signer: &dyn FederationSigner,
    server_name: &str,
    old_keys: &[(String, String)],
    valid_until_ts: i64,
) -> Result<Value> {
    let public = B64.encode(signer.public_key().await?);
    let mut document = Map::new();
    document.insert("server_name".to_owned(), json!(server_name));
    document.insert(
        "verify_keys".to_owned(),
        json!({ format!("ed25519:{}", signer.key_id()): { "key": public } }),
    );
    let mut old = Map::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    for (key_id, public) in old_keys {
        old.insert(
            format!("ed25519:{key_id}"),
            json!({"key": public, "expired_ts": now}),
        );
    }
    document.insert("old_verify_keys".to_owned(), Value::Object(old));
    document.insert("valid_until_ts".to_owned(), json!(valid_until_ts));
    sign_json(signer, server_name, &mut document).await?;
    Ok(Value::Object(document))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::pkcs8::EncodePrivateKey;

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
        let signer = FileSigner::load(&path, "1").unwrap();

        let document = key_document(&signer, "example.org", &[], 1).await.unwrap();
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
}
