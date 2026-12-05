//! Content-addressed media byte store: local files or S3-compatible.
//!
//! Contract: `docs/design/adr-storage-search-push.md`.

use std::path::PathBuf;

use async_trait::async_trait;
use bytes::Bytes;
use object_store::ObjectStore as _;
use shitpost_core::ApiError;

#[async_trait]
pub trait ObjectStore: Send + Sync {
    async fn put(&self, key: &str, bytes: &[u8]) -> Result<(), ApiError>;
    async fn get(&self, key: &str) -> Result<Option<Bytes>, ApiError>;
    async fn delete(&self, key: &str) -> Result<(), ApiError>;
    async fn head(&self, key: &str) -> Result<bool, ApiError>;
}

pub struct LocalStore {
    root: PathBuf,
}

impl LocalStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }
}

#[async_trait]
impl ObjectStore for LocalStore {
    async fn put(&self, key: &str, bytes: &[u8]) -> Result<(), ApiError> {
        let path = self.path(key);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
        }
        tokio::fs::write(&path, bytes)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, ApiError> {
        match tokio::fs::read(self.path(key)).await {
            Ok(bytes) => Ok(Some(Bytes::from(bytes))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(ApiError::internal_error(error.to_string())),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), ApiError> {
        match tokio::fs::remove_file(self.path(key)).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(ApiError::internal_error(error.to_string())),
        }
    }

    async fn head(&self, key: &str) -> Result<bool, ApiError> {
        Ok(tokio::fs::metadata(self.path(key)).await.is_ok())
    }
}

pub struct S3Store {
    inner: object_store::aws::AmazonS3,
}

impl S3Store {
    pub fn from_env() -> anyhow::Result<Self> {
        let env =
            |name: &str| std::env::var(name).map_err(|_| anyhow::anyhow!("{name} must be set"));
        let mut builder = object_store::aws::AmazonS3Builder::from_env()
            .with_bucket_name(env("SHITPOST_OBJECT_STORE_BUCKET")?)
            .with_region(env("SHITPOST_OBJECT_STORE_REGION")?);
        if let Ok(endpoint) = std::env::var("SHITPOST_OBJECT_STORE_ENDPOINT") {
            builder = builder.with_endpoint(endpoint);
        }
        if let (Ok(key), Ok(secret)) = (
            std::env::var("SHITPOST_OBJECT_STORE_ACCESS_KEY_ID"),
            std::env::var("SHITPOST_OBJECT_STORE_SECRET_ACCESS_KEY"),
        ) {
            builder = builder
                .with_access_key_id(key)
                .with_secret_access_key(secret);
        }
        Ok(Self {
            inner: builder.build()?,
        })
    }
}

fn path(key: &str) -> object_store::path::Path {
    object_store::path::Path::from(key)
}

#[async_trait]
impl ObjectStore for S3Store {
    async fn put(&self, key: &str, bytes: &[u8]) -> Result<(), ApiError> {
        self.inner
            .put(&path(key), bytes.to_vec().into())
            .await
            .map(|_| ())
            .map_err(|error| ApiError::internal_error(error.to_string()))
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, ApiError> {
        match self.inner.get(&path(key)).await {
            Ok(result) => result
                .bytes()
                .await
                .map(Some)
                .map_err(|error| ApiError::internal_error(error.to_string())),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(error) => Err(ApiError::internal_error(error.to_string())),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), ApiError> {
        match self.inner.delete(&path(key)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(ApiError::internal_error(error.to_string())),
        }
    }

    async fn head(&self, key: &str) -> Result<bool, ApiError> {
        match self.inner.head(&path(key)).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(error) => Err(ApiError::internal_error(error.to_string())),
        }
    }
}

pub fn from_env(local_root: PathBuf) -> anyhow::Result<std::sync::Arc<dyn ObjectStore>> {
    match std::env::var("SHITPOST_OBJECT_STORE").as_deref() {
        Ok("s3") => Ok(std::sync::Arc::new(S3Store::from_env()?)),
        _ => Ok(std::sync::Arc::new(LocalStore::new(local_root))),
    }
}

pub fn content_key(sha256: &str) -> String {
    format!("objects/{}/{}/{}", &sha256[..2], &sha256[2..4], sha256)
}

pub fn thumbnail_key(media_id: &str, width: u32, height: u32, method: &str) -> String {
    format!("thumbnails/{media_id}/{width}x{height}-{method}")
}
