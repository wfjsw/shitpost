//! Ed25519-signed JWT access tokens for the Matrix client API.

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
}

pub struct TokenIssuer {
    issuer: String,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl TokenIssuer {
    pub fn from_ed25519_pem(
        issuer: impl Into<String>,
        private_key: &[u8],
        public_key: &[u8],
    ) -> Result<Self, jsonwebtoken::errors::Error> {
        Ok(Self {
            issuer: issuer.into(),
            encoding_key: EncodingKey::from_ed_pem(private_key)?,
            decoding_key: DecodingKey::from_ed_pem(public_key)?,
        })
    }

    pub fn issue(
        &self,
        subject: impl Into<String>,
        lifetime_secs: u64,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| {
            jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidToken)
        })?;
        let claims = Claims {
            sub: subject.into(),
            iss: self.issuer.clone(),
            iat: now,
            exp: now.saturating_add(lifetime_secs),
            jti: id.iter().map(|b| format!("{b:02x}")).collect(),
        };
        encode(&Header::new(Algorithm::EdDSA), &claims, &self.encoding_key)
    }

    pub fn verify(&self, token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[self.issuer.as_str()]);
        Ok(decode::<Claims>(token, &self.decoding_key, &validation)?.claims)
    }
}
