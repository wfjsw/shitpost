//! Region-prefixed bearer tokens.
//!
//! The prefix is a routing hint only: the token row remains authoritative.

use sha2::{Digest, Sha256};

/// Token classes that carry a routing prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Access,
    Refresh,
    Login,
}

impl TokenKind {
    pub fn sigil(self) -> &'static str {
        match self {
            Self::Access => "syt",
            Self::Refresh => "syr",
            Self::Login => "syl",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "syt" => Some(Self::Access),
            "syr" => Some(Self::Refresh),
            "syl" => Some(Self::Login),
            _ => None,
        }
    }
}

/// `syt_<region>_<body>`.
pub fn mint(kind: TokenKind, region: &str, body: &str) -> String {
    format!("{}_{}_{}", kind.sigil(), region, body)
}

/// `(kind, region, rest)` when the token has a valid prefix.
pub fn parse(token: &str) -> Option<(TokenKind, &str, &str)> {
    let (sigil, rest) = token.split_once('_')?;
    let kind = TokenKind::parse(sigil)?;
    let (region, rest) = rest.split_once('_')?;
    if region.is_empty()
        || region.len() > 32
        || !region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return None;
    }
    (!rest.is_empty()).then_some((kind, region, rest))
}

/// Stable lookup key for legacy (unprefixed) tokens.
pub fn hash(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_round_trip() {
        let token = mint(TokenKind::Access, "fra1", "abc123");
        assert_eq!(token, "syt_fra1_abc123");
        assert_eq!(parse(&token), Some((TokenKind::Access, "fra1", "abc123")));
        assert_eq!(parse("opaque-token"), None);
        assert_eq!(parse("syt_BAD_REGION_abc"), None);
        assert_eq!(parse("syt_fra1_"), None);
    }
}
