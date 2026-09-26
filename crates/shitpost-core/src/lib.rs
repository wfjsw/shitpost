//! Shared homeserver configuration and Matrix protocol types.

use std::{env, net::SocketAddr};

use anyhow::{Context, Result};
use ruma::OwnedServerName;

pub use ruma;

/// Configuration owned by an independently deployed service.
#[derive(Clone, Debug)]
pub struct Config {
    pub server_name: OwnedServerName,
    pub listen_addr: SocketAddr,
}

impl Config {
    /// Load the common Matrix identity and a service-specific bind address.
    pub fn from_env(bind_variable: &str, default_bind: &str) -> Result<Self> {
        let server_name = env_or_default("SHITPOST_SERVER_NAME", "localhost")?;
        let bind = env_or_default(bind_variable, default_bind)?;
        Self::parse(&server_name, &bind).with_context(|| {
            format!("invalid SHITPOST_SERVER_NAME or {bind_variable} configuration")
        })
    }

    pub fn parse(server_name: &str, listen_addr: &str) -> Result<Self> {
        Ok(Self {
            server_name: server_name
                .try_into()
                .context("invalid Matrix server name")?,
            listen_addr: listen_addr.parse().context("invalid socket address")?,
        })
    }
}

fn env_or_default(name: &str, default: &str) -> Result<String> {
    match env::var(name) {
        Ok(value) => Ok(value),
        Err(env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(error) => Err(error).with_context(|| format!("cannot read {name}")),
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn accepts_matrix_identity_with_port_and_ipv6_bind() {
        let config = Config::parse("example.org:8448", "[::1]:8008").unwrap();
        assert_eq!(config.server_name.as_str(), "example.org:8448");
        assert_eq!(config.listen_addr.port(), 8008);
    }

    #[test]
    fn rejects_urls_and_invalid_bind_addresses() {
        assert!(Config::parse("https://example.org", "127.0.0.1:8008").is_err());
        assert!(Config::parse("example.org", "localhost").is_err());
    }
}
