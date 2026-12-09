use std::{fmt, net::Ipv6Addr, num::NonZeroU16};

use rustls_pki_types::ServerName;
use serde::Serialize;
use thiserror::Error;

/// A validated TLS host and TCP port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    host: String,
    port: NonZeroU16,
    #[serde(skip)]
    name: ServerName<'static>,
}

#[derive(Debug, Clone, Error)]
#[error("invalid TLS target {0:?}; expected a hostname or IP with an optional port")]
pub struct TargetParseError(String);

impl Target {
    /// Accepts DNS names, IPv4, bare IPv6, and bracketed IPv6 with an optional port.
    pub fn parse(input: &str, default_port: u16) -> Result<Self, TargetParseError> {
        let invalid = || TargetParseError(input.into());
        let (host, port) = if let Some(bracketed) = input.strip_prefix('[') {
            let (host, suffix) = bracketed.split_once(']').ok_or_else(invalid)?;
            host.parse::<Ipv6Addr>().map_err(|_| invalid())?;
            let port = if suffix.is_empty() {
                default_port
            } else {
                suffix
                    .strip_prefix(':')
                    .and_then(|port| port.parse().ok())
                    .ok_or_else(invalid)?
            };
            (host, port)
        } else if input.parse::<Ipv6Addr>().is_ok() {
            (input, default_port)
        } else if let Some((host, port)) = input.split_once(':') {
            (host, port.parse().map_err(|_| invalid())?)
        } else {
            (input, default_port)
        };
        let name = ServerName::try_from(host)
            .map_err(|_| invalid())?
            .to_owned();
        Ok(Self {
            host: host.into(),
            port: NonZeroU16::new(port).ok_or_else(invalid)?,
            name,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port.get()
    }

    pub(crate) fn server_name(&self) -> ServerName<'static> {
        self.name.clone()
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(formatter, "[{}]:{}", self.host, self.port)
        } else {
            write!(formatter, "{}:{}", self.host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hosts_and_handles_ipv6_and_port_precedence() {
        for (input, expected) in [
            ("example.test", "example.test:443"),
            ("example.test:8443", "example.test:8443"),
            ("::1", "[::1]:443"),
            ("[::1]:8443", "[::1]:8443"),
        ] {
            assert_eq!(Target::parse(input, 443).unwrap().to_string(), expected);
        }
        for input in [
            "",
            "https://example.test",
            "example.test:0",
            "[example.test]:443",
            "bad host",
        ] {
            assert!(Target::parse(input, 443).is_err());
        }
    }
}
