//! Structured configuration and probe failures.

use serde::Serialize;
use thiserror::Error;

/// Failure to build a TLS configuration with the supplied trust or identity.
#[derive(Debug, Clone, Error, Serialize)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("TLS configuration failed: {0}")]
    Tls(String),
    #[error("client certificate verifier configuration failed: {0}")]
    ClientVerifier(String),
}

/// Failure to obtain or authorize handshake evidence.
#[derive(Debug, Clone, Error, Serialize)]
#[non_exhaustive]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum ProbeError {
    #[error("DNS resolution timed out")]
    DnsTimeout,
    #[error("DNS resolution failed: {0}")]
    DnsResolution(String),
    #[error("TCP connection timed out")]
    TcpTimeout,
    #[error("TCP connection refused")]
    TcpRefused,
    #[error("TCP connection failed: {0}")]
    TcpConnection(String),
    #[error("TLS handshake timed out")]
    TlsTimeout,
    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),
    #[error("peer certificate verification failed: {0}")]
    CertificateVerification(String),
    #[error("certificate {index} in the peer chain could not be parsed")]
    CertificateEvidence { index: usize },
    #[error("TLS handshake evidence is unavailable")]
    IncompleteHandshake,
    #[error("negotiated connection violates policy: {0}")]
    PolicyViolation(crate::policy::PolicyViolation),
}

impl ProbeError {
    /// Classify an error returned while connecting a TCP socket.
    pub fn from_tcp_io(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::TimedOut => Self::TcpTimeout,
            std::io::ErrorKind::ConnectionRefused => Self::TcpRefused,
            _ => Self::TcpConnection(error.to_string()),
        }
    }

    /// Classify the local TLS failure reported by tokio-rustls.
    pub fn from_tls_io(error: std::io::Error) -> Self {
        match error
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented) => {
                Self::CertificateVerification(error.to_string())
            }
            _ if error.kind() == std::io::ErrorKind::TimedOut => Self::TlsTimeout,
            _ => Self::TlsHandshake(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProbeError;
    use std::io;

    #[test]
    fn tcp_timeout_maps_to_tcp_timeout() {
        let error = ProbeError::from_tcp_io(io::Error::from(io::ErrorKind::TimedOut));
        assert!(matches!(error, ProbeError::TcpTimeout));
    }

    #[test]
    fn tcp_refused_maps_to_tcp_refused() {
        let error = ProbeError::from_tcp_io(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert!(matches!(error, ProbeError::TcpRefused));
    }

    #[test]
    fn other_tcp_errors_keep_their_message() {
        let error =
            ProbeError::from_tcp_io(io::Error::new(io::ErrorKind::AddrInUse, "address in use"));
        assert!(
            matches!(error, ProbeError::TcpConnection(message) if message.contains("address in use"))
        );
    }
}
