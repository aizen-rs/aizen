//! Server-authenticated TLS ingress for edge services.

use std::fmt;

use rustls::{NamedGroup, ProtocolVersion};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use super::{server_config, HybridServer};
use crate::{
    error::{ConfigError, ProbeError},
    policy::{NegotiationPolicy, PolicyViolation},
};

/// Determines whether an ingress connection may negotiate classical TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressPolicy {
    HybridPreferred,
    HybridRequired,
}

/// Shares a prebuilt TLS configuration for server-authenticated ingress.
pub struct IngressTls {
    acceptor: TlsAcceptor,
    policy: IngressPolicy,
}

/// One accepted ingress connection and the TLS parameters negotiated for it.
pub struct IngressConnection<IO>(TlsStream<IO>);

impl HybridServer {
    /// Configure edge ingress with a server identity and one of the hybrid policies.
    pub fn for_ingress(
        policy: IngressPolicy,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<IngressTls, ConfigError> {
        let negotiation = match policy {
            IngressPolicy::HybridPreferred => NegotiationPolicy::HybridPreferred,
            IngressPolicy::HybridRequired => NegotiationPolicy::HybridRequired,
        };
        Ok(IngressTls {
            acceptor: TlsAcceptor::from(server_config(negotiation, chain, key, None)?),
            policy,
        })
    }
}

impl IngressTls {
    pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> Result<IngressConnection<IO>, ProbeError> {
        let tls = self
            .acceptor
            .accept(io)
            .await
            .map_err(ProbeError::from_tls_io)?;
        let connection = IngressConnection(tls);
        if self.policy == IngressPolicy::HybridRequired
            && (connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
                || connection.named_group() != Some(NamedGroup::X25519MLKEM768))
        {
            return Err(ProbeError::PolicyViolation(
                PolicyViolation::HybridKeyExchangeRequired,
            ));
        }
        Ok(connection)
    }
}

impl<IO> IngressConnection<IO> {
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.0.get_ref().1.protocol_version()
    }

    pub fn named_group(&self) -> Option<NamedGroup> {
        self.0
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    }

    pub fn into_stream(self) -> TlsStream<IO> {
        self.0
    }
}

impl fmt::Debug for IngressTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngressTls")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<IO> fmt::Debug for IngressConnection<IO> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngressConnection")
            .field("protocol_version", &self.protocol_version())
            .field("named_group", &self.named_group())
            .finish_non_exhaustive()
    }
}
