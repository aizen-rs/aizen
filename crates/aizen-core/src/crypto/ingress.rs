//! Server-authenticated TLS ingress for edge services.

use std::{fmt, sync::Arc};

use rustls::{NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    server::{LazyConfigAcceptor, StartHandshake, TlsStream},
    TlsAcceptor,
};

use super::{server_config_with_client_ca, HybridServer};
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
    config: Arc<ServerConfig>,
    policy: IngressPolicy,
}

/// A parsed ClientHello and the transport on which it arrived.
pub struct PendingIngress<IO>(StartHandshake<IO>);

/// One accepted ingress connection and the TLS parameters negotiated for it.
pub struct IngressConnection<IO>(TlsStream<IO>);

impl HybridServer {
    /// Validate a routed identity and build its TLS configuration.
    pub fn for_named_ingress(
        policy: IngressPolicy,
        name: &str,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<IngressTls, ConfigError> {
        Self::for_named_ingress_with_client_ca(policy, name, chain, key, None)
    }

    /// Validate a routed identity and optionally require a trusted client certificate.
    pub fn for_named_ingress_with_client_ca(
        policy: IngressPolicy,
        name: &str,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        client_ca: Option<Arc<RootCertStore>>,
    ) -> Result<IngressTls, ConfigError> {
        let leaf = chain
            .first()
            .ok_or_else(|| ConfigError::Tls("empty ingress certificate chain".into()))?;
        let name = rustls_pki_types::ServerName::try_from(name)
            .map_err(|error| ConfigError::Tls(error.to_string()))?;
        let parsed =
            rustls::server::ParsedCertificate::try_from(leaf).map_err(super::config_error)?;
        rustls::client::verify_server_name(&parsed, &name).map_err(super::config_error)?;
        for certificate in &chain {
            let (remaining, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref())
                .map_err(|_| ConfigError::Tls("invalid ingress certificate DER".into()))?;
            if !remaining.is_empty() || !parsed.validity().is_valid() {
                return Err(ConfigError::Tls(
                    "ingress certificate is outside its validity period or contains trailing data"
                        .into(),
                ));
            }
        }
        Self::for_ingress_with_client_ca(policy, chain, key, client_ca)
    }

    /// Configure edge ingress with a server identity and one of the hybrid policies.
    pub fn for_ingress(
        policy: IngressPolicy,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<IngressTls, ConfigError> {
        Self::for_ingress_with_client_ca(policy, chain, key, None)
    }

    /// Configure ingress and require client authentication when CA roots are supplied.
    pub fn for_ingress_with_client_ca(
        policy: IngressPolicy,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        client_ca: Option<Arc<RootCertStore>>,
    ) -> Result<IngressTls, ConfigError> {
        let negotiation = match policy {
            IngressPolicy::HybridPreferred => NegotiationPolicy::HybridPreferred,
            IngressPolicy::HybridRequired => NegotiationPolicy::HybridRequired,
        };
        Ok(IngressTls {
            config: server_config_with_client_ca(negotiation, chain, key, client_ca)?,
            policy,
        })
    }
}

impl IngressTls {
    /// Advertise ALPN in negotiation preference order.
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        Arc::make_mut(&mut self.config).alpn_protocols = protocols;
        self
    }

    /// Read the ClientHello before choosing the server configuration.
    pub async fn begin<IO: AsyncRead + AsyncWrite + Unpin>(
        io: IO,
    ) -> Result<PendingIngress<IO>, ProbeError> {
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io)
            .await
            .map(PendingIngress)
            .map_err(ProbeError::from_tls_io)
    }
    pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> Result<IngressConnection<IO>, ProbeError> {
        let tls = TlsAcceptor::from(Arc::clone(&self.config))
            .accept(io)
            .await
            .map_err(ProbeError::from_tls_io)?;
        self.validate(tls)
    }

    fn validate<IO>(&self, tls: TlsStream<IO>) -> Result<IngressConnection<IO>, ProbeError> {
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

impl<IO: AsyncRead + AsyncWrite + Unpin> PendingIngress<IO> {
    pub fn client_hello(&self) -> rustls::server::ClientHello<'_> {
        self.0.client_hello()
    }

    pub async fn accept(self, tls: &IngressTls) -> Result<IngressConnection<IO>, ProbeError> {
        let stream = self
            .0
            .into_stream(Arc::clone(&tls.config))
            .await
            .map_err(ProbeError::from_tls_io)?;
        tls.validate(stream)
    }
}

impl<IO> IngressConnection<IO> {
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.0.get_ref().1.alpn_protocol()
    }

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
