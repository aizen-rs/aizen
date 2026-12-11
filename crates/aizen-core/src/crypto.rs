//! Reusable AWS-LC TLS configurations and evidence from completed handshakes.

mod ingress;
mod probe;

pub use ingress::{IngressConnection, IngressPolicy, IngressTls, PendingIngress};

pub use probe::{ProbeTls, ProbeVerification};

use std::{fmt, sync::Arc};

use rustls::{
    client::Resumption,
    crypto::{aws_lc_rs, CryptoProvider},
    server::{NoServerSessionStorage, WebPkiClientVerifier},
    CipherSuite, ClientConfig, CommonState, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, SupportedProtocolVersion,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{ser::SerializeStruct, Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use x509_parser::{parse_x509_certificate, public_key::PublicKey};

use crate::{
    error::{ConfigError, ProbeError},
    policy::{NegotiationPolicy, PolicyViolation},
};

/// Candidate key exchange groups in preference order.
pub fn key_exchange_groups(policy: NegotiationPolicy) -> &'static [NamedGroup] {
    use NamedGroup::*;
    match policy {
        NegotiationPolicy::HybridPreferred => &[X25519MLKEM768, X25519, secp256r1, secp384r1],
        NegotiationPolicy::HybridRequired => &[X25519MLKEM768],
        NegotiationPolicy::ClassicOnly => &[X25519, secp256r1, secp384r1],
    }
}

fn provider(policy: NegotiationPolicy) -> Arc<CryptoProvider> {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = key_exchange_groups(policy)
        .iter()
        .map(|group| match *group {
            NamedGroup::X25519MLKEM768 => X25519MLKEM768,
            NamedGroup::X25519 => X25519,
            NamedGroup::secp256r1 => SECP256R1,
            NamedGroup::secp384r1 => SECP384R1,
            _ => unreachable!("aizen config only uses AWS-LC groups listed above"),
        })
        .collect();
    Arc::new(provider)
}

fn versions(policy: NegotiationPolicy) -> &'static [&'static SupportedProtocolVersion] {
    if policy == NegotiationPolicy::HybridRequired {
        const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
        TLS13_ONLY
    } else {
        rustls::DEFAULT_VERSIONS
    }
}

fn config_error(error: rustls::Error) -> ConfigError {
    ConfigError::Tls(error.to_string())
}

/// Build a reusable client config with WebPKI verification and no client identity.
pub fn client_config(
    policy: NegotiationPolicy,
    roots: RootCertStore,
) -> Result<Arc<ClientConfig>, ConfigError> {
    build_client(policy, roots, None)
}

fn build_client(
    policy: NegotiationPolicy,
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>, ConfigError> {
    let builder = ClientConfig::builder_with_provider(provider(policy))
        .with_protocol_versions(versions(policy))
        .map_err(config_error)?
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(config_error)?,
        None => builder.with_no_client_auth(),
    };
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// Build a reusable server config. Client roots, when supplied, require mTLS.
pub fn server_config(
    policy: NegotiationPolicy,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Option<RootCertStore>,
) -> Result<Arc<ServerConfig>, ConfigError> {
    server_config_with_client_ca(policy, chain, key, client_roots.map(Arc::new))
}

fn server_config_with_client_ca(
    policy: NegotiationPolicy,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Option<Arc<RootCertStore>>,
) -> Result<Arc<ServerConfig>, ConfigError> {
    let provider = provider(policy);
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions(policy))
        .map_err(config_error)?;
    let builder = match client_roots {
        Some(roots) => builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(roots, provider)
                .build()
                .map_err(|error| ConfigError::ClientVerifier(error.to_string()))?,
        ),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_single_cert(chain, key).map_err(config_error)?;
    config.ignore_client_order = true;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(config))
}

/// Public-key metadata and validity of one peer certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertificateEvidence {
    pub public_key_algorithm_oid: String,
    pub public_key_bits: Option<usize>,
    pub curve_oid: Option<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub signature_algorithm_oid: String,
    pub subject_alt_names: Vec<SubjectAlternativeName>,
}

/// Names as presented by the certificate, without using them as trust assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SubjectAlternativeName {
    Dns(String),
    Ip(std::net::IpAddr),
    Email(String),
    Uri(String),
    DirectoryName(String),
    RegisteredId(String),
    OtherName { oid: String, hex: String },
    X400Address(String),
    EdiPartyName(String),
    Invalid { tag: u32, hex: String },
}

impl SubjectAlternativeName {
    fn from_general_name(name: &x509_parser::extensions::GeneralName<'_>) -> Self {
        use x509_parser::extensions::GeneralName;

        fn hex(bytes: &[u8]) -> String {
            use std::fmt::Write;
            let mut encoded = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                write!(encoded, "{byte:02x}").expect("writing to a string cannot fail");
            }
            encoded
        }

        match name {
            GeneralName::DNSName(value) => Self::Dns((*value).into()),
            GeneralName::RFC822Name(value) => Self::Email((*value).into()),
            GeneralName::URI(value) => Self::Uri((*value).into()),
            GeneralName::DirectoryName(value) => Self::DirectoryName(value.to_string()),
            GeneralName::RegisteredID(oid) => Self::RegisteredId(oid.to_id_string()),
            GeneralName::OtherName(oid, value) => Self::OtherName {
                oid: oid.to_id_string(),
                hex: hex(value),
            },
            GeneralName::X400Address(value) => Self::X400Address(hex(value.data)),
            GeneralName::EDIPartyName(value) => Self::EdiPartyName(hex(value.data)),
            GeneralName::Invalid(tag, value) => Self::Invalid {
                tag: tag.0,
                hex: hex(value),
            },
            GeneralName::IPAddress(value) => match *value {
                [a, b, c, d] => Self::Ip(std::net::Ipv4Addr::new(*a, *b, *c, *d).into()),
                bytes if bytes.len() == 16 => Self::Ip(
                    std::net::Ipv6Addr::from(
                        <[u8; 16]>::try_from(bytes).expect("IPv6 has 16 octets"),
                    )
                    .into(),
                ),
                bytes => Self::Invalid {
                    tag: 7,
                    hex: hex(bytes),
                },
            },
        }
    }
}

impl CertificateEvidence {
    /// A familiar label for common public-key algorithms, or the original OID.
    pub fn public_key_algorithm(&self) -> &str {
        match self.public_key_algorithm_oid.as_str() {
            "1.2.840.113549.1.1.1" => "RSA",
            "1.2.840.113549.1.1.10" => "RSA-PSS",
            "1.2.840.10045.2.1" => "EC",
            "1.3.101.112" => "Ed25519",
            "1.3.101.113" => "Ed448",
            oid => oid,
        }
    }

    fn parse(der: &CertificateDer<'_>, index: usize) -> Result<Self, ProbeError> {
        let (remaining, certificate) = parse_x509_certificate(der.as_ref())
            .map_err(|_| ProbeError::CertificateEvidence { index })?;
        if !remaining.is_empty() {
            return Err(ProbeError::CertificateEvidence { index });
        }
        let key = certificate.public_key();
        let oid = key.algorithm.algorithm.to_id_string();
        let curve_oid = if oid == "1.2.840.10045.2.1" {
            key.algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.as_oid().ok())
                .map(|curve| curve.to_id_string())
        } else {
            None
        };
        let public_key_bits = match (oid.as_str(), curve_oid.as_deref()) {
            (_, Some("1.2.840.10045.3.1.7")) | ("1.3.101.112", _) => Some(256),
            (_, Some("1.3.132.0.34")) => Some(384),
            (_, Some("1.3.132.0.35")) => Some(521),
            ("1.3.101.113", _) => Some(456),
            _ => match key.parsed() {
                Ok(PublicKey::RSA(key)) => {
                    key.modulus
                        .iter()
                        .position(|byte| *byte != 0)
                        .map(|offset| {
                            (key.modulus.len() - offset) * 8
                                - key.modulus[offset].leading_zeros() as usize
                        })
                }
                _ => None,
            },
        };
        Ok(Self {
            public_key_algorithm_oid: oid,
            public_key_bits,
            curve_oid,
            not_before_unix: certificate.validity().not_before.timestamp(),
            not_after_unix: certificate.validity().not_after.timestamp(),
            signature_algorithm_oid: certificate.signature_algorithm.algorithm.to_id_string(),
            subject_alt_names: certificate
                .subject_alternative_name()
                .map_err(|_| ProbeError::CertificateEvidence { index })?
                .map(|extension| {
                    extension
                        .value
                        .general_names
                        .iter()
                        .map(SubjectAlternativeName::from_general_name)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
}

/// Observed TLS values and the presented certificate chain in peer order.
/// This report carries no authorization to use the underlying connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeEvidence {
    protocol_version: u16,
    named_group: Option<u16>,
    cipher_suite: u16,
    peer_certificates: Vec<CertificateEvidence>,
}

impl Serialize for HandshakeEvidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut evidence = serializer.serialize_struct("HandshakeEvidence", 7)?;
        evidence.serialize_field("protocol_version", &self.protocol_version)?;
        evidence.serialize_field("protocol_version_name", &self.protocol_version_name())?;
        evidence.serialize_field("named_group", &self.named_group)?;
        evidence.serialize_field(
            "named_group_name",
            &self.named_group().map(|group| format!("{group:?}")),
        )?;
        evidence.serialize_field("cipher_suite", &self.cipher_suite)?;
        evidence.serialize_field("cipher_suite_name", &format!("{:?}", self.cipher_suite()))?;
        evidence.serialize_field("peer_certificates", &self.peer_certificates)?;
        evidence.end()
    }
}

impl HandshakeEvidence {
    pub fn protocol_version_name(&self) -> &'static str {
        match self.protocol_version() {
            ProtocolVersion::SSLv2 => "SSL 2.0",
            ProtocolVersion::SSLv3 => "SSL 3.0",
            ProtocolVersion::TLSv1_0 => "TLS 1.0",
            ProtocolVersion::TLSv1_1 => "TLS 1.1",
            ProtocolVersion::TLSv1_2 => "TLS 1.2",
            ProtocolVersion::TLSv1_3 => "TLS 1.3",
            _ => "Unknown",
        }
    }

    pub fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version.into()
    }

    pub fn named_group(&self) -> Option<NamedGroup> {
        self.named_group.map(NamedGroup::from)
    }

    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher_suite.into()
    }

    pub fn peer_certificates(&self) -> &[CertificateEvidence] {
        &self.peer_certificates
    }
}

/// Extract evidence from the completed TLS connection, independent of assessment.
pub fn handshake_evidence(connection: &CommonState) -> Result<HandshakeEvidence, ProbeError> {
    if connection.is_handshaking() {
        return Err(ProbeError::IncompleteHandshake);
    }
    let protocol_version = connection
        .protocol_version()
        .ok_or(ProbeError::IncompleteHandshake)?;
    let cipher = connection
        .negotiated_cipher_suite()
        .ok_or(ProbeError::IncompleteHandshake)?;
    let named_group = connection
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    let peer_certificates = connection
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(index, der)| CertificateEvidence::parse(der, index))
        .collect::<Result<_, _>>()?;
    tracing::debug!(?protocol_version, ?named_group, cipher = ?cipher.suite(), "collected TLS evidence");
    Ok(HandshakeEvidence {
        protocol_version: protocol_version.into(),
        named_group: named_group.map(u16::from),
        cipher_suite: cipher.suite().into(),
        peer_certificates,
    })
}

/// Reusable outbound endpoint with private TLS configuration.
pub struct HybridClient(TlsConnector);

/// Reusable inbound endpoint with private TLS configuration.
pub struct HybridServer(TlsAcceptor);

/// Owns exactly the connection that completed WebPKI-authenticated hybrid TLS.
/// The inner stream is released only by consuming this authorization.
///
/// ```compile_fail
/// use aizen_core::crypto::AuthorizedHybridStream;
/// fn rebind<IO>(proof: AuthorizedHybridStream<IO>, other: tokio_rustls::TlsStream<IO>) {
///     let _for_other_connection = AuthorizedHybridStream(other);
///     drop(proof);
/// }
/// ```
pub struct AuthorizedHybridStream<IO>(TlsStream<IO>);

impl HybridClient {
    /// Construct a hybrid TLS client with a client certificate identity.
    pub fn new(
        roots: RootCertStore,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, ConfigError> {
        let config = build_client(NegotiationPolicy::HybridRequired, roots, Some((chain, key)))?;
        Ok(Self(TlsConnector::from(config)))
    }

    /// Verify the server identity and negotiate before authorizing the stream.
    pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        name: ServerName<'static>,
        io: IO,
    ) -> Result<AuthorizedHybridStream<IO>, ProbeError> {
        let stream = self
            .0
            .connect(name, io)
            .await
            .map_err(ProbeError::from_tls_io)?;
        AuthorizedHybridStream::new(stream.into())
    }
}

impl HybridServer {
    /// Construct a hybrid TLS server requiring verified client certificates.
    pub fn new(
        client_roots: RootCertStore,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, ConfigError> {
        let config = server_config(
            NegotiationPolicy::HybridRequired,
            chain,
            key,
            Some(client_roots),
        )?;
        Ok(Self(TlsAcceptor::from(config)))
    }

    /// Verify the client identity and negotiate before authorizing the stream.
    pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
    ) -> Result<AuthorizedHybridStream<IO>, ProbeError> {
        let stream = self.0.accept(io).await.map_err(ProbeError::from_tls_io)?;
        AuthorizedHybridStream::new(stream.into())
    }
}

impl<IO> AuthorizedHybridStream<IO> {
    fn new(stream: TlsStream<IO>) -> Result<Self, ProbeError> {
        let (_, state) = stream.get_ref();
        if state.is_handshaking()
            || state.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || state
                .negotiated_key_exchange_group()
                .map(|group| group.name())
                != Some(NamedGroup::X25519MLKEM768)
        {
            return Err(ProbeError::PolicyViolation(
                PolicyViolation::HybridKeyExchangeRequired,
            ));
        }
        if state
            .peer_certificates()
            .is_none_or(|chain| chain.is_empty())
        {
            return Err(ProbeError::PolicyViolation(
                PolicyViolation::PeerAuthenticationRequired,
            ));
        }
        Ok(Self(stream))
    }

    /// Consume the authorization and release its exact TLS stream.
    pub fn into_stream(self) -> TlsStream<IO> {
        self.0
    }
}

impl fmt::Debug for HybridClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HybridClient")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for HybridServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HybridServer")
            .finish_non_exhaustive()
    }
}

impl<IO> fmt::Debug for AuthorizedHybridStream<IO> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizedHybridStream")
            .finish_non_exhaustive()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for AuthorizedHybridStream<IO> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_read(context, buffer)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for AuthorizedHybridStream<IO> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write(context, bytes)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_flush(context)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_shutdown(context)
    }
}
