//! Probe-only TLS connections with an explicit certificate trust mode.

use std::{fmt, sync::Arc};

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption,
    },
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;

use super::{
    client_config, config_error, handshake_evidence, provider, versions, HandshakeEvidence,
};
use crate::{
    error::{ConfigError, ProbeError},
    policy::NegotiationPolicy,
};

/// Selects certificate verification for evidence collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVerification {
    Strict,
    SkipCertificateTrust,
}

/// A reusable TLS probe that releases only evidence.
pub struct ProbeTls(TlsConnector);

impl ProbeTls {
    pub fn new(
        policy: NegotiationPolicy,
        roots: RootCertStore,
        verification: ProbeVerification,
    ) -> Result<Self, ConfigError> {
        let config = match verification {
            ProbeVerification::Strict => client_config(policy, roots)?,
            ProbeVerification::SkipCertificateTrust => {
                let provider = provider(policy);
                let verifier = UnverifiedCertificate(provider.signature_verification_algorithms);
                let mut config = ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(versions(policy))
                    .map_err(config_error)?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier))
                    .with_no_client_auth();
                config.resumption = Resumption::disabled();
                Arc::new(config)
            }
        };
        Ok(Self(TlsConnector::from(config)))
    }

    /// Complete the TLS handshake, extract evidence, and release the transport.
    pub async fn inspect<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        name: ServerName<'static>,
        io: IO,
    ) -> Result<HandshakeEvidence, ProbeError> {
        let stream = self
            .0
            .connect(name, io)
            .await
            .map_err(ProbeError::from_tls_io)?;
        handshake_evidence(stream.get_ref().1)
    }
}

impl fmt::Debug for ProbeTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ProbeTls").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct UnverifiedCertificate(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for UnverifiedCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}
