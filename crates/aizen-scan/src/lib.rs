//! Bounded asynchronous TLS probes for explicitly supplied endpoints.

mod dns;
mod target;

pub use aizen_core::{
    crypto::{CertificateEvidence, HandshakeEvidence},
    error::{ConfigError, ProbeError},
    policy::{NegotiationPolicy, RiskAssessment},
};
pub use target::{Target, TargetParseError};

use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    time::Duration,
};

use aizen_core::{
    crypto::{ProbeTls, ProbeVerification},
    policy::RiskPolicy,
};
use dns::Resolver;
use futures_util::{Stream, StreamExt};
use rustls::RootCertStore;
use serde::Serialize;
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};

/// Scanner limits and negotiation preferences. The timeout applies to each network phase.
#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    pub policy: NegotiationPolicy,
    pub insecure: bool,
    pub timeout: Duration,
    pub concurrency: NonZeroUsize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            policy: NegotiationPolicy::HybridPreferred,
            insecure: false,
            timeout: Duration::from_secs(5),
            concurrency: NonZeroUsize::new(16).unwrap(),
        }
    }
}

/// Local certificate identity verification applied to a successful handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateTrust {
    Verified,
    Unverified,
}

/// Evidence or the exact failed stage of a probe.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScanOutcome {
    Success {
        evidence: HandshakeEvidence,
        risk: RiskAssessment,
        hybrid_protected: bool,
        certificate_trust: CertificateTrust,
    },
    Failure {
        error: ProbeError,
    },
}

/// Report for one input. The IP is the successful or last attempted socket address.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub target: Target,
    pub ip: Option<IpAddr>,
    #[serde(flatten)]
    pub outcome: ScanOutcome,
}

impl ScanReport {
    /// CI requires affirmative evidence of hybrid key exchange.
    pub fn has_hybrid_evidence(&self) -> bool {
        matches!(
            self.outcome,
            ScanOutcome::Success {
                hybrid_protected: true,
                ..
            }
        )
    }
}

/// Failure to initialize scanner limits or TLS configuration.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ScanConfigError {
    #[error("concurrency exceeds the supported maximum of {0}")]
    ConcurrencyLimit(usize),
    #[error(transparent)]
    Tls(#[from] ConfigError),
}

/// Reuses one TLS configuration across a stream of independent probes.
#[derive(Debug)]
pub struct Scanner {
    options: ScanOptions,
    tls: ProbeTls,
    resolver: Resolver,
}

impl Scanner {
    pub fn new(options: ScanOptions, roots: RootCertStore) -> Result<Self, ScanConfigError> {
        if options.concurrency.get() > Semaphore::MAX_PERMITS {
            return Err(ScanConfigError::ConcurrencyLimit(Semaphore::MAX_PERMITS));
        }
        let verification = if options.insecure {
            ProbeVerification::SkipCertificateTrust
        } else {
            ProbeVerification::Strict
        };
        let tls = ProbeTls::new(options.policy, roots, verification)?;
        Ok(Self {
            options,
            tls,
            resolver: Resolver::new(options.concurrency.get()),
        })
    }

    /// Run one probe and retain the attempted IP if a later network stage fails.
    pub async fn scan(&self, target: Target) -> ScanReport {
        let mut ip = None;
        let outcome = match self.probe(&target, &mut ip).await {
            Ok(evidence) => {
                let risk = RiskPolicy.assess(&evidence);
                ScanOutcome::Success {
                    evidence,
                    risk,
                    hybrid_protected: risk == RiskAssessment::Hybrid,
                    certificate_trust: if self.options.insecure {
                        CertificateTrust::Unverified
                    } else {
                        CertificateTrust::Verified
                    },
                }
            }
            Err(error) => {
                tracing::debug!(%target, ?ip, %error, "TLS probe failed");
                ScanOutcome::Failure { error }
            }
        };
        ScanReport {
            target,
            ip,
            outcome,
        }
    }

    /// Poll at most the configured number of probes and yield completion-order results.
    pub fn scan_many<'a, S>(&'a self, targets: S) -> impl Stream<Item = ScanReport> + 'a
    where
        S: Stream<Item = Target> + 'a,
    {
        targets
            .map(move |target| self.scan(target))
            .buffer_unordered(self.options.concurrency.get())
    }

    async fn probe(
        &self,
        target: &Target,
        ip: &mut Option<IpAddr>,
    ) -> Result<HandshakeEvidence, ProbeError> {
        let limit = self.options.timeout;
        let addresses = timeout(limit, self.resolver.resolve(target))
            .await
            .map_err(|_| ProbeError::DnsTimeout)??;
        let socket = timeout(limit, connect(addresses, ip))
            .await
            .map_err(|_| ProbeError::TcpTimeout)??;
        timeout(limit, self.tls.inspect(target.server_name(), socket))
            .await
            .map_err(|_| ProbeError::TlsTimeout)?
    }
}

async fn connect(
    addresses: impl Iterator<Item = SocketAddr>,
    ip: &mut Option<IpAddr>,
) -> Result<TcpStream, ProbeError> {
    let mut last_error = None;
    for address in addresses {
        *ip = Some(address.ip());
        match TcpStream::connect(address).await {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.map_or_else(
        || ProbeError::DnsResolution("no addresses returned".into()),
        ProbeError::from_tcp_io,
    ))
}
