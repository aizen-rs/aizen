//! Negotiation requirements and independent assessment of observed evidence.

use rustls::{NamedGroup, ProtocolVersion};
use serde::Serialize;
use thiserror::Error;

use crate::crypto::HandshakeEvidence;

/// Controls which key exchange groups the TLS configuration offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NegotiationPolicy {
    HybridPreferred,
    HybridRequired,
    ClassicOnly,
}

/// A local check found that a completed connection lacks a required property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyViolation {
    #[error("TLS 1.3 and X25519MLKEM768 are required")]
    HybridKeyExchangeRequired,
    #[error("peer authentication is required")]
    PeerAuthenticationRequired,
}

/// Assessment of the observed connection's key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskAssessment {
    Hybrid,
    Classical,
    Legacy,
    Indeterminate,
}

/// Assesses only recorded handshake evidence.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct RiskPolicy;

impl RiskPolicy {
    /// Assess the observed connection without inferring untested peer capabilities.
    pub fn assess(&self, evidence: &HandshakeEvidence) -> RiskAssessment {
        assess_negotiation(evidence.protocol_version(), evidence.named_group())
    }
}

fn assess_negotiation(version: ProtocolVersion, group: Option<NamedGroup>) -> RiskAssessment {
    match (version, group) {
        (ProtocolVersion::TLSv1_0 | ProtocolVersion::TLSv1_1 | ProtocolVersion::TLSv1_2, _) => {
            RiskAssessment::Legacy
        }
        (ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)) => RiskAssessment::Hybrid,
        (
            ProtocolVersion::TLSv1_3,
            Some(NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1),
        ) => RiskAssessment::Classical,
        _ => RiskAssessment::Indeterminate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_and_missing_or_unrecognized_group() {
        assert_eq!(
            assess_negotiation(ProtocolVersion::TLSv1_2, Some(NamedGroup::X25519)),
            RiskAssessment::Legacy
        );
        assert_eq!(
            assess_negotiation(ProtocolVersion::TLSv1_3, None),
            RiskAssessment::Indeterminate
        );
        assert_eq!(
            assess_negotiation(ProtocolVersion::TLSv1_3, Some(NamedGroup::Unknown(0xff00))),
            RiskAssessment::Indeterminate
        );
    }
}
