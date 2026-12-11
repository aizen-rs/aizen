//! Typed subset of CycloneDX 1.6 used for observed TLS assets.

use std::borrow::Cow;

use rustls::NamedGroup;
use serde::Serialize;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{CertificateEvidence, CertificateTrust, HandshakeEvidence, RiskAssessment, ScanReport};

#[derive(Serialize)]
pub(super) struct Property<'a> {
    name: &'static str,
    value: Cow<'a, str>,
}

impl<'a> Property<'a> {
    pub(super) fn new(name: &'static str, value: impl Into<Cow<'a, str>>) -> Self {
        Self {
            name,
            value: value.into(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Dependency {
    #[serde(rename = "ref")]
    reference: String,
    depends_on: [String; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Component<'a> {
    #[serde(rename = "type")]
    component_type: &'static str,
    #[serde(rename = "bom-ref")]
    reference: String,
    name: &'a str,
    crypto_properties: CryptoProperties<'a>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<Property<'a>>,
}

#[derive(Serialize)]
struct CryptoProperties<'a> {
    #[serde(flatten)]
    kind: Asset,
    #[serde(skip_serializing_if = "Option::is_none")]
    oid: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(tag = "assetType", rename_all = "kebab-case")]
enum Asset {
    Protocol {
        #[serde(rename = "protocolProperties")]
        properties: ProtocolProperties,
    },
    Algorithm {
        #[serde(rename = "algorithmProperties")]
        properties: AlgorithmProperties,
    },
    Certificate {
        #[serde(rename = "certificateProperties")]
        properties: CertificateProperties,
    },
    RelatedCryptoMaterial {
        #[serde(rename = "relatedCryptoMaterialProperties")]
        properties: KeyProperties,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolProperties {
    #[serde(rename = "type")]
    protocol_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'static str>,
    cipher_suites: [CipherSuite; 1],
    crypto_ref_array: Vec<String>,
}

#[derive(Serialize)]
struct CipherSuite {
    name: String,
    identifiers: [String; 1],
}

#[derive(Default, Serialize)]
struct AlgorithmProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    primitive: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    curve: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertificateProperties {
    certificate_format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_valid_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_valid_after: Option<String>,
    subject_public_key_ref: String,
    signature_algorithm_ref: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyProperties {
    #[serde(rename = "type")]
    key_type: &'static str,
    algorithm_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<usize>,
}

impl<'a> Component<'a> {
    fn new(reference: String, name: &'a str, kind: Asset) -> Self {
        Self {
            component_type: "cryptographic-asset",
            reference,
            name,
            crypto_properties: CryptoProperties { kind, oid: None },
            properties: Vec::new(),
        }
    }
}

pub(super) struct Observation<'a> {
    pub(super) components: Vec<Component<'a>>,
    pub(super) dependencies: Option<Dependency>,
}

impl<'a> Observation<'a> {
    pub(super) fn new(
        ordinal: u64,
        report: &ScanReport,
        evidence: &'a HandshakeEvidence,
        risk: RiskAssessment,
        trust: CertificateTrust,
    ) -> Self {
        let prefix = format!("scan-{ordinal}");
        let mut components = Vec::new();
        let mut assets = Vec::new();
        let dependencies = match evidence.named_group() {
            Some(NamedGroup::X25519MLKEM768) => {
                let group = format!("{prefix}:group");
                let x25519 = format!("{prefix}:x25519");
                let mlkem = format!("{prefix}:ml-kem-768");
                for (reference, name, primitive) in [
                    (&group, "X25519MLKEM768", "combiner"),
                    (&x25519, "X25519", "key-agree"),
                    (&mlkem, "ML-KEM-768", "kem"),
                ] {
                    components.push(algorithm(reference.clone(), name, Some(primitive), None));
                }
                assets.push(group.clone());
                Some(Dependency {
                    reference: group,
                    depends_on: [x25519, mlkem],
                })
            }
            Some(group) => {
                if let Some(name) = classical_group_name(group) {
                    let reference = format!("{prefix}:group");
                    components.push(algorithm(reference.clone(), name, Some("key-agree"), None));
                    assets.push(reference);
                }
                None
            }
            None => None,
        };

        for (index, certificate) in evidence.peer_certificates().iter().enumerate() {
            let reference = format!("{prefix}:cert-{index}");
            assets.push(reference.clone());
            components.extend(certificate_assets(reference, certificate));
        }

        let suite = evidence.cipher_suite();
        let debug_name = format!("{suite:?}");
        let suite_name = match debug_name.strip_prefix("TLS13_") {
            Some(suffix) => format!("TLS_{suffix}"),
            None => debug_name,
        };
        let mut protocol = Component::new(
            format!("{prefix}:protocol"),
            "TLS",
            Asset::Protocol {
                properties: ProtocolProperties {
                    protocol_type: "tls",
                    version: evidence.protocol_version_name().strip_prefix("TLS "),
                    cipher_suites: [CipherSuite {
                        name: suite_name,
                        identifiers: [format!("0x{:04X}", u16::from(suite))],
                    }],
                    crypto_ref_array: assets,
                },
            },
        );
        protocol.properties = vec![
            Property::new("aizen:scan:target", report.target.to_string()),
            Property::new(
                "aizen:tls:protocol-version-id",
                format!("0x{:04X}", u16::from(evidence.protocol_version())),
            ),
            Property::new(
                "aizen:risk:assessment",
                match risk {
                    RiskAssessment::Hybrid => "hybrid",
                    RiskAssessment::Classical => "classical",
                    RiskAssessment::Legacy => "legacy",
                    RiskAssessment::Indeterminate => "indeterminate",
                },
            ),
            Property::new(
                "aizen:tls:certificate-trust",
                match trust {
                    CertificateTrust::Verified => "verified",
                    CertificateTrust::Unverified => "unverified",
                },
            ),
        ];
        if let Some(ip) = report.ip {
            protocol
                .properties
                .push(Property::new("aizen:scan:ip", ip.to_string()));
        }
        if let Some(group) = evidence.named_group() {
            protocol.properties.push(Property::new(
                "aizen:tls:named-group-id",
                format!("0x{:04X}", u16::from(group)),
            ));
        }
        components.push(protocol);
        Self {
            components,
            dependencies,
        }
    }
}

fn algorithm<'a>(
    reference: String,
    name: &'a str,
    primitive: Option<&'static str>,
    curve: Option<&'static str>,
) -> Component<'a> {
    Component::new(
        reference,
        name,
        Asset::Algorithm {
            properties: AlgorithmProperties { primitive, curve },
        },
    )
}

fn certificate_assets(reference: String, evidence: &CertificateEvidence) -> [Component<'_>; 4] {
    let key_ref = format!("{reference}:key");
    let algorithm_ref = format!("{reference}:algorithm");
    let mut key_algorithm = algorithm(
        algorithm_ref.clone(),
        evidence.public_key_algorithm(),
        None,
        evidence.curve_oid.as_deref().and_then(curve_name),
    );
    key_algorithm.crypto_properties.oid = Some(&evidence.public_key_algorithm_oid);
    if let Some(oid) = evidence.curve_oid.as_deref() {
        key_algorithm
            .properties
            .push(Property::new("aizen:x509:curve-oid", oid));
    }

    let key = Component::new(
        key_ref.clone(),
        "Certificate public key",
        Asset::RelatedCryptoMaterial {
            properties: KeyProperties {
                key_type: "public-key",
                algorithm_ref,
                size: evidence.public_key_bits,
            },
        },
    );

    let signature_algorithm_ref = format!("{reference}:signature");
    let mut signature = algorithm(
        signature_algorithm_ref.clone(),
        &evidence.signature_algorithm_oid,
        Some("signature"),
        None,
    );
    signature.crypto_properties.oid = Some(&evidence.signature_algorithm_oid);
    let mut certificate = Component::new(
        reference,
        "X.509 certificate",
        Asset::Certificate {
            properties: CertificateProperties {
                certificate_format: "X.509",
                not_valid_before: timestamp(evidence.not_before_unix),
                not_valid_after: timestamp(evidence.not_after_unix),
                subject_public_key_ref: key_ref,
                signature_algorithm_ref,
            },
        },
    );
    if !evidence.subject_alt_names.is_empty() {
        certificate.properties.push(Property::new(
            "aizen:x509:subject-alt-names",
            serde_json::to_string(&evidence.subject_alt_names)
                .expect("typed certificate names are always JSON-serializable"),
        ));
    }
    [key_algorithm, signature, key, certificate]
}

fn classical_group_name(group: NamedGroup) -> Option<&'static str> {
    match group {
        NamedGroup::X25519 => Some("X25519"),
        NamedGroup::secp256r1 => Some("secp256r1"),
        NamedGroup::secp384r1 => Some("secp384r1"),
        _ => None,
    }
}

fn curve_name(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.10045.3.1.7" => Some("secp256r1"),
        "1.3.132.0.34" => Some("secp384r1"),
        "1.3.132.0.35" => Some("secp521r1"),
        _ => None,
    }
}

fn timestamp(unix_seconds: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(unix_seconds)
        .ok()?
        .format(&Rfc3339)
        .ok()
}
