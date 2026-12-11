use std::{num::NonZeroUsize, sync::Arc, time::Duration};

use aizen_core::{crypto::server_config, error::ProbeError, policy::RiskAssessment};
use aizen_scan::{CertificateTrust, NegotiationPolicy, ScanOptions, ScanOutcome, Scanner, Target};
use futures_util::{stream, StreamExt};
use rustls::{NamedGroup, RootCertStore};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn endpoint(policy: NegotiationPolicy, expired: bool) -> (Target, RootCertStore) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
    if expired {
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }
    let cert = params.self_signed(&key).unwrap().der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let config = server_config(
        policy,
        vec![cert],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        None,
    )
    .unwrap();
    (listen(config).await, roots)
}

async fn listen(config: Arc<rustls::ServerConfig>) -> Target {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::parse(&listener.local_addr().unwrap().to_string(), 443).unwrap();
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(config);
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(socket).await;
            });
        }
    });
    target
}

#[tokio::test]
async fn scans_concurrently_and_serializes_evidence_and_failure() {
    let (hybrid, mut roots) = endpoint(NegotiationPolicy::HybridRequired, false).await;
    let hybrid = Target::parse("localhost", hybrid.port()).unwrap();
    let (classic, classic_roots) = endpoint(NegotiationPolicy::ClassicOnly, false).await;
    roots.extend(classic_roots.roots);
    let (untrusted, _) = endpoint(NegotiationPolicy::HybridRequired, false).await;

    let stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let timeout = Target::parse(&stall.local_addr().unwrap().to_string(), 443).unwrap();
    let temporary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused = Target::parse(&temporary.local_addr().unwrap().to_string(), 443).unwrap();
    drop(temporary);

    let scanner = Scanner::new(
        ScanOptions {
            timeout: Duration::from_millis(500),
            concurrency: NonZeroUsize::new(2).unwrap(),
            ..ScanOptions::default()
        },
        roots,
    )
    .unwrap();
    let reports: Vec<_> = scanner
        .scan_many(stream::iter([
            hybrid.clone(),
            classic.clone(),
            untrusted.clone(),
            timeout.clone(),
            refused.clone(),
        ]))
        .collect()
        .await;
    let get = |target: &Target| {
        &reports
            .iter()
            .find(|report| &report.target == target)
            .unwrap()
            .outcome
    };
    assert!(matches!(
        get(&hybrid),
        ScanOutcome::Success {
            risk: RiskAssessment::Hybrid,
            certificate_trust: CertificateTrust::Verified,
            ..
        }
    ));
    assert!(matches!(
        get(&classic),
        ScanOutcome::Success {
            risk: RiskAssessment::Classical,
            ..
        }
    ));
    assert!(matches!(
        get(&untrusted),
        ScanOutcome::Failure {
            error: ProbeError::CertificateVerification(_)
        }
    ));
    assert!(matches!(
        get(&timeout),
        ScanOutcome::Failure {
            error: ProbeError::TlsTimeout
        }
    ));
    assert!(matches!(
        get(&refused),
        ScanOutcome::Failure {
            error: ProbeError::TcpRefused
        }
    ));
    let json = serde_json::to_value(&reports).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 5);
    let successful = json
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["hybrid_protected"] == true)
        .unwrap();
    assert_eq!(
        successful["evidence"]["named_group"],
        u16::from(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(successful["evidence"]["named_group_name"], "X25519MLKEM768");
    assert_eq!(successful["evidence"]["protocol_version_name"], "TLS 1.3");
    assert!(successful["evidence"]["cipher_suite_name"]
        .as_str()
        .unwrap()
        .starts_with("TLS13_"));
    assert_eq!(successful["ip"], "127.0.0.1");
}

#[tokio::test]
async fn strict_and_skip_modes_distinguish_expired_certificates() {
    let (expired, roots) = endpoint(NegotiationPolicy::HybridRequired, true).await;
    let strict = Scanner::new(ScanOptions::default(), roots.clone()).unwrap();
    assert!(matches!(
        strict.scan(expired.clone()).await.outcome,
        ScanOutcome::Failure {
            error: ProbeError::CertificateVerification(_)
        }
    ));
    let insecure = Scanner::new(
        ScanOptions {
            insecure: true,
            ..ScanOptions::default()
        },
        roots,
    )
    .unwrap();
    let report = insecure.scan(expired).await;
    match report.outcome {
        ScanOutcome::Success {
            certificate_trust,
            evidence,
            hybrid_protected,
            ..
        } => {
            assert_eq!(certificate_trust, CertificateTrust::Unverified);
            assert_eq!(evidence.peer_certificates()[0].not_after_unix, 978307200);
            assert!(hybrid_protected);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[tokio::test]
async fn bounds_in_flight_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::parse(&listener.local_addr().unwrap().to_string(), 443).unwrap();
    let scanner = Scanner::new(
        ScanOptions {
            concurrency: NonZeroUsize::new(2).unwrap(),
            timeout: Duration::from_secs(3),
            ..ScanOptions::default()
        },
        RootCertStore::empty(),
    )
    .unwrap();
    let scans = scanner
        .scan_many(stream::iter([target.clone(), target.clone(), target]))
        .collect::<Vec<_>>();
    let observe = async {
        let (first, _) = listener.accept().await.unwrap();
        let (second, _) = listener.accept().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        drop(first);
        let (third, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop((second, third));
    };
    let (reports, ()) = tokio::join!(scans, observe);
    assert_eq!(reports.len(), 3);
}

fn validate_cbom(value: &serde_json::Value) {
    use jsonschema::{Draft, Resource};
    const BASE: &str = "http://cyclonedx.org/schema/";
    let schema =
        serde_json::from_str(include_str!("fixtures/cyclonedx-1.6/bom-1.6.schema.json")).unwrap();
    let validator = jsonschema::options()
        .with_draft(Draft::Draft7)
        .should_validate_formats(true)
        .with_resources(
            [
                (
                    "spdx.schema.json",
                    include_str!("fixtures/cyclonedx-1.6/spdx.schema.json"),
                ),
                (
                    "jsf-0.82.schema.json",
                    include_str!("fixtures/cyclonedx-1.6/jsf-0.82.schema.json"),
                ),
            ]
            .into_iter()
            .map(|(name, raw)| {
                let resource = Resource::from_contents(serde_json::from_str(raw).unwrap()).unwrap();
                (format!("{BASE}{name}"), resource)
            }),
        )
        .build(&schema)
        .unwrap();
    assert!(
        validator.is_valid(value),
        "{:?}",
        validator.iter_errors(value).collect::<Vec<_>>()
    );
}

fn property<'a>(owner: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    owner["properties"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .map(|entry| &entry["value"])
        .unwrap()
}

#[tokio::test]
async fn cbom_maps_real_handshakes_and_validates_offline() {
    use aizen_scan::cbom::CbomWriter;
    use std::collections::HashSet;

    let (hybrid, mut roots) = hybrid_with_rsa_chain().await;
    let (classic, classic_roots) = endpoint(NegotiationPolicy::ClassicOnly, true).await;
    roots.extend(classic_roots.roots);
    let strict = Scanner::new(ScanOptions::default(), roots.clone()).unwrap();
    let relaxed = Scanner::new(
        ScanOptions {
            insecure: true,
            ..ScanOptions::default()
        },
        roots,
    )
    .unwrap();
    let hybrid = strict.scan(hybrid).await;
    let failure = strict.scan(classic.clone()).await;
    let classic = relaxed.scan(classic).await;
    let mut buffer = Vec::new();
    let mut exporter = CbomWriter::new(&mut buffer).unwrap();
    for report in [&hybrid, &failure, &classic, &hybrid] {
        exporter.write_report(report).unwrap();
    }
    exporter.finish().unwrap();

    let bom: serde_json::Value = serde_json::from_slice(&buffer).unwrap();
    validate_cbom(&bom);
    assert_eq!(bom["specVersion"], "1.6");
    assert_eq!(property(&bom["metadata"], "aizen:scan:success-count"), "3");
    assert_eq!(property(&bom["metadata"], "aizen:scan:failure-count"), "1");

    let components = bom["components"].as_array().unwrap();
    let refs: HashSet<_> = components
        .iter()
        .map(|component| component["bom-ref"].as_str().unwrap())
        .collect();
    assert_eq!(refs.len(), components.len());
    for dep in bom["dependencies"].as_array().unwrap() {
        assert!(refs.contains(dep["ref"].as_str().unwrap()));
        for child in dep["dependsOn"].as_array().unwrap() {
            assert!(refs.contains(child.as_str().unwrap()));
        }
    }
    for component in components {
        let crypto = &component["cryptoProperties"];
        for reference in [
            &crypto["relatedCryptoMaterialProperties"]["algorithmRef"],
            &crypto["certificateProperties"]["subjectPublicKeyRef"],
        ]
        .into_iter()
        .filter_map(serde_json::Value::as_str)
        {
            assert!(refs.contains(reference));
        }
        if let Some(assets) = crypto["protocolProperties"]["cryptoRefArray"].as_array() {
            assert!(assets
                .iter()
                .all(|asset| refs.contains(asset.as_str().unwrap())));
        }
    }

    let hybrid_protocol = components
        .iter()
        .find(|c| {
            c["cryptoProperties"]["assetType"] == "protocol"
                && property(c, "aizen:risk:assessment") == "hybrid"
        })
        .unwrap();
    let protocol = &hybrid_protocol["cryptoProperties"]["protocolProperties"];
    assert_eq!(protocol["type"], "tls");
    assert_eq!(protocol["version"], "1.3");
    assert_eq!(
        property(hybrid_protocol, "aizen:tls:named-group-id"),
        "0x11EC"
    );
    assert_eq!(
        property(hybrid_protocol, "aizen:tls:certificate-trust"),
        "verified"
    );
    let chain_refs: Vec<_> = protocol["cryptoRefArray"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|reference| components.iter().find(|c| c["bom-ref"] == *reference))
        .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
        .collect();
    assert_eq!(chain_refs.len(), 2);
    let names: serde_json::Value = serde_json::from_str(
        property(chain_refs[0], "aizen:x509:subject-alt-names")
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        names[0],
        serde_json::json!({"kind": "ip", "value": "127.0.0.1"})
    );
    for (certificate, algorithm_oid, size) in [
        (chain_refs[0], "1.2.840.113549.1.1.1", 2048),
        (chain_refs[1], "1.2.840.10045.2.1", 256),
    ] {
        let signature_ref =
            &certificate["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"];
        let signature = components
            .iter()
            .find(|c| c["bom-ref"] == *signature_ref)
            .unwrap();
        assert_eq!(signature["cryptoProperties"]["oid"], "1.2.840.10045.4.3.2");
        assert_eq!(
            signature["cryptoProperties"]["algorithmProperties"]["primitive"],
            "signature"
        );
        let key_ref =
            &certificate["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"];
        let key = components
            .iter()
            .find(|c| c["bom-ref"] == *key_ref)
            .unwrap();
        let key = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
        assert_eq!(key["size"], size);
        let algorithm = components
            .iter()
            .find(|c| c["bom-ref"] == key["algorithmRef"])
            .unwrap();
        assert_eq!(algorithm["cryptoProperties"]["oid"], algorithm_oid);
        if size == 256 {
            assert_eq!(
                algorithm["cryptoProperties"]["algorithmProperties"]["curve"],
                "secp256r1"
            );
            assert_eq!(
                property(algorithm, "aizen:x509:curve-oid"),
                "1.2.840.10045.3.1.7"
            );
        }
    }
    let classic_protocol = components
        .iter()
        .find(|c| {
            c["cryptoProperties"]["assetType"] == "protocol"
                && property(c, "aizen:risk:assessment") == "classical"
        })
        .unwrap();
    assert_eq!(
        property(classic_protocol, "aizen:tls:certificate-trust"),
        "unverified"
    );
    assert!(components.iter().any(|c| c["name"] == "X25519MLKEM768"
        && c["cryptoProperties"]["algorithmProperties"]["primitive"] == "combiner"));
    assert!(components
        .iter()
        .any(|c| c["cryptoProperties"]["oid"] == "1.2.840.10045.2.1"));
    assert!(components
        .iter()
        .any(
            |c| c["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"]
                .as_u64()
                .unwrap_or_default()
                >= 256
        ));
    assert!(components
        .iter()
        .any(
            |c| c["cryptoProperties"]["certificateProperties"]["notValidAfter"]
                == "2001-01-01T00:00:00Z"
        ));

    let mut empty = Vec::new();
    let mut exporter = CbomWriter::new(&mut empty).unwrap();
    exporter.write_report(&failure).unwrap();
    exporter.finish().unwrap();
    let empty: serde_json::Value = serde_json::from_slice(&empty).unwrap();
    validate_cbom(&empty);
    assert_eq!(empty["components"], serde_json::json!([]));
    assert_eq!(
        property(&empty["metadata"], "aizen:scan:failure-count"),
        "1"
    );
}

async fn hybrid_with_rsa_chain() -> (Target, RootCertStore) {
    let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "CBOM test CA");
    let root = params.self_signed(&root_key).unwrap().der().clone();
    let issuer = rcgen::Issuer::from_params(&params, root_key);
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap()
        .der()
        .clone();
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let config = server_config(
        NegotiationPolicy::HybridRequired,
        vec![leaf, root],
        rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        None,
    )
    .unwrap();
    (listen(config).await, roots)
}

#[tokio::test]
async fn cbom_dependency_budget_accounts_for_records_and_delimiters() {
    use aizen_scan::cbom::{CbomError, CbomWriter};
    let (target, roots) = endpoint(NegotiationPolicy::HybridRequired, false).await;
    let report = Scanner::new(ScanOptions::default(), roots)
        .unwrap()
        .scan(target)
        .await;
    let mut normal = Vec::new();
    let mut writer = CbomWriter::new(&mut normal).unwrap();
    writer.write_report(&report).unwrap();
    writer.finish().unwrap();
    let bom: serde_json::Value = serde_json::from_slice(&normal).unwrap();
    let record_bytes = serde_json::to_vec(&bom["dependencies"][0]).unwrap().len() as u64;
    // The second record would fit on its own but exceeds the limit with the comma.
    let limit = 2 * record_bytes;
    let mut writer = CbomWriter::with_dependency_limit(Vec::new(), limit).unwrap();
    writer.write_report(&report).unwrap();
    assert!(
        matches!(writer.write_report(&report), Err(CbomError::DependencyLimit { limit: actual }) if actual == limit)
    );
    assert!(matches!(writer.finish(), Err(CbomError::WriteFailed)));
}
