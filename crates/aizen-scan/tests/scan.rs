use std::{num::NonZeroUsize, time::Duration};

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
    (target, roots)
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
