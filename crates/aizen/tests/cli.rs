use std::{
    io::Write,
    process::{Command, Output},
};

use aizen_core::{crypto::server_config, policy::NegotiationPolicy};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn endpoint(policy: NegotiationPolicy) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let pem = certificate.pem();
    let config = server_config(
        policy,
        vec![certificate.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        None,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(config);
        while let Ok((socket, _)) = listener.accept().await {
            let _ = acceptor.accept(socket).await;
        }
    });
    (address, pem)
}

async fn run(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_aizen"))
            .args(args)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn cli_combines_file_and_inline_targets_and_emits_json() {
    let (hybrid, _) = endpoint(NegotiationPolicy::HybridRequired).await;
    let (classic, _) = endpoint(NegotiationPolicy::ClassicOnly).await;
    let path = std::env::temp_dir().join(format!(
        "aizen-{}-{}.txt",
        std::process::id(),
        classic.split_once(':').unwrap().1
    ));
    let mut file = std::fs::File::create_new(&path).unwrap();
    writeln!(file, "# comment\n\n{classic}").unwrap();
    drop(file);

    let output = run(vec![
        "scan".into(),
        hybrid,
        "--file".into(),
        path.to_string_lossy().into_owned(),
        "--format".into(),
        "json".into(),
        "--insecure".into(),
        "--concurrency".into(),
        "2".into(),
        "--fail-on-vulnerable".into(),
    ])
    .await;
    std::fs::remove_file(path).unwrap();

    assert_eq!(output.status.code(), Some(1), "{:?}", output);
    let reports: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports
        .iter()
        .all(|report| report["certificate_trust"] == "unverified"));
    assert!(reports.iter().any(|report| report["risk"] == "hybrid"));
    assert!(reports.iter().any(|report| report["risk"] == "classical"));
}

#[tokio::test]
async fn cli_strict_default_fails_closed_when_ci_requires_evidence() {
    let (hybrid, _) = endpoint(NegotiationPolicy::HybridRequired).await;
    let output = run(vec![
        "scan".into(),
        hybrid,
        "--policy".into(),
        "hybrid-required".into(),
        "--fail-on-vulnerable".into(),
    ])
    .await;
    assert_eq!(output.status.code(), Some(1), "{:?}", output);
    let table = String::from_utf8(output.stdout).unwrap();
    assert!(table.contains("certificate verification failed"), "{table}");
}

#[tokio::test]
async fn gate_cli_exposes_policy_and_resource_controls() {
    let output = run(vec!["gate".into(), "--help".into()]).await;
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    for option in [
        "--upstream",
        "--cert",
        "--key",
        "--upstream-ca",
        "hybrid-required",
        "--max-connections",
        "--read-timeout",
        "--write-timeout",
        "--shutdown-timeout",
    ] {
        assert!(help.contains(option), "missing {option}: {help}");
    }
}

#[tokio::test]
async fn scan_accepts_private_ca_and_prints_compact_certificate_evidence() {
    let (target, pem) = endpoint(NegotiationPolicy::HybridRequired).await;
    let path = std::env::temp_dir().join(format!(
        "aizen-ca-{}-{}.pem",
        std::process::id(),
        target.rsplit_once(':').unwrap().1
    ));
    let mut file = std::fs::File::create_new(&path).unwrap();
    file.write_all(pem.as_bytes()).unwrap();
    drop(file);
    let output = run(vec![
        "scan".into(),
        target,
        "--ca-cert".into(),
        path.to_string_lossy().into_owned(),
        "--fail-on-vulnerable".into(),
    ])
    .await;
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success(), "{output:?}");
    let table = String::from_utf8(output.stdout).unwrap();
    assert!(table.contains("Verified"), "{table}");
    assert!(
        table.contains("EC ") && table.contains("-bit, expires "),
        "{table}"
    );
    assert!(!table.contains("public_key_algorithm_oid"), "{table}");
}

#[tokio::test]
async fn tunnel_cli_exposes_both_modes_and_resource_controls() {
    for (mode, destination) in [("client", "--remote"), ("server", "--target")] {
        let output = run(vec!["tunnel".into(), mode.into(), "--help".into()]).await;
        assert!(output.status.success(), "{output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        for option in [
            destination,
            "--cert",
            "--key",
            "--ca-cert",
            "--max-connections",
            "--connect-timeout",
            "--idle-timeout",
            "--shutdown-timeout",
        ] {
            assert!(help.contains(option), "missing {option}: {help}");
        }
    }
}
