use std::{
    io::Write,
    process::{Command, Output},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use aizen_core::{crypto::server_config, policy::NegotiationPolicy};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn endpoint(policy: NegotiationPolicy) -> (String, String) {
    let (address, pem, _) = counted_endpoint(policy).await;
    (address, pem)
}

async fn counted_endpoint(policy: NegotiationPolicy) -> (String, String, Arc<AtomicUsize>) {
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
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(config);
        while let Ok((socket, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            let _ = acceptor.accept(socket).await;
        }
    });
    (address, pem, accepts)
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

#[tokio::test]
async fn cbom_uses_one_probe_per_target_and_keeps_diagnostics_off_stdout() {
    let (hybrid, _, hybrid_accepts) = counted_endpoint(NegotiationPolicy::HybridRequired).await;
    let (classic, _, classic_accepts) = counted_endpoint(NegotiationPolicy::ClassicOnly).await;
    let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let failed = unavailable.local_addr().unwrap().to_string();
    drop(unavailable);
    let args = |format: &str| {
        vec![
            "scan".into(),
            hybrid.clone(),
            classic.clone(),
            failed.clone(),
            "--format".into(),
            format.into(),
            "--insecure".into(),
            "--fail-on-vulnerable".into(),
        ]
    };

    let json = run(args("json")).await;
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    assert_eq!(hybrid_accepts.load(Ordering::Relaxed), 1);
    assert_eq!(classic_accepts.load(Ordering::Relaxed), 1);

    let cbom = run(args("cbom")).await;
    assert_eq!(cbom.status.code(), Some(1), "{cbom:?}");
    assert_eq!(hybrid_accepts.load(Ordering::Relaxed), 2);
    assert_eq!(classic_accepts.load(Ordering::Relaxed), 2);
    let stderr = String::from_utf8(cbom.stderr).unwrap();
    assert!(
        stderr.contains(&failed) && stderr.contains("TCP connection refused"),
        "{stderr}"
    );
    let bom: serde_json::Value = serde_json::from_slice(&cbom.stdout).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    let properties = bom["metadata"]["properties"].as_array().unwrap();
    for (name, value) in [
        ("aizen:scan:success-count", "2"),
        ("aizen:scan:failure-count", "1"),
    ] {
        assert!(properties
            .iter()
            .any(|p| p["name"] == name && p["value"] == value));
    }
    let components = bom["components"].as_array().unwrap();
    assert_eq!(
        components
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "protocol")
            .count(),
        2
    );
    assert!(components.iter().any(|c| c["name"] == "X25519MLKEM768"));
}

#[cfg(unix)]
#[tokio::test]
async fn cbom_output_failure_returns_cli_error() {
    use std::process::Stdio;
    let (target, _) = endpoint(NegotiationPolicy::HybridRequired).await;
    let result = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aizen"))
            .args(["scan", &target, "--format", "cbom", "--insecure"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(result.status.code(), Some(2), "{result:?}");
    assert!(String::from_utf8(result.stderr)
        .unwrap()
        .contains("CBOM I/O failed"));
}
