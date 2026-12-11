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
        "--upstream-dns-ttl",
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

#[cfg(unix)]
#[tokio::test]
async fn gate_sighup_reloads_valid_pem_and_keeps_old_identity_on_failure() {
    use aizen_core::crypto::client_config;
    use std::{net::SocketAddr, process::Stdio, time::Duration};
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::TcpStream,
        process::Command,
    };
    use tokio_rustls::TlsConnector;

    let dir = tempfile::tempdir().unwrap();
    let cert_file = dir.path().join("cert.pem");
    let key_file = dir.path().join("key.pem");
    let config_file = dir.path().join("gate.toml");
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    std::fs::write(&config_file, format!(
        "[[routes]]\ndomain = \"gate.example\"\ncert = \"cert.pem\"\nkey = \"key.pem\"\npolicy = \"hybrid-required\"\nupstream = \"http://{}\"\n",
        target.local_addr().unwrap()
    )).unwrap();

    let make_identity = || {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["gate.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert, key.serialize_pem())
    };
    let (old_cert, old_key) = make_identity();
    let (new_cert, new_key) = make_identity();
    std::fs::write(&cert_file, old_cert.pem()).unwrap();
    std::fs::write(&key_file, old_key).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_aizen"))
        .args(["gate", "--listen", "127.0.0.1:0", "--config"])
        .arg(&config_file)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap().to_string();
    let mut diagnostics = BufReader::new(child.stderr.take().unwrap()).lines();
    let listen = tokio::time::timeout(Duration::from_secs(5), diagnostics.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let address: SocketAddr = listen
        .strip_prefix("aizen gate listening on ")
        .expect(&listen)
        .parse()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in [&old_cert, &new_cert] {
        roots.add(cert.der().clone()).unwrap();
    }
    let connector =
        TlsConnector::from(client_config(NegotiationPolicy::HybridRequired, roots).unwrap());
    let connect = || async {
        let stream = TcpStream::connect(address).await.unwrap();
        connector
            .connect("gate.example".try_into().unwrap(), stream)
            .await
            .unwrap()
    };
    let peer_cert = |tls: &tokio_rustls::client::TlsStream<TcpStream>| {
        tls.get_ref().1.peer_certificates().unwrap()[0].clone()
    };
    assert_eq!(peer_cert(&connect().await), *old_cert.der());

    std::fs::write(&cert_file, new_cert.pem()).unwrap();
    assert!(Command::new("kill")
        .args(["-HUP", &pid])
        .status()
        .await
        .unwrap()
        .success());
    let rejected = tokio::time::timeout(Duration::from_secs(5), diagnostics.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        rejected.contains("TLS identity reload rejected"),
        "{rejected}"
    );
    assert_eq!(peer_cert(&connect().await), *old_cert.der());

    std::fs::write(&key_file, new_key).unwrap();
    assert!(Command::new("kill")
        .args(["-HUP", &pid])
        .status()
        .await
        .unwrap()
        .success());
    let accepted = tokio::time::timeout(Duration::from_secs(5), diagnostics.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(accepted.contains("TLS identities reloaded"), "{accepted}");
    assert_eq!(peer_cert(&connect().await), *new_cert.der());

    assert!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .await
        .unwrap()
        .success());
    assert!(tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap()
        .success());
}

#[tokio::test]
async fn sarif_reports_tls_findings_and_probe_failures_without_reprobing() {
    let (hybrid, _, hybrid_count) = counted_endpoint(NegotiationPolicy::HybridRequired).await;
    let (classic, _, classic_count) = counted_endpoint(NegotiationPolicy::ClassicOnly).await;
    let failed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let failing_address = failed.local_addr().unwrap().to_string();
    let failure = tokio::spawn(async move {
        drop(failed.accept().await.unwrap());
    });
    let output = run(vec![
        "scan".into(),
        hybrid,
        classic.clone(),
        failing_address.clone(),
        "--insecure".into(),
        "--format".into(),
        "sarif".into(),
        "--fail-on-vulnerable".into(),
    ])
    .await;
    failure.await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(hybrid_count.load(Ordering::Relaxed), 1);
    assert_eq!(classic_count.load(Ordering::Relaxed), 1);
    let sarif: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "aizen");
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().any(
        |finding| finding["ruleId"] == "AIZEN001" && finding["properties"]["target"] == classic
    ));
    assert!(results.iter().any(|finding| finding["ruleId"] == "AIZEN004"
        && finding["properties"]["target"] == failing_address));
}
