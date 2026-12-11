use std::{convert::Infallible, time::Duration};

use aizen_core::{
    crypto::{client_config, server_config, HybridServer, IngressPolicy},
    policy::NegotiationPolicy,
};
use aizen_gate::{Gate, GateLimits, TlsIdentity, VirtualHostConfig};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, client::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use rustls::{NamedGroup, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn identity() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    identity_for("127.0.0.1")
}

fn identity_for(
    name: &str,
) -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec![name.into()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .clone();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    (
        vec![certificate],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        roots,
    )
}

async fn backend(https: bool) -> (String, RootCertStore) {
    let (chain, key, roots) = identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let protocol = if https { "https" } else { "http" };
    let uri = format!("{protocol}://{}", listener.local_addr().unwrap());
    let tls =
        TlsAcceptor::from(server_config(NegotiationPolicy::ClassicOnly, chain, key, None).unwrap());
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if https {
            let socket = tls.accept(socket).await.unwrap();
            assert_eq!(
                socket
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .unwrap()
                    .name(),
                NamedGroup::X25519
            );
            serve_backend(socket).await;
        } else {
            serve_backend(socket).await;
        }
    });
    (uri, roots)
}

async fn serve_backend(
    socket: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
) {
    hyper::server::conn::http1::Builder::new()
        .serve_connection(
            TokioIo::new(socket),
            service_fn(|request: Request<hyper::body::Incoming>| async move {
                assert_eq!(
                    request.uri().path_and_query().unwrap().as_str(),
                    "/echo?q=1"
                );
                assert_eq!(request.headers()["x-aizen-pqc-group"], "X25519MLKEM768");
                assert_eq!(request.headers()["x-forwarded-for"], "127.0.0.1");
                assert!(request.headers().get("x-remove-me").is_none());
                let bytes = request.into_body().collect().await.unwrap().to_bytes();
                Ok::<_, Infallible>(Response::new(Full::new(bytes)))
            }),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn proxies_to_http_and_verified_https_after_hybrid_tls() {
    for https in [false, true] {
        let (upstream, upstream_roots) = backend(https).await;
        let (chain, key, roots) = identity();
        let tls = HybridServer::for_ingress(IngressPolicy::HybridPreferred, chain, key).unwrap();
        let gate = Gate::new(
            tls,
            upstream.parse().unwrap(),
            upstream_roots,
            GateLimits::default(),
        )
        .await
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(gate.serve(listener, async {
            let _ = stopped.await;
        }));

        let stream = TcpStream::connect(address).await.unwrap();
        let client =
            TlsConnector::from(client_config(NegotiationPolicy::HybridRequired, roots).unwrap());
        let tls = client
            .connect("127.0.0.1".try_into().unwrap(), stream)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            NamedGroup::X25519MLKEM768
        );
        let (mut send, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let request = Request::builder()
            .method("POST")
            .uri("/echo?q=1")
            .header("host", "gateway.example")
            .header("x-aizen-pqc-group", "spoof")
            .header("x-forwarded-for", "spoof")
            .header("connection", "x-remove-me")
            .header("x-remove-me", "private")
            .body(Full::new(Bytes::from_static(b"request through gate")))
            .unwrap();
        let result = send.send_request(request).await.unwrap();
        assert_eq!(result.status(), 200);
        assert_eq!(
            result.into_body().collect().await.unwrap().to_bytes(),
            "request through gate"
        );

        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        driver.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn required_ingress_rejects_classical_clients_before_proxying() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", backend.local_addr().unwrap())
        .parse()
        .unwrap();
    let (chain, key, roots) = identity();
    let tls = HybridServer::for_ingress(IngressPolicy::HybridRequired, chain, key).unwrap();
    let gate = Gate::new(tls, upstream, RootCertStore::empty(), GateLimits::default())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(gate.serve(listener, async {
        let _ = stopped.await;
    }));
    let stream = TcpStream::connect(address).await.unwrap();
    let client = TlsConnector::from(client_config(NegotiationPolicy::ClassicOnly, roots).unwrap());
    assert!(client
        .connect("127.0.0.1".try_into().unwrap(), stream)
        .await
        .is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), backend.accept())
            .await
            .is_err()
    );
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn connection_limit_and_shutdown_preserve_in_flight_response() {
    use std::{num::NonZeroUsize, sync::Arc};
    use tokio::sync::Notify;

    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", backend.local_addr().unwrap())
        .parse()
        .unwrap();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let backend_task = {
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        tokio::spawn(async move {
            let (socket, _) = backend.accept().await.unwrap();
            let service = service_fn(|_: Request<hyper::body::Incoming>| async {
                started.notify_one();
                release.notified().await;
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"drained"))))
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        })
    };

    let (chain, key, roots) = identity();
    let ingress = HybridServer::for_ingress(IngressPolicy::HybridRequired, chain, key).unwrap();
    let gate = Gate::new(
        ingress,
        upstream,
        RootCertStore::empty(),
        GateLimits {
            max_connections: NonZeroUsize::MIN,
            ..GateLimits::default()
        },
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let mut server = tokio::spawn(gate.serve(listener, async {
        let _ = stopped.await;
    }));

    let client =
        TlsConnector::from(client_config(NegotiationPolicy::HybridRequired, roots).unwrap());
    let socket = TcpStream::connect(address).await.unwrap();
    let tls = client
        .connect("127.0.0.1".try_into().unwrap(), socket)
        .await
        .unwrap();
    let (mut send, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let request = Request::builder()
        .uri("/")
        .header("host", "gateway.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response_task = tokio::spawn(async move {
        send.send_request(request)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
    });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();

    let second = TcpStream::connect(address).await.unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(75),
            client.connect("127.0.0.1".try_into().unwrap(), second)
        )
        .await
        .is_err(),
        "second client must wait outside the active connection set"
    );

    stop.send(()).unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(75), &mut server)
        .await
        .is_err());
    release.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), response_task)
            .await
            .unwrap()
            .unwrap(),
        "drained"
    );
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    backend_task.await.unwrap();
    driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn preferred_falls_back_and_stalled_upstream_returns_gateway_timeout() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", backend.local_addr().unwrap())
        .parse()
        .unwrap();
    let (chain, key, roots) = identity();
    let ingress = HybridServer::for_ingress(IngressPolicy::HybridPreferred, chain, key).unwrap();
    let gate = Gate::new(
        ingress,
        upstream,
        RootCertStore::empty(),
        GateLimits {
            read_timeout: Duration::from_millis(250),
            ..GateLimits::default()
        },
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(gate.serve(listener, async {
        let _ = stopped.await;
    }));

    let socket = TcpStream::connect(address).await.unwrap();
    let client = TlsConnector::from(client_config(NegotiationPolicy::ClassicOnly, roots).unwrap());
    let tls = client
        .connect("127.0.0.1".try_into().unwrap(), socket)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519
    );
    let (mut send, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let request = Request::builder()
        .uri("/")
        .header("host", "gateway.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(2), send.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), hyper::StatusCode::GATEWAY_TIMEOUT);
    let _ = tokio::time::timeout(Duration::from_secs(1), backend.accept())
        .await
        .unwrap()
        .unwrap();
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    driver.await.unwrap().unwrap();
}

async fn named_backend(body: &'static str) -> hyper::Uri {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(|_| async {
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                body.as_bytes(),
                            ))))
                        }),
                    )
                    .await;
            });
        }
    });
    upstream
}

#[tokio::test]
async fn sni_routes_bind_certificate_policy_and_upstream() {
    let mut configs = Vec::new();
    let mut roots = RootCertStore::empty();
    for (domain, policy) in [
        ("hybrid.example", IngressPolicy::HybridRequired),
        ("classic.example", IngressPolicy::HybridPreferred),
    ] {
        let (chain, key, root) = identity_for(domain);
        roots.extend(root.roots);
        configs.push(VirtualHostConfig {
            domain: domain.into(),
            identity: TlsIdentity { chain, key },
            policy,
            client_ca: None,
            upstream: named_backend(domain).await,
            upstream_roots: RootCertStore::empty(),
        });
    }
    let gate = Gate::from_routes(configs, GateLimits::default())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(gate.serve(listener, async {
        let _ = stopped.await;
    }));

    for (domain, policy) in [
        ("hybrid.example", NegotiationPolicy::HybridRequired),
        ("classic.example", NegotiationPolicy::ClassicOnly),
    ] {
        let connector = TlsConnector::from(client_config(policy, roots.clone()).unwrap());
        let socket = TcpStream::connect(address).await.unwrap();
        let tls = connector
            .connect(domain.try_into().unwrap(), socket)
            .await
            .unwrap();
        let (mut sender, driver) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(driver);
        for (host, status) in [(domain, 200), ("other.example", 421)] {
            let response = sender
                .send_request(
                    Request::builder()
                        .uri("/")
                        .header("host", host)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            if status == 200 {
                assert_eq!(body, domain);
            }
        }
    }
    let classical =
        TlsConnector::from(client_config(NegotiationPolicy::ClassicOnly, roots).unwrap());
    for rejected in ["hybrid.example", "unknown.example", "127.0.0.1"] {
        let socket = TcpStream::connect(address).await.unwrap();
        assert!(classical
            .connect(rejected.try_into().unwrap(), socket)
            .await
            .is_err());
    }
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn identity_replacement_is_atomic_and_existing_connection_stays_routed() {
    let mut routes = Vec::new();
    let mut replacements = Vec::new();
    let mut invalid_replacements = Vec::new();
    let mut roots = RootCertStore::empty();
    let mut original_der = Vec::new();
    let mut updated_der = Vec::new();
    for domain in ["a.example", "b.example"] {
        let (chain, key, trust) = identity_for(domain);
        original_der.push(chain[0].clone());
        roots.extend(trust.roots);
        let (new_chain, new_key, trust) = identity_for(domain);
        updated_der.push(new_chain[0].clone());
        roots.extend(trust.roots);
        let wrong_key = if domain == "b.example" {
            identity_for(domain).1
        } else {
            new_key.clone_key()
        };
        invalid_replacements.push((
            domain.into(),
            TlsIdentity {
                chain: new_chain.clone(),
                key: wrong_key,
            },
        ));
        replacements.push((
            domain.into(),
            TlsIdentity {
                chain: new_chain,
                key: new_key,
            },
        ));
        routes.push(VirtualHostConfig {
            domain: domain.into(),
            identity: TlsIdentity { chain, key },
            policy: IngressPolicy::HybridRequired,
            client_ca: None,
            upstream: named_backend(domain).await,
            upstream_roots: RootCertStore::empty(),
        });
    }
    let gate = Gate::from_routes(routes, GateLimits::default())
        .await
        .unwrap();
    let reload = gate.reload_handle().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(gate.serve(listener, async {
        let _ = stopped.await;
    }));
    let connector =
        TlsConnector::from(client_config(NegotiationPolicy::HybridRequired, roots).unwrap());
    let connect = |name: &'static str| async {
        let stream = TcpStream::connect(address).await.unwrap();
        connector
            .connect(name.try_into().unwrap(), stream)
            .await
            .unwrap()
    };

    let old = connect("a.example").await;
    assert_eq!(
        old.get_ref().1.peer_certificates().unwrap()[0],
        original_der[0]
    );
    assert!(matches!(
        reload.reload_identities(invalid_replacements),
        Err(aizen_gate::ReloadError::Identity { domain, .. }) if domain == "b.example"
    ));
    for (index, domain) in ["a.example", "b.example"].into_iter().enumerate() {
        let current = connect(domain).await;
        assert_eq!(
            current.get_ref().1.peer_certificates().unwrap()[0],
            original_der[index]
        );
    }

    reload.reload_identities(replacements).unwrap();
    for (index, domain) in ["a.example", "b.example"].into_iter().enumerate() {
        let current = connect(domain).await;
        assert_eq!(
            current.get_ref().1.peer_certificates().unwrap()[0],
            updated_der[index]
        );
    }
    let (mut sender, driver) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(old))
        .await
        .unwrap();
    tokio::spawn(driver);
    let reply = sender
        .send_request(
            Request::builder()
                .uri("/")
                .header("host", "a.example")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        reply.into_body().collect().await.unwrap().to_bytes(),
        "a.example"
    );
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn websocket_relays_over_verified_http1_and_drains() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("https://{}", listener.local_addr().unwrap());
    let (chain, key, upstream_roots) = identity();
    let mut backend_tls = server_config(NegotiationPolicy::ClassicOnly, chain, key, None).unwrap();
    std::sync::Arc::make_mut(&mut backend_tls).alpn_protocols =
        vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let backend = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let tls = TlsAcceptor::from(backend_tls).accept(socket).await.unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        let (upgrade_tx, mut upgrades) = tokio::sync::mpsc::channel(1);
        hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(tls),
                service_fn(move |mut request| {
                    assert_eq!(request.headers()["upgrade"], "websocket");
                    assert!(request.headers().get("x-remove-me").is_none());
                    upgrade_tx
                        .try_send(hyper::upgrade::on(&mut request))
                        .unwrap();
                    std::future::ready(Ok::<_, Infallible>(
                        Response::builder()
                            .status(101)
                            .header("connection", "Upgrade")
                            .header("upgrade", "websocket")
                            .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    ))
                }),
            )
            .with_upgrades()
            .await
            .unwrap();
        let mut io = TokioIo::new(upgrades.try_recv().unwrap().await.unwrap());
        let mut bytes = [0; 4];
        io.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");
        io.write_all(b"pong").await.unwrap();
        io.shutdown().await.unwrap();
    });

    let (chain, key, roots) = identity();
    let gate = Gate::new(
        HybridServer::for_ingress(IngressPolicy::HybridRequired, chain, key).unwrap(),
        upstream.parse().unwrap(),
        upstream_roots,
        GateLimits::default(),
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let gate = tokio::spawn(gate.serve(listener, async {
        let _ = stopped.await;
    }));
    let tls = TlsConnector::from(client_config(NegotiationPolicy::HybridRequired, roots).unwrap())
        .connect(
            "127.0.0.1".try_into().unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap();
    let (mut client, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    let driver = tokio::spawn(connection.with_upgrades());
    let mut response = client
        .send_request(
            Request::builder()
                .uri("/socket")
                .header("host", "gateway.example")
                .header("upgrade", "websocket")
                .header("connection", "Upgrade, x-remove-me")
                .header("x-remove-me", "spoof")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 101);
    let mut socket = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
    stop.send(()).unwrap();
    socket.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    socket.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"pong");
    socket.shutdown().await.unwrap();
    driver.await.unwrap().unwrap();
    backend.await.unwrap();
    gate.await.unwrap().unwrap();
}

#[tokio::test]
async fn routed_client_auth_survives_server_identity_reload() {
    use aizen_core::crypto::HybridClient;

    let domain = "mtls.example";
    let (chain, key, mut server_roots) = identity_for(domain);
    let (next_chain, next_key, next_roots) = identity_for(domain);
    server_roots.extend(next_roots.roots);
    let (client_chain, client_key, client_ca) = identity();
    let (other_chain, other_key, _) = identity();
    let trusted = HybridClient::new(server_roots.clone(), client_chain, client_key).unwrap();
    let untrusted = HybridClient::new(server_roots.clone(), other_chain, other_key).unwrap();
    let anonymous =
        TlsConnector::from(client_config(NegotiationPolicy::HybridRequired, server_roots).unwrap());

    let gate = Gate::from_routes(
        vec![VirtualHostConfig {
            domain: domain.into(),
            identity: TlsIdentity { chain, key },
            policy: IngressPolicy::HybridRequired,
            client_ca: Some(std::sync::Arc::new(client_ca)),
            upstream: named_backend("mtls").await,
            upstream_roots: RootCertStore::empty(),
        }],
        GateLimits::default(),
    )
    .await
    .unwrap();
    let reload = gate.reload_handle().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let gate = tokio::spawn(gate.serve(listener, async {
        let _ = stopped.await;
    }));

    for identity in [
        None,
        Some(TlsIdentity {
            chain: next_chain,
            key: next_key,
        }),
    ] {
        if let Some(identity) = identity {
            reload
                .reload_identities(vec![(domain.into(), identity)])
                .unwrap();
        }
        let socket = TcpStream::connect(address).await.unwrap();
        if let Ok(stream) = anonymous.connect(domain.try_into().unwrap(), socket).await {
            assert!(!mtls_request(stream, domain).await);
        }
        let socket = TcpStream::connect(address).await.unwrap();
        if let Ok(stream) = untrusted.connect(domain.try_into().unwrap(), socket).await {
            assert!(!mtls_request(stream.into_stream(), domain).await);
        }
        let stream = trusted
            .connect(
                domain.try_into().unwrap(),
                TcpStream::connect(address).await.unwrap(),
            )
            .await
            .unwrap();
        assert!(mtls_request(stream.into_stream(), domain).await);
    }
    stop.send(()).unwrap();
    gate.await.unwrap().unwrap();
}

async fn mtls_request(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    domain: &str,
) -> bool {
    let (mut sender, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let response = sender
        .send_request(
            Request::builder()
                .uri("/")
                .header("host", domain)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    driver.abort();
    response.is_ok_and(|response| response.status() == 200)
}
