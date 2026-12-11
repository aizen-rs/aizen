use std::{net::SocketAddr, num::NonZeroUsize, time::Duration};

use aizen_core::{
    crypto::{client_config, HybridClient, HybridServer},
    policy::NegotiationPolicy,
};
use aizen_tunnel::{Tunnel, TunnelLimits};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;

fn identity() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .clone();
    let mut roots = RootCertStore::empty();
    roots.add(leaf.clone()).unwrap();
    (
        vec![leaf],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        roots,
    )
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Running {
    async fn start(tunnel: Tunnel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(tunnel.serve(listener, async {
            let _ = stopped.await;
        }));
        Self { addr, stop, task }
    }

    async fn finish(self) {
        self.stop.send(()).unwrap();
        timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

async fn server(
    backend: &TcpListener,
    client_roots: RootCertStore,
    limits: TunnelLimits,
) -> (Running, RootCertStore) {
    let (chain, key, roots) = identity();
    let endpoint = HybridServer::new(client_roots, chain, key).unwrap();
    let tunnel = Tunnel::server(endpoint, &backend.local_addr().unwrap().to_string(), limits)
        .await
        .unwrap();
    (Running::start(tunnel).await, roots)
}

async fn client(endpoint: HybridClient, remote: SocketAddr, limits: TunnelLimits) -> Running {
    let tunnel = Tunnel::client(
        endpoint,
        "127.0.0.1".try_into().unwrap(),
        &remote.to_string(),
        limits,
    )
    .await
    .unwrap();
    Running::start(tunnel).await
}

#[tokio::test]
async fn transfers_bidirectional_bytes_and_drains_after_stop() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (chain, key, client_roots) = identity();
    let limits = TunnelLimits::default();
    let (server, server_roots) = server(&backend, client_roots, limits).await;
    let client = client(
        HybridClient::new(server_roots, chain, key).unwrap(),
        server.addr,
        limits,
    )
    .await;
    let mut local = TcpStream::connect(client.addr).await.unwrap();
    let (mut target, _) = timeout(Duration::from_secs(2), backend.accept())
        .await
        .unwrap()
        .unwrap();

    let (client_stop, client_task) = (client.stop, client.task);
    let (server_stop, server_task) = (server.stop, server.task);
    timeout(Duration::from_secs(2), async {
        target.write_all(b"banner").await.unwrap();
        let mut banner = [0; 6];
        local.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
        client_stop.send(()).unwrap();
        server_stop.send(()).unwrap();
        local.write_all(b"request").await.unwrap();
        local.shutdown().await.unwrap();

        let mut request = Vec::new();
        target.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        target.write_all(b"response").await.unwrap();
        target.shutdown().await.unwrap();
        let mut response = Vec::new();
        local.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        client_task.await.unwrap().unwrap();
        server_task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_pure_classical_before_opening_target() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, _, client_roots) = identity();
    let (server, roots) = server(&backend, client_roots, TunnelLimits::default()).await;
    let connector =
        TlsConnector::from(client_config(NegotiationPolicy::ClassicOnly, roots).unwrap());
    let socket = TcpStream::connect(server.addr).await.unwrap();
    assert!(connector
        .connect("127.0.0.1".try_into().unwrap(), socket)
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(75), backend.accept())
        .await
        .is_err());
    server.finish().await;
}

#[tokio::test]
async fn untrusted_client_cannot_reach_target() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, _, trusted_client) = identity();
    let (wrong_chain, wrong_key, _) = identity();
    let limits = TunnelLimits::default();
    let (server, server_roots) = server(&backend, trusted_client, limits).await;
    let client = client(
        HybridClient::new(server_roots, wrong_chain, wrong_key).unwrap(),
        server.addr,
        limits,
    )
    .await;
    let mut local = TcpStream::connect(client.addr).await.unwrap();
    let _ = local.write_all(b"must not be forwarded").await;
    let mut received = Vec::new();
    let _ = timeout(Duration::from_secs(2), local.read_to_end(&mut received))
        .await
        .unwrap();
    assert!(received.is_empty());
    assert!(timeout(Duration::from_millis(75), backend.accept())
        .await
        .is_err());
    client.finish().await;
    server.finish().await;
}

#[tokio::test]
async fn max_connections_covers_handshakes_and_releases_capacity() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (chain, key, client_roots) = identity();
    let limits = TunnelLimits {
        max_connections: NonZeroUsize::MIN,
        ..TunnelLimits::default()
    };
    let (server, roots) = server(&backend, client_roots, limits).await;
    let client = client(
        HybridClient::new(roots, chain, key).unwrap(),
        server.addr,
        limits,
    )
    .await;
    let first = TcpStream::connect(client.addr).await.unwrap();
    let (mut first_target, _) = timeout(Duration::from_secs(2), backend.accept())
        .await
        .unwrap()
        .unwrap();
    let second = TcpStream::connect(client.addr).await.unwrap();
    assert!(timeout(Duration::from_millis(75), backend.accept())
        .await
        .is_err());

    drop(first);
    first_target.shutdown().await.unwrap();
    drop(first_target);
    let (second_target, _) = timeout(Duration::from_secs(2), backend.accept())
        .await
        .unwrap()
        .unwrap();
    drop((second, second_target));
    client.finish().await;
    server.finish().await;
}

#[tokio::test]
async fn mux_reuses_one_tls_connection_for_100_short_streams_and_drains() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::{sync::Barrier, task::JoinSet};

    const STREAMS: usize = 100;
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client_chain, client_key, client_roots) = identity();
    let (server_chain, server_key, server_roots) = identity();
    let limits = TunnelLimits::default();
    let server = Running::start(
        Tunnel::server(
            HybridServer::new(client_roots, server_chain, server_key).unwrap(),
            &backend.local_addr().unwrap().to_string(),
            limits,
        )
        .await
        .unwrap()
        .with_mux(),
    )
    .await;

    // A transparent TCP forwarder counts actual connections carrying TLS handshakes.
    let counter_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = counter_listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    let server_addr = server.addr;
    let forwarder = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Ok((mut front, _)) = counter_listener.accept() => {
                    counter.fetch_add(1, Ordering::Relaxed);
                    tasks.spawn(async move {
                        let mut back = TcpStream::connect(server_addr).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut front, &mut back).await;
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    let client = Running::start(
        Tunnel::client(
            HybridClient::new(server_roots, client_chain, client_key).unwrap(),
            "127.0.0.1".try_into().unwrap(),
            &remote.to_string(),
            limits,
        )
        .await
        .unwrap()
        .with_mux(),
    )
    .await;
    let local_addr = client.addr;

    timeout(Duration::from_secs(10), async {
        let mut local_tasks = JoinSet::new();
        let mut backend_tasks = JoinSet::new();
        let barrier = Arc::new(Barrier::new(STREAMS));
        for index in 0..STREAMS {
            let barrier = Arc::clone(&barrier);
            local_tasks.spawn(async move {
                let mut local = TcpStream::connect(local_addr).await.unwrap();
                assert_eq!(local.read_u8().await.unwrap(), b'!');
                barrier.wait().await;
                local.write_u32(index as u32).await.unwrap();
                local.shutdown().await.unwrap();
                assert_eq!(local.read_u32().await.unwrap(), index as u32 + 1);
                assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
            });
            let (mut socket, _) = backend.accept().await.unwrap();
            backend_tasks.spawn(async move {
                socket.write_u8(b'!').await.unwrap();
                let value = socket.read_u32().await.unwrap();
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
                socket.write_u32(value + 1).await.unwrap();
                socket.shutdown().await.unwrap();
            });
        }
        while let Some(result) = local_tasks.join_next().await {
            result.unwrap();
        }
        while let Some(result) = backend_tasks.join_next().await {
            result.unwrap();
        }

        let mut local = TcpStream::connect(local_addr).await.unwrap();
        let (mut target, _) = backend.accept().await.unwrap();
        assert_eq!(accepts.load(Ordering::Relaxed), 1);

        target.write_u8(b'!').await.unwrap();
        assert_eq!(local.read_u8().await.unwrap(), b'!');
        client.stop.send(()).unwrap();
        server.stop.send(()).unwrap();
        target.write_all(b"last").await.unwrap();
        target.shutdown().await.unwrap();
        let mut received = Vec::new();
        local.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"last");
        local.write_all(b"done").await.unwrap();
        local.shutdown().await.unwrap();
        received.clear();
        target.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"done");
        client.task.await.unwrap().unwrap();
        server.task.await.unwrap().unwrap();
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
    })
    .await
    .unwrap();
    forwarder.abort();
}

#[tokio::test]
async fn mux_rejects_untrusted_clients_before_opening_backend() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, _, client_ca) = identity();
    let (server_chain, server_key, server_roots) = identity();
    let (wrong_chain, wrong_key, _) = identity();
    let limits = TunnelLimits::default();
    let server = Running::start(
        Tunnel::server(
            HybridServer::new(client_ca, server_chain, server_key).unwrap(),
            &backend.local_addr().unwrap().to_string(),
            limits,
        )
        .await
        .unwrap()
        .with_mux(),
    )
    .await;

    let client = Running::start(
        Tunnel::client(
            HybridClient::new(server_roots, wrong_chain, wrong_key).unwrap(),
            "127.0.0.1".try_into().unwrap(),
            &server.addr.to_string(),
            limits,
        )
        .await
        .unwrap()
        .with_mux(),
    )
    .await;
    let mut socket = TcpStream::connect(client.addr).await.unwrap();
    let mut body = Vec::new();
    let _ = timeout(Duration::from_secs(2), socket.read_to_end(&mut body))
        .await
        .unwrap();
    assert!(body.is_empty());
    assert!(timeout(Duration::from_millis(75), backend.accept())
        .await
        .is_err());
    client.finish().await;
    server.finish().await;
}
