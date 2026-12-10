use std::{convert::Infallible, num::NonZeroUsize, sync::Arc, time::Duration};

use aizen_core::{
    crypto::{client_config, server_config, HybridServer, IngressPolicy},
    policy::NegotiationPolicy,
};
use aizen_gate::{Gate, GateLimits, HttpLimits};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Frame, Incoming},
    client::conn::{http1, http2},
    service::service_fn,
    Request, Response, Uri, Version,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, Notify},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn identity() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    (
        vec![cert],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        roots,
    )
}

async fn upstream(h2: bool, release: Arc<Notify>) -> (Uri, RootCertStore) {
    let (chain, key, roots) = identity();
    let mut tls = server_config(NegotiationPolicy::ClassicOnly, chain, key, None).unwrap();
    Arc::make_mut(&mut tls).alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let acceptor = TlsAcceptor::from(tls);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(socket).await else {
                    return;
                };
                let service = service_fn(move |request: Request<Incoming>| {
                    let release = Arc::clone(&release);
                    async move {
                        let (tx, rx) = mpsc::channel(1);
                        let slow = request.uri().path() == "/slow";
                        let version = if request.version() == Version::HTTP_2 {
                            "h2"
                        } else {
                            "h1"
                        };
                        tokio::spawn(async move {
                            let _ = tx.send(Bytes::from_static(b"first")).await;
                            if slow {
                                release.notified().await;
                                let _ = tx.send(Bytes::from_static(b"second")).await;
                            }
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("x-upstream-http", version)
                                .body(ChannelBody(rx))
                                .unwrap(),
                        )
                    }
                });
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                }
            });
        }
    });
    (origin, roots)
}

struct ChannelBody(mpsc::Receiver<Bytes>);

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|bytes| Ok(Frame::data(bytes))))
    }
}

struct Running {
    address: std::net::SocketAddr,
    roots: RootCertStore,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), aizen_gate::GateError>>,
}

async fn gateway(
    upstream: Uri,
    upstream_roots: RootCertStore,
    timeouts: GateLimits,
    http: HttpLimits,
) -> Running {
    let (chain, key, roots) = identity();
    let ingress = HybridServer::for_ingress(IngressPolicy::HybridRequired, chain, key).unwrap();
    let gateway = Gate::with_http_limits(ingress, upstream, upstream_roots, timeouts, http)
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, shutdown) = oneshot::channel();
    let task = tokio::spawn(gateway.serve(listener, async {
        let _ = shutdown.await;
    }));
    Running {
        address,
        roots,
        stop,
        task,
    }
}

impl Running {
    async fn connect(&self, h2: bool) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut config =
            client_config(NegotiationPolicy::HybridRequired, self.roots.clone()).unwrap();
        if h2 {
            Arc::make_mut(&mut config).alpn_protocols = vec![b"h2".to_vec()];
        }
        let connector = TlsConnector::from(config);
        let socket = TcpStream::connect(self.address).await.unwrap();
        let tls = connector
            .connect("127.0.0.1".try_into().unwrap(), socket)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            h2.then_some(b"h2".as_slice())
        );
        tls
    }
}

fn request(path: &str, h2: bool) -> Request<Full<Bytes>> {
    let uri = if h2 {
        format!("https://127.0.0.1{path}")
    } else {
        path.to_owned()
    };
    Request::builder()
        .uri(uri)
        .header("host", "127.0.0.1")
        .body(Full::new(Bytes::new()))
        .unwrap()
}

#[tokio::test]
async fn alpn_bridges_both_protocols_and_preserves_no_alpn_fallback() {
    for (ingress_h2, upstream_h2) in [(true, true), (true, false), (false, true)] {
        let (origin, roots) = upstream(upstream_h2, Arc::new(Notify::new())).await;
        let gateway = gateway(origin, roots, GateLimits::default(), HttpLimits::default()).await;
        let tls = gateway.connect(ingress_h2).await;
        let reply = if ingress_h2 {
            let (mut tx, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(driver);
            tx.send_request(request("/", true)).await.unwrap()
        } else {
            let (mut tx, driver) = http1::handshake(TokioIo::new(tls)).await.unwrap();
            tokio::spawn(driver);
            tx.send_request(request("/", false)).await.unwrap()
        };
        assert_eq!(reply.status(), 200);
        assert_eq!(
            reply.headers()["x-upstream-http"],
            if upstream_h2 { "h2" } else { "h1" }
        );
        assert_eq!(
            reply.into_body().collect().await.unwrap().to_bytes(),
            "first"
        );
        gateway.stop.send(()).unwrap();
        gateway.task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn h2_request_budget_and_graceful_shutdown_preserve_streaming() {
    let release = Arc::new(Notify::new());
    let (origin, roots) = upstream(true, Arc::clone(&release)).await;
    let gateway = gateway(
        origin,
        roots,
        GateLimits::default(),
        HttpLimits {
            max_inflight_requests: NonZeroUsize::MIN,
            ..HttpLimits::default()
        },
    )
    .await;
    let tls = gateway.connect(true).await;
    let (mut tx, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(driver);
    let mut body = tx
        .send_request(request("/slow", true))
        .await
        .unwrap()
        .into_body();
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        "first"
    );
    assert_eq!(
        tx.send_request(request("/", true)).await.unwrap().status(),
        503
    );
    let mut task = gateway.task;
    gateway.stop.send(()).unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(75), &mut task)
        .await
        .is_err());
    release.notify_one();
    assert_eq!(body.collect().await.unwrap().to_bytes(), "second");
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stalled_h2_body_times_out_without_stopping_other_streams() {
    let release = Arc::new(Notify::new());
    let (origin, roots) = upstream(true, Arc::clone(&release)).await;
    let gateway = gateway(
        origin,
        roots,
        GateLimits {
            read_timeout: Duration::from_millis(300),
            ..GateLimits::default()
        },
        HttpLimits::default(),
    )
    .await;
    let tls = gateway.connect(true).await;
    let (mut tx, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(driver);
    let mut slow = tx
        .send_request(request("/slow", true))
        .await
        .unwrap()
        .into_body();
    assert_eq!(
        slow.frame().await.unwrap().unwrap().into_data().unwrap(),
        "first"
    );
    let fast = tx.send_request(request("/", true)).await.unwrap();
    assert_eq!(
        fast.into_body().collect().await.unwrap().to_bytes(),
        "first"
    );
    let stalled = tokio::time::timeout(Duration::from_secs(2), slow.collect())
        .await
        .unwrap();
    assert!(stalled.is_err());
    release.notify_one();
    let healthy = tx.send_request(request("/", true)).await.unwrap();
    assert_eq!(
        healthy.into_body().collect().await.unwrap().to_bytes(),
        "first"
    );
    gateway.stop.send(()).unwrap();
    gateway.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn upstream_socket_limit_rejects_an_extra_http1_connection() {
    let release = Arc::new(Notify::new());
    let (origin, roots) = upstream(false, Arc::clone(&release)).await;
    let gateway = gateway(
        origin,
        roots,
        GateLimits::default(),
        HttpLimits {
            max_upstream_connections: NonZeroUsize::MIN,
            ..HttpLimits::default()
        },
    )
    .await;
    let tls = gateway.connect(true).await;
    let (mut tx, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(driver);
    let mut slow = tx
        .send_request(request("/slow", true))
        .await
        .unwrap()
        .into_body();
    assert_eq!(
        slow.frame().await.unwrap().unwrap().into_data().unwrap(),
        "first"
    );
    assert_eq!(
        tx.send_request(request("/", true)).await.unwrap().status(),
        503
    );
    release.notify_one();
    assert_eq!(slow.collect().await.unwrap().to_bytes(), "second");
    gateway.stop.send(()).unwrap();
    gateway.task.await.unwrap().unwrap();
}
