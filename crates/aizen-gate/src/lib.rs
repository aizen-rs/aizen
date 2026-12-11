//! Bounded TLS termination and streaming reverse proxy for HTTP/1.1 and HTTP/2.

mod identity;
mod metrics;
mod proxy;
mod routing;
pub use identity::{ReloadError, ReloadHandle};
pub use routing::{TlsIdentity, VirtualHostConfig};
mod upstream;

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};

use aizen_core::{
    crypto::IngressTls,
    error::ConfigError,
    net::{serve_bounded, ConnectionDrain},
};
use hyper::{
    header::HeaderValue,
    server::conn::{http1, http2},
    service::service_fn,
    Uri,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::{NamedGroup, RootCertStore};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Semaphore},
    time::timeout,
};
use tokio_io_timeout::TimeoutStream;

use routing::{Route, Routing};
use upstream::Upstream;

/// Bounds for an ingress listener. I/O timeouts measure stalled operations.
#[derive(Debug, Clone, Copy)]
pub struct GateLimits {
    pub max_connections: NonZeroUsize,
    pub handshake_timeout: Duration,
    /// Interval between upstream hostname lookups. Applies to new TCP connections.
    pub upstream_dns_ttl: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl Default for GateLimits {
    fn default() -> Self {
        Self {
            max_connections: NonZeroUsize::new(256).unwrap(),
            handshake_timeout: Duration::from_secs(5),
            upstream_dns_ttl: Duration::from_secs(30),
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(15),
        }
    }
}

/// HTTP resource limits, independent of TCP ingress capacity.
#[derive(Debug, Clone, Copy)]
pub struct HttpLimits {
    pub max_inflight_requests: NonZeroUsize,
    pub max_upstream_connections: NonZeroUsize,
    pub max_connections_per_upstream: NonZeroUsize,
    pub max_streams_per_connection: NonZeroU32,
    pub max_header_bytes: NonZeroU32,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_inflight_requests: NonZeroUsize::new(256).unwrap(),
            max_upstream_connections: NonZeroUsize::new(256).unwrap(),
            max_connections_per_upstream: NonZeroUsize::new(8).unwrap(),
            max_streams_per_connection: NonZeroU32::new(32).unwrap(),
            max_header_bytes: NonZeroU32::new(64 * 1024).unwrap(),
        }
    }
}

impl HttpLimits {
    fn validate(self) -> Result<(), GateError> {
        if [
            self.max_inflight_requests,
            self.max_upstream_connections,
            self.max_connections_per_upstream,
        ]
        .iter()
        .any(|limit| limit.get() > Semaphore::MAX_PERMITS)
        {
            return Err(GateError::InvalidHttpLimits);
        }
        Ok(())
    }
}

/// Gateway startup and listener failures.
#[derive(Debug, Error)]
pub enum GateError {
    #[error("HTTP concurrency limits exceed the supported range")]
    InvalidHttpLimits,
    #[error("at most {0} virtual hosts may be defined")]
    TooManyRoutes(usize),
    #[error("at least one virtual host is required")]
    NoRoutes,
    #[error("invalid virtual-host domain {0:?}")]
    InvalidDomain(String),
    #[error("duplicate virtual-host domain {0:?}")]
    DuplicateDomain(String),
    #[error("upstream must be an http:// or https:// origin with a host and optional port")]
    InvalidUpstream,
    #[error("upstream address resolution timed out")]
    UpstreamResolveTimeout,
    #[error("upstream address resolution failed: {0}")]
    UpstreamResolve(#[source] io::Error),
    #[error("upstream host resolved to no addresses")]
    UpstreamNoAddresses,
    #[error("upstream DNS refresh interval must be positive")]
    InvalidUpstreamDnsTtl,
    #[error(transparent)]
    Tls(#[from] ConfigError),
    #[error("listener accept failed: {0}")]
    Accept(#[source] io::Error),
}

/// One listener configuration and a fixed upstream route, prepared before serving.
#[derive(Debug)]
pub struct Gate {
    routing: Routing,
    limits: GateLimits,
    http: HttpLimits,
    inflight: Arc<Semaphore>,
    metrics: Option<(TcpListener, Arc<metrics::Metrics>)>,
}

impl Gate {
    /// Resolve the upstream and prepare its independent TLS configuration at startup.
    pub async fn new(
        ingress: IngressTls,
        upstream: Uri,
        upstream_roots: RootCertStore,
        limits: GateLimits,
    ) -> Result<Self, GateError> {
        Self::with_http_limits(
            ingress,
            upstream,
            upstream_roots,
            limits,
            HttpLimits::default(),
        )
        .await
    }

    /// Prepare a single-upstream gateway with explicit HTTP limits.
    pub async fn with_http_limits(
        ingress: IngressTls,
        upstream: Uri,
        upstream_roots: RootCertStore,
        limits: GateLimits,
        http: HttpLimits,
    ) -> Result<Self, GateError> {
        http.validate()?;
        let upstream = Upstream::new(
            upstream,
            upstream_roots,
            limits,
            http,
            Arc::new(Semaphore::new(http.max_upstream_connections.get())),
        )
        .await?;
        Ok(Self::configured(
            Routing::Single(Box::new(Route {
                ingress: ingress.with_alpn(http_alpn()),
                upstream: Arc::new(upstream),
            })),
            limits,
            http,
        ))
    }

    /// Prepare exact-name virtual hosts before accepting traffic.
    pub async fn from_routes(
        routes: Vec<VirtualHostConfig>,
        limits: GateLimits,
    ) -> Result<Self, GateError> {
        Self::from_routes_with_http_limits(routes, limits, HttpLimits::default()).await
    }

    pub async fn from_routes_with_http_limits(
        routes: Vec<VirtualHostConfig>,
        limits: GateLimits,
        http: HttpLimits,
    ) -> Result<Self, GateError> {
        http.validate()?;
        let routing = Routing::build(
            routes,
            limits,
            http,
            Arc::new(Semaphore::new(http.max_upstream_connections.get())),
        )
        .await?;
        Ok(Self::configured(routing, limits, http))
    }

    fn configured(routing: Routing, limits: GateLimits, http: HttpLimits) -> Self {
        Self {
            routing,
            limits,
            http,
            inflight: Arc::new(Semaphore::new(http.max_inflight_requests.get())),
            metrics: None,
        }
    }

    /// Serve Prometheus metrics on a separate plain HTTP listener.
    /// Bind to a trusted interface when metrics are for internal use.
    pub fn with_metrics_listener(mut self, listener: TcpListener) -> Self {
        self.metrics = Some((listener, Arc::new(metrics::Metrics::default())));
        self
    }

    /// Return a handle for replacing identities on a multi-route listener.
    pub fn reload_handle(&self) -> Option<ReloadHandle> {
        self.routing.reload_handle().map(|handle| {
            handle.with_metrics(
                self.metrics
                    .as_ref()
                    .map(|(_, metrics)| Arc::clone(metrics)),
            )
        })
    }

    /// Serve until shutdown. Stop accepting immediately and drain HTTP connections
    /// within the configured shutdown timeout.
    pub async fn serve(
        mut self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), GateError> {
        let limits = self.limits;
        let metrics = self.metrics.take();
        let counters = metrics.as_ref().map(|(_, counters)| Arc::clone(counters));
        let gate = Arc::new(self);
        let ingress = serve_bounded(
            listener,
            limits.max_connections,
            limits.shutdown_timeout,
            shutdown,
            move |socket, peer, drain| {
                Arc::clone(&gate).connection(socket, peer, drain, counters.clone())
            },
        );
        match metrics {
            Some((listener, counters)) => tokio::select! {
                result = ingress => result,
                result = metrics::serve(listener, counters) => result,
            },
            None => ingress.await,
        }
        .map_err(GateError::Accept)
    }

    async fn connection(
        self: Arc<Self>,
        socket: TcpStream,
        peer: SocketAddr,
        mut drain: ConnectionDrain,
        metrics: Option<Arc<metrics::Metrics>>,
    ) {
        let _active = metrics.as_ref().map(|metrics| metrics.connection());
        let _ = socket.set_nodelay(true);
        let started = tokio::time::Instant::now();
        let (tls, domain, upstream) = tokio::select! {
            biased;
            _ = drain.started() => return,
            result = timeout(self.limits.handshake_timeout, self.routing.accept(socket)) => match result {
                Ok(Ok(tls)) => tls,
                Ok(Err(error)) => {
                    if let Some(metrics) = &metrics {
                        metrics.rejected.fetch_add(1, Relaxed);
                    }
                    tracing::debug!(link = "ingress", %peer, %error, "TLS handshake rejected");
                    return;
                }
                Err(_) => {
                    if let Some(metrics) = &metrics {
                        metrics.rejected.fetch_add(1, Relaxed);
                    }
                    tracing::debug!(link = "ingress", %peer, "TLS handshake timed out");
                    return;
                }
            },
        };
        let named_group = tls.named_group();
        let hybrid = named_group == Some(NamedGroup::X25519MLKEM768);
        if let Some(metrics) = &metrics {
            let counter = if hybrid {
                &metrics.hybrid
            } else {
                &metrics.classical
            };
            counter.fetch_add(1, Relaxed);
        }
        let h2 = tls.alpn_protocol() == Some(b"h2");
        let (upgrade_sender, mut upgrade_receiver) = if h2 {
            (None, None)
        } else {
            let (sender, receiver) = mpsc::channel(1);
            (Some(sender), Some(receiver))
        };
        tracing::debug!(
            link = "ingress", %peer, tls_version = ?tls.protocol_version(), ?named_group, h2,
            handshake_ms = started.elapsed().as_millis() as u64, "TLS handshake accepted"
        );

        let context = Arc::new(RequestContext {
            metadata: proxy::IngressMetadata {
                peer_ip: forwarded_ip(peer),
                hybrid,
            },
            domain,
            upstream,
            limits: self.limits,
            inflight: Arc::clone(&self.inflight),
            upgrades: upgrade_sender,
        });
        let request_metrics = metrics.clone();
        let service = service_fn(move |request| {
            let context = Arc::clone(&context);
            let metrics = request_metrics.clone();
            async move {
                let response = if context
                    .domain
                    .as_deref()
                    .is_some_and(|domain| !routing::matches_domain(&request, domain))
                {
                    proxy::empty(hyper::StatusCode::MISDIRECTED_REQUEST)
                } else {
                    proxy::forward(
                        request,
                        &context.upstream,
                        &context.metadata,
                        context.limits,
                        &context.inflight,
                        context.upgrades.as_ref(),
                    )
                    .await?
                };
                if let Some(metrics) = metrics {
                    metrics.response(response.status());
                }
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let io = Box::pin(timeout_stream(tls.into_stream(), self.limits, h2));
        let result = if h2 {
            let mut http = http2::Builder::new(TokioExecutor::new());
            http.max_concurrent_streams(self.http.max_streams_per_connection.get())
                .max_header_list_size(self.http.max_header_bytes.get())
                .max_send_buf_size(64 * 1024)
                .timer(TokioTimer::new())
                .keep_alive_interval(self.limits.read_timeout)
                .keep_alive_timeout(self.limits.read_timeout);
            let connection = http.serve_connection(TokioIo::new(io), service);
            tokio::pin!(connection);
            tokio::select! {
                result = &mut connection => result,
                _ = drain.started() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            }
        } else {
            let mut http = http1::Builder::new();
            http.half_close(true)
                .timer(TokioTimer::new())
                .header_read_timeout(self.limits.read_timeout)
                .max_buf_size(64 * 1024);
            let connection = http
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades();
            tokio::pin!(connection);
            tokio::select! {
                result = &mut connection => result,
                _ = drain.started() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            }
        };
        if let Err(error) = result {
            tracing::debug!(link = "ingress", %peer, %error, "HTTP connection ended with an error");
        } else if let Some(upgrade) = upgrade_receiver
            .as_mut()
            .and_then(|receiver| receiver.try_recv().ok())
        {
            upgrade.relay().await;
        }
    }
}

struct RequestContext {
    metadata: proxy::IngressMetadata,
    domain: Option<Arc<str>>,
    upstream: Arc<Upstream>,
    limits: GateLimits,
    inflight: Arc<Semaphore>,
    upgrades: Option<mpsc::Sender<proxy::WebSocket>>,
}

fn http_alpn() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

fn forwarded_ip(peer: SocketAddr) -> HeaderValue {
    let mut buffer = [0; 45];
    let mut output = io::Cursor::new(buffer.as_mut_slice());
    write!(output, "{}", peer.ip()).expect("an IP address fits in 45 bytes");
    let length = output.position() as usize;
    HeaderValue::from_bytes(&buffer[..length]).expect("an IP address is a valid header value")
}

fn timeout_stream<IO: AsyncRead + AsyncWrite>(
    io: IO,
    limits: GateLimits,
    h2: bool,
) -> TimeoutStream<IO> {
    let mut stream = TimeoutStream::new(io);
    stream.set_read_timeout((!h2).then_some(limits.read_timeout));
    stream.set_write_timeout(Some(limits.write_timeout));
    stream
}
