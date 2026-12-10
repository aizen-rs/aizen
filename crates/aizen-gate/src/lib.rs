//! Bounded TLS termination and streaming reverse proxy for HTTP/1.1.

mod proxy;
mod routing;
pub use routing::{TlsIdentity, VirtualHostConfig};
mod upstream;

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

use aizen_core::{
    crypto::IngressTls,
    error::ConfigError,
    net::{serve_bounded, ConnectionDrain},
};
use hyper::{header::HeaderValue, server::conn::http1, service::service_fn, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{NamedGroup, RootCertStore};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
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
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl Default for GateLimits {
    fn default() -> Self {
        Self {
            max_connections: NonZeroUsize::new(256).unwrap(),
            handshake_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(15),
        }
    }
}

/// Gateway startup and listener failures.
#[derive(Debug, Error)]
pub enum GateError {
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
}

impl Gate {
    /// Resolve the upstream and prepare its independent TLS configuration at startup.
    pub async fn new(
        ingress: IngressTls,
        upstream: Uri,
        upstream_roots: RootCertStore,
        limits: GateLimits,
    ) -> Result<Self, GateError> {
        Ok(Self {
            routing: Routing::Single(Box::new(Route {
                ingress,
                upstream: Upstream::new(upstream, upstream_roots, limits.handshake_timeout).await?,
            })),
            limits,
        })
    }

    /// Prepare exact-name virtual hosts before accepting traffic.
    pub async fn from_routes(
        routes: Vec<VirtualHostConfig>,
        limits: GateLimits,
    ) -> Result<Self, GateError> {
        Ok(Self {
            routing: Routing::build(routes, limits).await?,
            limits,
        })
    }

    /// Serve until shutdown. Stop accepting immediately and drain HTTP connections
    /// within the configured shutdown timeout.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), GateError> {
        let limits = self.limits;
        let gate = Arc::new(self);
        serve_bounded(
            listener,
            limits.max_connections,
            limits.shutdown_timeout,
            shutdown,
            move |socket, peer, drain| Arc::clone(&gate).connection(socket, peer, drain),
        )
        .await
        .map_err(GateError::Accept)
    }

    async fn connection(
        self: Arc<Self>,
        socket: TcpStream,
        peer: SocketAddr,
        mut drain: ConnectionDrain,
    ) {
        let _ = socket.set_nodelay(true);
        let started = tokio::time::Instant::now();
        let (tls, domain, upstream) = tokio::select! {
            biased;
            _ = drain.started() => return,
            result = timeout(self.limits.handshake_timeout, self.routing.accept(socket)) => match result {
                Ok(Ok(tls)) => tls,
                Ok(Err(error)) => {
                    tracing::debug!(link = "ingress", %peer, %error, "TLS handshake rejected");
                    return;
                }
                Err(_) => {
                    tracing::debug!(link = "ingress", %peer, "TLS handshake timed out");
                    return;
                }
            },
        };
        let named_group = tls.named_group();
        tracing::debug!(
            link = "ingress", %peer, tls_version = ?tls.protocol_version(), ?named_group,
            handshake_ms = started.elapsed().as_millis() as u64, "TLS handshake accepted"
        );

        let metadata = proxy::IngressMetadata {
            peer_ip: forwarded_ip(peer),
            hybrid: named_group == Some(NamedGroup::X25519MLKEM768),
        };
        // Preserve the metadata for every request on this connection.
        let limits = self.limits;
        let service = service_fn(|request| async {
            if domain.is_some_and(|domain| !routing::matches_domain(&request, domain)) {
                return Ok(proxy::empty(hyper::StatusCode::MISDIRECTED_REQUEST));
            }
            proxy::forward(request, upstream, &metadata, limits).await
        });
        let mut http = http1::Builder::new();
        // Once the request is complete, its response has an independent upstream deadline.
        http.half_close(true)
            .timer(TokioTimer::new())
            .header_read_timeout(limits.read_timeout)
            .max_buf_size(64 * 1024);
        let io = timeout_stream(tls.into_stream(), limits);
        tokio::pin!(io);
        let connection = http.serve_connection(TokioIo::new(io), service);
        tokio::pin!(connection);
        let result = tokio::select! {
            result = &mut connection => result,
            _ = drain.started() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        };
        if let Err(error) = result {
            tracing::debug!(link = "ingress", %peer, %error, "HTTP connection ended with an error");
        }
    }
}

fn forwarded_ip(peer: SocketAddr) -> HeaderValue {
    let mut buffer = [0; 45];
    let mut output = io::Cursor::new(buffer.as_mut_slice());
    write!(output, "{}", peer.ip()).expect("an IP address fits in 45 bytes");
    let length = output.position() as usize;
    HeaderValue::from_bytes(&buffer[..length]).expect("an IP address is a valid header value")
}

fn timeout_stream<IO: AsyncRead + AsyncWrite>(io: IO, limits: GateLimits) -> TimeoutStream<IO> {
    let mut stream = TimeoutStream::new(io);
    stream.set_read_timeout(Some(limits.read_timeout));
    stream.set_write_timeout(Some(limits.write_timeout));
    stream
}
