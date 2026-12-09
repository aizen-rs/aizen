//! Bounded TLS termination and streaming reverse proxy for HTTP/1.1.

mod proxy;
mod upstream;

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

use aizen_core::{crypto::IngressTls, error::ConfigError};
use hyper::{header::HeaderValue, server::conn::http1, service::service_fn, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{NamedGroup, RootCertStore};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_io_timeout::TimeoutStream;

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
    ingress: IngressTls,
    upstream: Upstream,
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
            ingress,
            upstream: Upstream::new(upstream, upstream_roots, limits.handshake_timeout).await?,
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
        let gate = Arc::new(self);
        let (drain, _) = watch::channel(false);
        let mut connections = JoinSet::new();
        tokio::pin!(shutdown);
        let result = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "gateway connection task failed");
                    }
                }
                accepted = listener.accept(), if connections.len() < gate.limits.max_connections.get() => {
                    match accepted {
                        Ok((socket, peer)) => {
                            connections.spawn(Arc::clone(&gate).connection(socket, peer, drain.subscribe()));
                        }
                        Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted) => continue,
                        Err(error) => break Err(GateError::Accept(error)),
                    }
                }
            }
        };
        drop(listener);
        drain.send_replace(true);
        if timeout(gate.limits.shutdown_timeout, async {
            while connections.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tracing::warn!(
                remaining_connections = connections.len(),
                "gateway drain deadline reached"
            );
            connections.shutdown().await;
        }
        result
    }

    async fn connection(
        self: Arc<Self>,
        socket: TcpStream,
        peer: SocketAddr,
        mut drain: watch::Receiver<bool>,
    ) {
        let _ = socket.set_nodelay(true);
        let started = tokio::time::Instant::now();
        let tls = tokio::select! {
            biased;
            _ = drain.changed() => return,
            result = timeout(self.limits.handshake_timeout, self.ingress.accept(socket)) => match result {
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
        let upstream = &self.upstream;
        let limits = self.limits;
        let service = service_fn(|request| proxy::forward(request, upstream, &metadata, limits));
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
            _ = drain.changed() => {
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
