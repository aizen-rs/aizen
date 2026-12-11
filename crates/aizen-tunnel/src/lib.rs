//! Fixed-route TCP forwarding over mutually authenticated hybrid TLS.

mod mux;
mod relay;

use std::{future::Future, io, net::SocketAddr, num::NonZeroUsize, sync::Arc, time::Duration};

use aizen_core::{
    crypto::{AuthorizedHybridStream, HybridClient, HybridServer},
    error::ProbeError,
    net::{serve_bounded, ConnectionDrain},
};
use rustls_pki_types::ServerName;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream},
    time::timeout,
};

// Private tunnel framing. Never consumed from or forwarded to a local TCP peer.
const READY: [u8; 4] = *b"AZT1";

/// Capacity and deadlines shared by either mode.
#[derive(Debug, Clone, Copy)]
pub struct TunnelLimits {
    pub max_connections: NonZeroUsize,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            max_connections: NonZeroUsize::new(256).unwrap(),
            connect_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(300),
            shutdown_timeout: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("tunnel destination resolution failed: {0}")]
    Resolve(#[source] io::Error),
    #[error("tunnel destination resolution timed out")]
    ResolveTimeout,
    #[error("tunnel destination resolved to no addresses")]
    NoAddresses,
}

#[derive(Debug, Error)]
enum ConnectionError {
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("{stage} failed: {source}")]
    Io {
        stage: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("tunnel peer rejected TLS: {0}")]
    Tls(#[from] ProbeError),
    #[error("tunnel server returned an invalid readiness marker")]
    InvalidReadiness,
}

#[derive(Debug)]
enum Mode {
    Client {
        endpoint: HybridClient,
        server_name: ServerName<'static>,
    },
    Server(HybridServer),
}

/// An endpoint using a fixed TCP destination resolved at startup.
#[derive(Debug)]
pub struct Tunnel {
    mode: Mode,
    destination: Arc<[SocketAddr]>,
    limits: TunnelLimits,
    mux: bool,
}

impl Tunnel {
    /// Accept local TCP streams and forward them to an authenticated tunnel server.
    pub async fn client(
        endpoint: HybridClient,
        server_name: ServerName<'static>,
        remote: &str,
        limits: TunnelLimits,
    ) -> Result<Self, TunnelError> {
        Self::new(
            Mode::Client {
                endpoint,
                server_name,
            },
            remote,
            limits,
        )
        .await
    }

    /// Multiplex local TCP streams over one authenticated TLS connection per client.
    /// Both endpoints must enable this mode.
    pub fn with_mux(mut self) -> Self {
        self.mux = true;
        self
    }

    /// Authenticate remote tunnel clients before dialing the fixed local target.
    pub async fn server(
        endpoint: HybridServer,
        target: &str,
        limits: TunnelLimits,
    ) -> Result<Self, TunnelError> {
        Self::new(Mode::Server(endpoint), target, limits).await
    }

    async fn new(mode: Mode, address: &str, limits: TunnelLimits) -> Result<Self, TunnelError> {
        let destination: Arc<[_]> = timeout(limits.connect_timeout, lookup_host(address))
            .await
            .map_err(|_| TunnelError::ResolveTimeout)?
            .map_err(TunnelError::Resolve)?
            .collect::<Vec<_>>()
            .into();
        if destination.is_empty() {
            return Err(TunnelError::NoAddresses);
        }
        Ok(Self {
            mode,
            destination,
            limits,
            mux: false,
        })
    }

    /// Stop accepting on shutdown, cancel setup, and allow established relays to drain.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        if self.mux {
            return mux::serve(self, listener, shutdown).await;
        }
        let limits = self.limits;
        let tunnel = Arc::new(self);
        serve_bounded(
            listener,
            limits.max_connections,
            limits.shutdown_timeout,
            shutdown,
            move |socket, peer, drain| Arc::clone(&tunnel).connection(socket, peer, drain),
        )
        .await
    }

    async fn connection(
        self: Arc<Self>,
        socket: TcpStream,
        peer: SocketAddr,
        mut drain: ConnectionDrain,
    ) {
        let setup = tokio::select! {
            biased;
            _ = drain.started() => return,
            result = self.establish(socket) => result,
        };
        match setup {
            Ok((local, authorized)) => {
                tracing::debug!(%peer, "authenticated tunnel ready");
                match relay::copy(local, authorized, self.limits.idle_timeout).await {
                    Ok((to_peer, from_peer)) => {
                        tracing::debug!(%peer, to_peer, from_peer, "tunnel closed");
                    }
                    Err(error) => tracing::debug!(%peer, %error, "tunnel relay stopped"),
                }
            }
            Err(error) => tracing::debug!(%peer, %error, "tunnel establishment failed"),
        }
    }

    async fn establish(
        &self,
        socket: TcpStream,
    ) -> Result<(TcpStream, AuthorizedHybridStream<TcpStream>), ConnectionError> {
        nodelay(&socket)?;
        match &self.mode {
            Mode::Client {
                endpoint,
                server_name,
            } => {
                let authorized = self.connect_peer(endpoint, server_name, READY).await?;
                Ok((socket, authorized))
            }
            Mode::Server(endpoint) => {
                let mut authorized = timeout(self.limits.connect_timeout, endpoint.accept(socket))
                    .await
                    .map_err(|_| ConnectionError::Timeout("tunnel TLS handshake"))??;
                let target = self.dial().await?;
                self.write_ready(&mut authorized, READY).await?;
                Ok((target, authorized))
            }
        }
    }

    async fn connect_peer(
        &self,
        endpoint: &HybridClient,
        server_name: &ServerName<'static>,
        expected: [u8; 4],
    ) -> Result<AuthorizedHybridStream<TcpStream>, ConnectionError> {
        let remote = self.dial().await?;
        let mut authorized = timeout(
            self.limits.connect_timeout,
            endpoint.connect(server_name.clone(), remote),
        )
        .await
        .map_err(|_| ConnectionError::Timeout("tunnel TLS handshake"))??;
        let mut marker = [0; 4];
        // Server-side client authentication can finish after the client handshake returns.
        io_deadline(
            self.limits.connect_timeout,
            "tunnel readiness",
            authorized.read_exact(&mut marker),
        )
        .await?;
        if marker != expected {
            return Err(ConnectionError::InvalidReadiness);
        }
        Ok(authorized)
    }

    async fn write_ready(
        &self,
        authorized: &mut AuthorizedHybridStream<TcpStream>,
        marker: [u8; 4],
    ) -> Result<(), ConnectionError> {
        io_deadline(self.limits.connect_timeout, "tunnel readiness", async {
            authorized.write_all(&marker).await?;
            authorized.flush().await
        })
        .await
    }

    async fn dial(&self) -> Result<TcpStream, ConnectionError> {
        dial(&self.destination, self.limits.connect_timeout).await
    }
}

async fn dial(destination: &[SocketAddr], limit: Duration) -> Result<TcpStream, ConnectionError> {
    let socket = io_deadline(limit, "TCP connect", TcpStream::connect(destination)).await?;
    nodelay(&socket)?;
    Ok(socket)
}

fn nodelay(socket: &TcpStream) -> Result<(), ConnectionError> {
    socket
        .set_nodelay(true)
        .map_err(|source| ConnectionError::Io {
            stage: "TCP_NODELAY",
            source,
        })
}

async fn io_deadline<T>(
    limit: Duration,
    stage: &'static str,
    future: impl Future<Output = io::Result<T>>,
) -> Result<T, ConnectionError> {
    timeout(limit, future)
        .await
        .map_err(|_| ConnectionError::Timeout(stage))?
        .map_err(|source| ConnectionError::Io { stage, source })
}
