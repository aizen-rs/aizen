use std::{fmt, io, net::SocketAddr, time::Duration};

use aizen_core::{crypto::client_config, policy::NegotiationPolicy};
use hyper::{body::Incoming, client::conn::http1, header::HeaderValue, Request, Response, Uri};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{lookup_host, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{proxy::ProxyBody, timeout_stream, GateError, GateLimits};

/// The upstream security policy is independent of the ingress policy.
enum Transport {
    Http,
    VerifiedClassicalTls {
        connector: TlsConnector,
        server_name: ServerName<'static>,
    },
}

impl fmt::Debug for Transport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Http => "Http",
            Self::VerifiedClassicalTls { .. } => "VerifiedClassicalTls",
        })
    }
}

#[derive(Debug)]
pub(crate) struct Upstream {
    addresses: Box<[SocketAddr]>,
    pub(crate) authority: HeaderValue,
    transport: Transport,
}

#[derive(Debug, Error)]
pub(crate) enum UpstreamError {
    #[error("upstream TCP or TLS operation timed out")]
    ConnectTimeout,
    #[error("upstream TCP connect failed: {0}")]
    Tcp(#[source] io::Error),
    #[error("upstream TLS authentication or transport failed: {0}")]
    Tls(#[source] io::Error),
    #[error("upstream HTTP response timed out")]
    ResponseTimeout,
    #[error("upstream HTTP failed: {0}")]
    Http(#[from] hyper::Error),
}

impl UpstreamError {
    pub(crate) fn is_timeout(&self) -> bool {
        if matches!(self, Self::ConnectTimeout | Self::ResponseTimeout) {
            return true;
        }
        let mut error: &dyn std::error::Error = self;
        while let Some(source) = error.source() {
            if source
                .downcast_ref::<io::Error>()
                .is_some_and(|io| io.kind() == io::ErrorKind::TimedOut)
            {
                return true;
            }
            error = source;
        }
        false
    }
}

impl Upstream {
    pub(crate) async fn new(
        uri: Uri,
        roots: RootCertStore,
        limit: Duration,
    ) -> Result<Self, GateError> {
        if uri
            .path_and_query()
            .is_some_and(|path| path.as_str() != "/")
        {
            return Err(GateError::InvalidUpstream);
        }
        let authority = uri.authority().ok_or(GateError::InvalidUpstream)?;
        if authority.as_str().contains('@') || authority.as_str().ends_with(':') {
            return Err(GateError::InvalidUpstream);
        }
        let raw_host = authority.host();
        let host = raw_host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(raw_host);
        let (transport, default_port) = match uri.scheme_str() {
            Some("http") => (Transport::Http, 80),
            Some("https") => {
                let server_name = ServerName::try_from(host.to_owned())
                    .map_err(|_| GateError::InvalidUpstream)?;
                let config = client_config(NegotiationPolicy::ClassicOnly, roots)?;
                (
                    Transport::VerifiedClassicalTls {
                        connector: TlsConnector::from(config),
                        server_name,
                    },
                    443,
                )
            }
            _ => return Err(GateError::InvalidUpstream),
        };
        let port = match authority.port() {
            Some(port) => port
                .as_str()
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or(GateError::InvalidUpstream)?,
            None if authority.as_str() == raw_host => default_port,
            None => return Err(GateError::InvalidUpstream),
        };
        let addresses: Box<[_]> = timeout(limit, lookup_host((host, port)))
            .await
            .map_err(|_| GateError::UpstreamResolveTimeout)?
            .map_err(GateError::UpstreamResolve)?
            .collect();
        if addresses.is_empty() {
            return Err(GateError::UpstreamNoAddresses);
        }
        let authority =
            HeaderValue::from_str(authority.as_str()).map_err(|_| GateError::InvalidUpstream)?;
        Ok(Self {
            addresses,
            authority,
            transport,
        })
    }

    pub(crate) async fn request(
        &self,
        request: Request<ProxyBody>,
        limits: GateLimits,
    ) -> Result<(Response<Incoming>, Driver), UpstreamError> {
        let socket = timeout(
            limits.handshake_timeout,
            TcpStream::connect(self.addresses.as_ref()),
        )
        .await
        .map_err(|_| UpstreamError::ConnectTimeout)?
        .map_err(UpstreamError::Tcp)?;
        let _ = socket.set_nodelay(true);
        let peer = socket.peer_addr().ok();
        match &self.transport {
            Transport::Http => {
                tracing::debug!(
                    link = "upstream",
                    transport = "http",
                    ?peer,
                    "upstream connection established"
                );
                exchange(socket, request, limits).await
            }
            Transport::VerifiedClassicalTls {
                connector,
                server_name,
            } => {
                let started = tokio::time::Instant::now();
                let tls = timeout(
                    limits.handshake_timeout,
                    connector.connect(server_name.clone(), socket),
                )
                .await
                .map_err(|_| UpstreamError::ConnectTimeout)?
                .map_err(UpstreamError::Tls)?;
                let connection = tls.get_ref().1;
                tracing::debug!(
                    link = "upstream", transport = "https", ?peer,
                    tls_version = ?connection.protocol_version(),
                    named_group = ?connection.negotiated_key_exchange_group().map(|group| group.name()),
                    handshake_ms = started.elapsed().as_millis() as u64,
                    "upstream TLS connection established"
                );
                exchange(tls, request, limits).await
            }
        }
    }
}

/// Couples the upstream driver lifetime to the outstanding request or response body.
pub(crate) struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn exchange<IO: AsyncRead + AsyncWrite + Send + 'static>(
    io: IO,
    request: Request<ProxyBody>,
    limits: GateLimits,
) -> Result<(Response<Incoming>, Driver), UpstreamError> {
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake(TokioIo::new(Box::pin(timeout_stream(io, limits))))
        .await?;
    let driver = Driver(tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(link = "upstream", %error, "upstream HTTP connection ended with an error");
        }
    }));
    let response = timeout(limits.read_timeout, sender.send_request(request))
        .await
        .map_err(|_| UpstreamError::ResponseTimeout)??;
    Ok((response, driver))
}
