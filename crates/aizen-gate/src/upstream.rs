use std::{
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use aizen_core::{crypto::client_config, policy::NegotiationPolicy};
use arc_swap::ArcSwap;
use hyper::{body::Incoming, header::HeaderValue, Request, Response, Uri};
use hyper_util::{
    client::legacy::{
        connect::{Connected, Connection},
        Client,
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{lookup_host, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tower_service::Service;

use crate::{proxy::ProxyBody, timeout_stream, GateError, GateLimits, HttpLimits};

enum Transport {
    Http,
    VerifiedClassicalTls {
        connector: TlsConnector,
        http1_connector: TlsConnector,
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
    origin: Uri,
    pub(crate) authority: HeaderValue,
    client: Client<Connector, ProxyBody>,
    websocket_client: Client<Connector, ProxyBody>,
    dns_refresh: Option<JoinHandle<()>>,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        if let Some(task) = &self.dns_refresh {
            task.abort();
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum UpstreamError {
    #[error("upstream connection capacity reached")]
    Capacity,
    #[error("upstream TCP or TLS operation timed out")]
    ConnectTimeout,
    #[error("upstream TCP connect failed: {0}")]
    Tcp(#[source] io::Error),
    #[error("upstream TLS authentication or transport failed: {0}")]
    Tls(#[source] io::Error),
    #[error("upstream HTTP response timed out")]
    ResponseTimeout,
    #[error("invalid upstream request URI")]
    InvalidUri,
    #[error("upstream HTTP failed: {0}")]
    Http(#[from] hyper_util::client::legacy::Error),
}

impl UpstreamError {
    pub(crate) fn status(&self) -> hyper::StatusCode {
        use hyper::StatusCode;
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(self);
        while let Some(error) = source {
            match error.downcast_ref::<Self>() {
                Some(Self::Capacity) => return StatusCode::SERVICE_UNAVAILABLE,
                Some(Self::ConnectTimeout | Self::ResponseTimeout) => {
                    return StatusCode::GATEWAY_TIMEOUT
                }
                Some(Self::InvalidUri) => return StatusCode::BAD_REQUEST,
                _ => {}
            }
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|io| io.kind() == io::ErrorKind::TimedOut)
            {
                return StatusCode::GATEWAY_TIMEOUT;
            }
            source = error.source();
        }
        StatusCode::BAD_GATEWAY
    }
}

impl Upstream {
    pub(crate) async fn new(
        uri: Uri,
        roots: RootCertStore,
        limits: GateLimits,
        http: HttpLimits,
        global_connections: Arc<Semaphore>,
    ) -> Result<Self, GateError> {
        if limits.upstream_dns_ttl.is_zero() {
            return Err(GateError::InvalidUpstreamDnsTtl);
        }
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
                let mut config = client_config(NegotiationPolicy::ClassicOnly, roots)?;
                Arc::make_mut(&mut config).alpn_protocols = crate::http_alpn();
                let mut http1_config = Arc::clone(&config);
                Arc::make_mut(&mut http1_config).alpn_protocols = vec![b"http/1.1".to_vec()];
                (
                    Transport::VerifiedClassicalTls {
                        connector: TlsConnector::from(config),
                        http1_connector: TlsConnector::from(http1_config),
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
        let literal = host.parse::<IpAddr>().ok();
        let addresses = match literal {
            Some(ip) => vec![SocketAddr::new(ip, port)],
            None => timeout(limits.handshake_timeout, resolve(host, port))
                .await
                .map_err(|_| GateError::UpstreamResolveTimeout)?
                .map_err(GateError::UpstreamResolve)?,
        };
        if addresses.is_empty() {
            return Err(GateError::UpstreamNoAddresses);
        }
        let authority =
            HeaderValue::from_str(authority.as_str()).map_err(|_| GateError::InvalidUpstream)?;
        let addresses = Arc::new(ArcSwap::from_pointee(addresses));
        let dns_refresh = literal.is_none().then(|| {
            let host: Arc<str> = Arc::from(host);
            let lookup_host = Arc::clone(&host);
            tokio::spawn(refresh_addresses(
                addresses.clone(),
                host,
                limits,
                move || {
                    let host = Arc::clone(&lookup_host);
                    async move { resolve(&host, port).await }
                },
            ))
        });
        let transport = Arc::new(UpstreamTransport {
            addresses,
            transport,
            limits,
            global_connections,
            route_connections: Arc::new(Semaphore::new(http.max_connections_per_upstream.get())),
        });
        let mut client_builder = Client::builder(TokioExecutor::new());
        client_builder
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(limits.read_timeout)
            .pool_max_idle_per_host(1)
            .http1_max_buf_size(64 * 1024)
            .http2_max_header_list_size(http.max_header_bytes.get())
            .http2_initial_max_send_streams(http.max_streams_per_connection.get() as usize)
            .http2_max_send_buf_size(64 * 1024)
            .retry_canceled_requests(false);
        let client = client_builder.build(Connector(Arc::clone(&transport), false));
        let websocket_client = client_builder.build(Connector(transport, true));
        Ok(Self {
            origin: uri,
            authority,
            client,
            websocket_client,
            dns_refresh,
        })
    }

    pub(crate) async fn request(
        &self,
        mut request: Request<ProxyBody>,
        limits: GateLimits,
        websocket: bool,
    ) -> Result<Response<Incoming>, UpstreamError> {
        let mut parts = self.origin.clone().into_parts();
        parts.path_and_query = request.uri().path_and_query().cloned();
        *request.uri_mut() = Uri::from_parts(parts).map_err(|_| UpstreamError::InvalidUri)?;
        let client = if websocket {
            &self.websocket_client
        } else {
            &self.client
        };
        timeout(limits.read_timeout, client.request(request))
            .await
            .map_err(|_| UpstreamError::ResponseTimeout)?
            .map_err(UpstreamError::Http)
    }
}

async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok(lookup_host((host, port)).await?.collect())
}

async fn refresh_addresses(
    addresses: Arc<ArcSwap<Vec<SocketAddr>>>,
    host: Arc<str>,
    limits: GateLimits,
    mut resolve: impl AsyncFnMut() -> io::Result<Vec<SocketAddr>>,
) {
    loop {
        sleep(limits.upstream_dns_ttl).await;
        let lookup = resolve();
        tokio::pin!(lookup);
        match timeout(limits.handshake_timeout, &mut lookup).await {
            Ok(Ok(next)) if !next.is_empty() => {
                if next.as_slice() != addresses.load().as_slice() {
                    tracing::debug!(%host, address_count = next.len(), "upstream DNS addresses updated");
                    addresses.store(Arc::new(next));
                }
            }
            Ok(Ok(_)) => tracing::warn!(%host, "upstream DNS returned no addresses"),
            Ok(Err(error)) => tracing::warn!(%host, %error, "upstream DNS refresh failed"),
            Err(_) => {
                tracing::warn!(%host, "upstream DNS refresh timed out");
                // The system resolver may still be running. Wait for it to finish
                // before starting another lookup and discard the late result.
                let _ = lookup.await;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Connector(Arc<UpstreamTransport>, bool);

#[derive(Debug)]
struct UpstreamTransport {
    addresses: Arc<ArcSwap<Vec<SocketAddr>>>,
    transport: Transport,
    limits: GateLimits,
    route_connections: Arc<Semaphore>,
    global_connections: Arc<Semaphore>,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<UpstreamIo>;
    type Error = UpstreamError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        let config = Arc::clone(&self.0);
        let websocket = self.1;
        Box::pin(async move { config.connect(websocket).await })
    }
}

impl UpstreamTransport {
    async fn connect(&self, websocket: bool) -> Result<TokioIo<UpstreamIo>, UpstreamError> {
        let permits = [&self.route_connections, &self.global_connections].map(|semaphore| {
            Arc::clone(semaphore)
                .try_acquire_owned()
                .map_err(|_| UpstreamError::Capacity)
        });
        let [route, global] = permits;
        let permits = [route?, global?];
        let socket = {
            let addresses = self.addresses.load_full();
            timeout(
                self.limits.handshake_timeout,
                TcpStream::connect(addresses.as_slice()),
            )
            .await
            .map_err(|_| UpstreamError::ConnectTimeout)?
            .map_err(UpstreamError::Tcp)?
        };
        let _ = socket.set_nodelay(true);
        let peer = socket.peer_addr().ok();
        let (io, h2): (Pin<Box<dyn AsyncIo>>, bool) = match &self.transport {
            Transport::Http => {
                tracing::debug!(
                    link = "upstream",
                    transport = "http",
                    ?peer,
                    "upstream connection established"
                );
                (Box::pin(timeout_stream(socket, self.limits, false)), false)
            }
            Transport::VerifiedClassicalTls {
                connector,
                http1_connector,
                server_name,
            } => {
                let connector = if websocket {
                    http1_connector
                } else {
                    connector
                };
                let started = tokio::time::Instant::now();
                let tls = timeout(
                    self.limits.handshake_timeout,
                    connector.connect(server_name.clone(), socket),
                )
                .await
                .map_err(|_| UpstreamError::ConnectTimeout)?
                .map_err(UpstreamError::Tls)?;
                let connection = tls.get_ref().1;
                let h2 = connection.alpn_protocol() == Some(b"h2");
                tracing::debug!(
                    link = "upstream", transport = "https", ?peer, h2,
                    tls_version = ?connection.protocol_version(),
                    named_group = ?connection.negotiated_key_exchange_group().map(|group| group.name()),
                    handshake_ms = started.elapsed().as_millis() as u64,
                    "upstream TLS connection established"
                );
                (Box::pin(timeout_stream(tls, self.limits, h2)), h2)
            }
        };
        Ok(TokioIo::new(UpstreamIo {
            io,
            h2,
            _permits: permits,
        }))
    }
}

trait AsyncIo: AsyncRead + AsyncWrite + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Send + Sync> AsyncIo for T {}

struct UpstreamIo {
    io: Pin<Box<dyn AsyncIo>>,
    h2: bool,
    _permits: [OwnedSemaphorePermit; 2],
}

impl Connection for UpstreamIo {
    fn connected(&self) -> Connected {
        if self.h2 {
            Connected::new().negotiated_h2()
        } else {
            Connected::new()
        }
    }
}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.io.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.io.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.as_mut().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{task::yield_now, time::advance};

    #[tokio::test(start_paused = true)]
    async fn dns_refresh_retains_last_good_addresses_until_a_timely_success() {
        let original = SocketAddr::from(([127, 0, 0, 1], 80));
        let replacement = SocketAddr::from(([127, 0, 0, 2], 80));
        let late = SocketAddr::from(([127, 0, 0, 3], 80));
        let addresses = Arc::new(ArcSwap::from_pointee(vec![original]));
        let snapshot = addresses.load_full();
        let limits = GateLimits::default();
        let mut attempt = 0;
        let lookup = async move || {
            attempt += 1;
            match attempt {
                1 => Err(io::ErrorKind::NotFound.into()),
                2 => Ok(Vec::new()),
                3 => {
                    sleep(limits.upstream_dns_ttl * 2).await;
                    Ok(vec![late])
                }
                _ => Ok(vec![replacement]),
            }
        };
        let task = tokio::spawn(refresh_addresses(
            addresses.clone(),
            Arc::from("upstream.example"),
            limits,
            lookup,
        ));
        yield_now().await;
        for _ in 0..3 {
            advance(limits.upstream_dns_ttl).await;
            yield_now().await;
            assert_eq!(addresses.load().as_slice(), &[original]);
        }
        advance(limits.handshake_timeout).await;
        yield_now().await;
        advance(limits.upstream_dns_ttl).await;
        yield_now().await;
        assert_eq!(addresses.load().as_slice(), &[original]);

        advance(limits.upstream_dns_ttl - Duration::from_secs(1)).await;
        yield_now().await;
        assert_eq!(addresses.load().as_slice(), &[original]);

        advance(limits.upstream_dns_ttl).await;
        yield_now().await;
        assert_eq!(addresses.load().as_slice(), &[replacement]);
        assert_eq!(snapshot.as_slice(), &[original]);
        task.abort();
    }
}
