use std::{
    error::Error,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::service::{identity, init_logging, shutdown_signal};
use aizen_core::crypto::{HybridServer, IngressPolicy};
use aizen_gate::{Gate, GateLimits, HttpLimits, TlsIdentity, VirtualHostConfig};
use clap::{Args, ValueEnum};
use hyper::Uri;
use serde::Deserialize;
use tokio::net::TcpListener;

#[derive(Args)]
pub(crate) struct GateArgs {
    /// Address and port for incoming TLS connections.
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,
    /// TOML file defining exact-name SNI routes.
    #[arg(long, conflicts_with_all = ["upstream", "cert", "key", "upstream_ca", "client_ca", "policy"])]
    config: Option<PathBuf>,
    /// HTTP or HTTPS upstream origin, including the scheme.
    #[arg(long, required_unless_present = "config")]
    upstream: Option<Uri>,
    /// PEM-encoded server certificate chain, with the leaf first.
    #[arg(long, required_unless_present = "config")]
    cert: Option<PathBuf>,
    /// PEM-encoded private key for the server certificate.
    #[arg(long, required_unless_present = "config")]
    key: Option<PathBuf>,
    /// Additional PEM trust roots for an HTTPS upstream.
    #[arg(long)]
    upstream_ca: Option<PathBuf>,
    /// PEM trust roots for mandatory downstream client certificates.
    #[arg(long)]
    client_ca: Option<PathBuf>,
    /// Incoming TLS key exchange policy.
    #[arg(long, value_enum, default_value = "hybrid-preferred")]
    policy: Policy,
    /// Maximum concurrent client connections, including handshakes.
    #[arg(long, default_value = "256")]
    max_connections: NonZeroUsize,
    /// Maximum in-flight HTTP requests across ingress connections.
    #[arg(long, default_value = "256")]
    max_inflight_requests: NonZeroUsize,
    /// Maximum open upstream TCP connections across all routes.
    #[arg(long, default_value = "256")]
    max_upstream_connections: NonZeroUsize,
    /// Maximum open upstream TCP connections per route.
    #[arg(long, default_value = "8")]
    max_connections_per_upstream: NonZeroUsize,
    /// Maximum concurrent streams per inbound HTTP/2 connection.
    #[arg(long, default_value = "32")]
    max_streams_per_connection: NonZeroU32,
    /// Maximum uncompressed HTTP/2 header list size in bytes.
    #[arg(long, default_value = "65536")]
    max_header_bytes: NonZeroU32,
    /// Deadline in seconds for each TCP connect or TLS handshake.
    #[arg(long, default_value = "5")]
    handshake_timeout: NonZeroU64,
    /// Interval in seconds between upstream hostname lookups.
    #[arg(long, default_value = "30")]
    upstream_dns_ttl: NonZeroU64,
    /// Optional plain HTTP listener for Prometheus metrics.
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
    /// Read idle and HTTP header deadline in seconds.
    #[arg(long, default_value = "30")]
    read_timeout: NonZeroU64,
    /// Write idle deadline in seconds.
    #[arg(long, default_value = "30")]
    write_timeout: NonZeroU64,
    /// Grace period in seconds to finish in-flight work.
    #[arg(long, default_value = "15")]
    shutdown_timeout: NonZeroU64,
}

#[derive(Clone, Copy, Default, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
enum Policy {
    #[default]
    HybridPreferred,
    HybridRequired,
}

impl From<Policy> for IngressPolicy {
    fn from(policy: Policy) -> Self {
        match policy {
            Policy::HybridPreferred => Self::HybridPreferred,
            Policy::HybridRequired => Self::HybridRequired,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    routes: Vec<RouteFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    domain: String,
    cert: PathBuf,
    key: PathBuf,
    upstream: String,
    upstream_ca: Option<PathBuf>,
    client_ca: Option<PathBuf>,
    #[serde(default)]
    policy: Policy,
}

struct IdentityFiles {
    domain: String,
    cert: PathBuf,
    key: PathBuf,
}

impl IdentityFiles {
    fn load(&self) -> Result<TlsIdentity, Box<dyn Error>> {
        let (chain, key) = identity(&self.cert, &self.key)?;
        Ok(TlsIdentity { chain, key })
    }
}

fn load_routes(
    path: &Path,
) -> Result<(Vec<VirtualHostConfig>, Vec<IdentityFiles>), Box<dyn Error>> {
    let file: ConfigFile = toml::from_str(&std::fs::read_to_string(path)?)?;
    let directory = path.parent().unwrap_or(Path::new("."));
    let mut configs = Vec::with_capacity(file.routes.len());
    let mut files = Vec::with_capacity(file.routes.len());
    for route in file.routes {
        let paths = IdentityFiles {
            domain: route.domain,
            cert: directory.join(route.cert),
            key: directory.join(route.key),
        };
        let mut roots = crate::public_roots();
        if let Some(ca) = route.upstream_ca {
            crate::add_pem_roots(&mut roots, &directory.join(ca))?;
        }
        configs.push(VirtualHostConfig {
            domain: paths.domain.clone(),
            identity: paths.load()?,
            policy: route.policy.into(),
            client_ca: route
                .client_ca
                .map(|ca| load_client_ca(&directory.join(ca)))
                .transpose()?,
            upstream: route.upstream.parse()?,
            upstream_roots: roots,
        });
        files.push(paths);
    }
    Ok((configs, files))
}

fn load_client_ca(path: &Path) -> Result<Arc<rustls::RootCertStore>, Box<dyn Error>> {
    let mut roots = rustls::RootCertStore::empty();
    crate::add_pem_roots(&mut roots, path)?;
    Ok(Arc::new(roots))
}

pub(crate) async fn run(args: GateArgs) -> Result<(), Box<dyn Error>> {
    init_logging();
    let limits = GateLimits {
        max_connections: args.max_connections,
        handshake_timeout: Duration::from_secs(args.handshake_timeout.get()),
        upstream_dns_ttl: Duration::from_secs(args.upstream_dns_ttl.get()),
        read_timeout: Duration::from_secs(args.read_timeout.get()),
        write_timeout: Duration::from_secs(args.write_timeout.get()),
        shutdown_timeout: Duration::from_secs(args.shutdown_timeout.get()),
    };
    let http = HttpLimits {
        max_inflight_requests: args.max_inflight_requests,
        max_upstream_connections: args.max_upstream_connections,
        max_connections_per_upstream: args.max_connections_per_upstream,
        max_streams_per_connection: args.max_streams_per_connection,
        max_header_bytes: args.max_header_bytes,
    };
    let (gate, files) = if let Some(path) = args.config {
        let (routes, files) = load_routes(&path)?;
        (
            Gate::from_routes_with_http_limits(routes, limits, http).await?,
            files,
        )
    } else {
        let (chain, key) = identity(
            args.cert.as_deref().ok_or("missing --cert")?,
            args.key.as_deref().ok_or("missing --key")?,
        )?;
        let mut roots = crate::public_roots();
        if let Some(ca) = args.upstream_ca {
            crate::add_pem_roots(&mut roots, &ca)?;
        }
        let client_ca = args.client_ca.as_deref().map(load_client_ca).transpose()?;
        let ingress =
            HybridServer::for_ingress_with_client_ca(args.policy.into(), chain, key, client_ca)?;
        (
            Gate::with_http_limits(
                ingress,
                args.upstream.ok_or("missing --upstream")?,
                roots,
                limits,
                http,
            )
            .await?,
            Vec::new(),
        )
    };
    let gate = if let Some(address) = args.metrics_listen {
        let listener = TcpListener::bind(address).await?;
        eprintln!("aizen gate metrics listening on {}", listener.local_addr()?);
        gate.with_metrics_listener(listener)
    } else {
        gate
    };
    let listener = TcpListener::bind(args.listen).await?;
    let shutdown = shutdown_signal()?;
    #[cfg(unix)]
    if let Some(handle) = gate.reload_handle() {
        return serve_with_reload(gate, listener, shutdown, handle, files).await;
    }
    #[cfg(not(unix))]
    drop(files);
    eprintln!("aizen gate listening on {}", listener.local_addr()?);
    gate.serve(listener, shutdown).await?;
    Ok(())
}

#[cfg(unix)]
async fn serve_with_reload(
    gate: Gate,
    listener: TcpListener,
    shutdown: impl std::future::Future<Output = ()>,
    handle: aizen_gate::ReloadHandle,
    files: Vec<IdentityFiles>,
) -> Result<(), Box<dyn Error>> {
    use std::sync::Arc;
    use tokio::signal::unix::{signal, SignalKind};

    let mut hangup = signal(SignalKind::hangup())?;
    let files = Arc::new(files);
    eprintln!("aizen gate listening on {}", listener.local_addr()?);
    let server = gate.serve(listener, shutdown);
    tokio::pin!(server);
    loop {
        tokio::select! {
            biased;
            result = &mut server => return result.map_err(Into::into),
            Some(()) = hangup.recv() => {
                let files = Arc::clone(&files);
                let handle = handle.clone();
                let mut worker = tokio::task::spawn_blocking(move || {
                    let identities = files.iter().map(|file| {
                        file.load().map(|identity| (file.domain.clone(), identity))
                            .map_err(|error| format!("{}: {error}", file.domain))
                    }).collect::<Result<Vec<_>, _>>()?;
                    handle.reload_identities(identities).map_err(|error| error.to_string())
                });
                // Keep the listener live while one candidate is being validated.
                let result = tokio::select! {
                    biased;
                    result = &mut server => return result.map_err(Into::into),
                    result = &mut worker => result,
                };
                match result {
                    Ok(Ok(())) => eprintln!("aizen gate: TLS identities reloaded"),
                    Ok(Err(error)) => eprintln!("aizen gate: TLS identity reload rejected: {error}"),
                    Err(error) => eprintln!("aizen gate: TLS reload worker failed: {error}"),
                }
            }
        }
    }
}
