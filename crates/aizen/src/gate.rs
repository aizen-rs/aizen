use std::{
    error::Error,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::PathBuf,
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
    #[arg(long, conflicts_with_all = ["upstream", "cert", "key", "upstream_ca", "policy"])]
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
    #[serde(default)]
    policy: Policy,
}

fn load_routes(path: &std::path::Path) -> Result<Vec<VirtualHostConfig>, Box<dyn Error>> {
    let file: ConfigFile = toml::from_str(&std::fs::read_to_string(path)?)?;
    let directory = path.parent().unwrap_or(std::path::Path::new("."));
    file.routes
        .into_iter()
        .map(|route| {
            let (chain, key) = identity(&directory.join(route.cert), &directory.join(route.key))?;
            let mut roots = crate::public_roots();
            if let Some(ca) = route.upstream_ca {
                crate::add_pem_roots(&mut roots, &directory.join(ca))?;
            }
            Ok(VirtualHostConfig {
                domain: route.domain,
                identity: TlsIdentity { chain, key },
                policy: route.policy.into(),
                upstream: route.upstream.parse()?,
                upstream_roots: roots,
            })
        })
        .collect()
}

pub(crate) async fn run(args: GateArgs) -> Result<(), Box<dyn Error>> {
    init_logging();
    let limits = GateLimits {
        max_connections: args.max_connections,
        handshake_timeout: Duration::from_secs(args.handshake_timeout.get()),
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
    let gate = if let Some(path) = args.config {
        Gate::from_routes_with_http_limits(load_routes(&path)?, limits, http).await?
    } else {
        let (chain, key) = identity(
            args.cert.as_deref().ok_or("missing --cert")?,
            args.key.as_deref().ok_or("missing --key")?,
        )?;
        let mut roots = crate::public_roots();
        if let Some(ca) = args.upstream_ca {
            crate::add_pem_roots(&mut roots, &ca)?;
        }
        let ingress = HybridServer::for_ingress(args.policy.into(), chain, key)?;
        Gate::with_http_limits(
            ingress,
            args.upstream.ok_or("missing --upstream")?,
            roots,
            limits,
            http,
        )
        .await?
    };
    let listener = TcpListener::bind(args.listen).await?;
    let shutdown = shutdown_signal()?;
    eprintln!("aizen gate listening on {}", listener.local_addr()?);
    gate.serve(listener, shutdown).await?;
    Ok(())
}
