use std::{
    error::Error,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    time::Duration,
};

use crate::service::{identity, init_logging, shutdown_signal};
use aizen_core::crypto::{HybridServer, IngressPolicy};
use aizen_gate::{Gate, GateLimits};
use clap::{Args, ValueEnum};
use hyper::Uri;
use tokio::net::TcpListener;

#[derive(Args)]
pub(crate) struct GateArgs {
    /// Address and port for incoming TLS connections.
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,
    /// HTTP or HTTPS upstream origin, including the scheme.
    #[arg(long)]
    upstream: Uri,
    /// PEM-encoded server certificate chain, with the leaf first.
    #[arg(long)]
    cert: PathBuf,
    /// PEM-encoded private key for the server certificate.
    #[arg(long)]
    key: PathBuf,
    /// Additional PEM trust roots for an HTTPS upstream.
    #[arg(long)]
    upstream_ca: Option<PathBuf>,
    /// Incoming TLS key exchange policy.
    #[arg(long, value_enum, default_value = "hybrid-preferred")]
    policy: Policy,
    /// Maximum concurrent client connections, including handshakes.
    #[arg(long, default_value = "256")]
    max_connections: NonZeroUsize,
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

#[derive(Clone, Copy, ValueEnum)]
enum Policy {
    HybridPreferred,
    HybridRequired,
}

pub(crate) async fn run(args: GateArgs) -> Result<(), Box<dyn Error>> {
    init_logging();
    let (chain, key) = identity(&args.cert, &args.key)?;
    let policy = match args.policy {
        Policy::HybridPreferred => IngressPolicy::HybridPreferred,
        Policy::HybridRequired => IngressPolicy::HybridRequired,
    };
    let mut roots = crate::public_roots();
    if let Some(ca) = args.upstream_ca {
        crate::add_pem_roots(&mut roots, &ca)?;
    }
    let limits = GateLimits {
        max_connections: args.max_connections,
        handshake_timeout: Duration::from_secs(args.handshake_timeout.get()),
        read_timeout: Duration::from_secs(args.read_timeout.get()),
        write_timeout: Duration::from_secs(args.write_timeout.get()),
        shutdown_timeout: Duration::from_secs(args.shutdown_timeout.get()),
    };
    let ingress = HybridServer::for_ingress(policy, chain, key)?;
    let gate = Gate::new(ingress, args.upstream, roots, limits).await?;
    let listener = TcpListener::bind(args.listen).await?;
    let shutdown = shutdown_signal()?;
    eprintln!("aizen gate listening on {}", listener.local_addr()?);
    gate.serve(listener, shutdown).await?;
    Ok(())
}
