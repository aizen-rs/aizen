use std::{
    error::Error,
    future::Future,
    io,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    time::Duration,
};

use aizen_core::crypto::{HybridServer, IngressPolicy};
use aizen_gate::{Gate, GateLimits};
use clap::{Args, ValueEnum};
use hyper::Uri;
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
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
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let chain = CertificateDer::pem_file_iter(&args.cert)?.collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&args.key)?;
    let policy = match args.policy {
        Policy::HybridPreferred => IngressPolicy::HybridPreferred,
        Policy::HybridRequired => IngressPolicy::HybridRequired,
    };
    let mut roots = crate::public_roots();
    if let Some(ca) = args.upstream_ca {
        for cert in CertificateDer::pem_file_iter(ca)? {
            roots.add(cert?)?;
        }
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

#[cfg(unix)]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
    })
}

#[cfg(not(unix))]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    Ok(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            eprintln!("aizen gate: cannot receive interrupt signal: {error}");
        }
    })
}
