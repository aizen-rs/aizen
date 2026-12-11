use std::{
    error::Error,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    time::Duration,
};

use aizen_core::crypto::{HybridClient, HybridServer};
use aizen_tunnel::{Tunnel, TunnelLimits};
use clap::{Args, Subcommand};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::net::TcpListener;

use crate::service::{identity, init_logging, shutdown_signal};

#[derive(Args)]
pub(crate) struct TunnelArgs {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Accept local application TCP connections and send them to a tunnel server.
    Client {
        /// Local plaintext TCP address.
        #[arg(long, default_value = "127.0.0.1:7000")]
        listen: SocketAddr,
        /// Tunnel server hostname or IP and port.
        #[arg(long)]
        remote: String,
        /// Certificate name to verify, defaulting to the host in --remote.
        #[arg(long)]
        server_name: Option<String>,
        #[command(flatten)]
        common: Common,
    },
    /// Authenticate tunnel clients and relay them to a fixed TCP target.
    Server {
        /// Address for incoming tunnel TLS connections.
        #[arg(long, default_value = "127.0.0.1:9443")]
        listen: SocketAddr,
        /// Fixed target hostname or IP and port.
        #[arg(long)]
        target: String,
        #[command(flatten)]
        common: Common,
    },
}

#[derive(Args)]
struct Common {
    /// PEM certificate chain for this endpoint, leaf first.
    #[arg(long)]
    cert: PathBuf,
    /// PEM private key for this endpoint.
    #[arg(long)]
    key: PathBuf,
    /// PEM trust roots for authenticating the tunnel peer.
    #[arg(long)]
    ca_cert: PathBuf,
    /// Multiplex TCP streams over one authenticated TLS session. Enable on both endpoints.
    #[arg(long)]
    mux: bool,
    /// Maximum active connections, including setup.
    #[arg(long, default_value = "256")]
    max_connections: NonZeroUsize,
    /// Deadline per connection setup phase, in seconds.
    #[arg(long, default_value = "5")]
    connect_timeout: NonZeroU64,
    /// Maximum time without byte progress in either direction, in seconds.
    #[arg(long, default_value = "300")]
    idle_timeout: NonZeroU64,
    /// Maximum time to drain established tunnels after shutdown, in seconds.
    #[arg(long, default_value = "15")]
    shutdown_timeout: NonZeroU64,
}

impl Common {
    fn limits(&self) -> TunnelLimits {
        TunnelLimits {
            max_connections: self.max_connections,
            connect_timeout: Duration::from_secs(self.connect_timeout.get()),
            idle_timeout: Duration::from_secs(self.idle_timeout.get()),
            shutdown_timeout: Duration::from_secs(self.shutdown_timeout.get()),
        }
    }

    fn peer_roots(&self) -> Result<RootCertStore, Box<dyn Error>> {
        let mut roots = RootCertStore::empty();
        crate::add_pem_roots(&mut roots, &self.ca_cert)?;
        Ok(roots)
    }
}

pub(crate) async fn run(args: TunnelArgs) -> Result<(), Box<dyn Error>> {
    init_logging();
    let (mode, listen, tunnel) = match args.mode {
        Mode::Client {
            listen,
            remote,
            server_name,
            common,
        } => {
            let name = match server_name {
                Some(name) => name,
                None => remote_host(&remote)?.into(),
            };
            let name = ServerName::try_from(name)?;
            let (chain, key) = identity(&common.cert, &common.key)?;
            let endpoint = HybridClient::new(common.peer_roots()?, chain, key)?;
            let tunnel = Tunnel::client(endpoint, name, &remote, common.limits()).await?;
            (
                "client",
                listen,
                if common.mux {
                    tunnel.with_mux()
                } else {
                    tunnel
                },
            )
        }
        Mode::Server {
            listen,
            target,
            common,
        } => {
            let (chain, key) = identity(&common.cert, &common.key)?;
            let endpoint = HybridServer::new(common.peer_roots()?, chain, key)?;
            let tunnel = Tunnel::server(endpoint, &target, common.limits()).await?;
            (
                "server",
                listen,
                if common.mux {
                    tunnel.with_mux()
                } else {
                    tunnel
                },
            )
        }
    };
    let listener = TcpListener::bind(listen).await?;
    let shutdown = shutdown_signal()?;
    eprintln!(
        "aizen tunnel {mode} listening on {}",
        listener.local_addr()?
    );
    tunnel.serve(listener, shutdown).await?;
    Ok(())
}

fn remote_host(remote: &str) -> Result<&str, &'static str> {
    let (host, port) = remote
        .rsplit_once(':')
        .ok_or("remote must include a host and port")?;
    port.parse::<std::num::NonZeroU16>()
        .map_err(|_| "remote port must be between 1 and 65535")?;
    if host.starts_with('[') {
        return host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .ok_or("an IPv6 remote must be enclosed in brackets");
    }
    if host.is_empty() || host.contains(':') {
        return Err("remote must be a host and port with IPv6 addresses in brackets");
    }
    Ok(host)
}
