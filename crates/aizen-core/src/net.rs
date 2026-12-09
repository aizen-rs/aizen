//! Shared listener capacity and graceful drain for long-running TCP services.

use std::{future::Future, io, net::SocketAddr, num::NonZeroUsize, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};

/// Per-connection notification that the listener is draining.
pub struct ConnectionDrain(watch::Receiver<bool>);

impl ConnectionDrain {
    /// Wait for the service to stop accepting new work.
    pub async fn started(&mut self) {
        if !*self.0.borrow_and_update() {
            let _ = self.0.changed().await;
        }
    }
}

/// Accept up to the active task limit, then drain connection tasks on shutdown.
pub async fn serve_bounded<F, Task>(
    listener: TcpListener,
    max_connections: NonZeroUsize,
    shutdown_timeout: Duration,
    shutdown: impl Future<Output = ()>,
    mut handle: F,
) -> io::Result<()>
where
    F: FnMut(TcpStream, SocketAddr, ConnectionDrain) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    let (drain, _) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    let result = loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break Ok(()),
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "connection task failed");
                }
            }
            accepted = listener.accept(), if connections.len() < max_connections.get() => {
                match accepted {
                    Ok((socket, peer)) => {
                        connections.spawn(handle(socket, peer, ConnectionDrain(drain.subscribe())));
                    }
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted) => continue,
                    Err(error) => break Err(error),
                }
            }
        }
    };
    drop(listener);
    drain.send_replace(true);
    if timeout(shutdown_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(
            remaining_connections = connections.len(),
            "drain deadline reached"
        );
        connections.shutdown().await;
    }
    result
}
