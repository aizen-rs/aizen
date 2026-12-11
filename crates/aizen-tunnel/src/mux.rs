//! Yamux runs only over an authorized tunnel stream. A single task drives each
//! session while its bounded set of independent TCP relays handles application bytes.

use std::{
    future::{pending, poll_fn, Future},
    io,
    pin::Pin,
    sync::Arc,
    task::Poll,
};

use aizen_core::crypto::{AuthorizedHybridStream, HybridServer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
    task::JoinSet,
    time::{sleep_until, timeout, timeout_at, Instant},
};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Stream};

use super::{io_deadline, nodelay, relay, serve_bounded, ConnectionDrain, Mode, Tunnel};

const READY: [u8; 4] = *b"AZM1";
// Send a byte even for server-first protocols so Yamux emits the opening frame.
const OPEN: u8 = 1;
const STREAM_READY: u8 = 2;
const STREAM_WINDOW: usize = 256 * 1024;
type Session = Connection<Compat<AuthorizedHybridStream<TcpStream>>>;

pub(super) async fn serve(
    tunnel: Tunnel,
    listener: TcpListener,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let limits = tunnel.limits;
    let max = limits.max_connections.get();
    let window = max.checked_mul(STREAM_WINDOW).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "mux receive window overflow")
    })?;
    let mut config = Config::default();
    config
        .set_max_num_streams(1)
        .set_max_connection_receive_window(Some(window))
        .set_max_num_streams(max);

    if let Mode::Server(_) = &tunnel.mode {
        let tunnel = Arc::new(tunnel);
        let capacity = Arc::new(Semaphore::new(max));
        return serve_bounded(
            listener,
            limits.max_connections,
            limits.shutdown_timeout,
            shutdown,
            move |socket, peer, drain| {
                let tunnel = Arc::clone(&tunnel);
                let capacity = Arc::clone(&capacity);
                let config = config.clone();
                async move {
                    let Mode::Server(endpoint) = &tunnel.mode else {
                        unreachable!("the listener accepts mux server connections only");
                    };
                    if let Err(error) =
                        server_session(socket, endpoint, config, tunnel.as_ref(), capacity, drain)
                            .await
                    {
                        tracing::debug!(%peer, %error, "mux server session ended");
                    }
                }
            },
        )
        .await;
    }

    let Mode::Client {
        endpoint,
        server_name,
    } = &tunnel.mode
    else {
        unreachable!("the server branch has returned");
    };
    let mut listener = Some(listener);
    tokio::pin!(shutdown);
    while let Some(bound) = listener.as_ref() {
        let socket = tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            accepted = bound.accept() => match accepted {
                Ok((socket, _)) => socket,
                Err(error) if retry_accept(&error) => continue,
                Err(error) => return Err(error),
            },
        };
        let session = tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            session = tunnel.connect_peer(endpoint, server_name, READY) => session,
        };
        match session {
            Ok(tls) => {
                tracing::debug!("authenticated mux client session ready");
                let session = Connection::new(tls.compat(), config.clone(), yamux::Mode::Client);
                client_session(&tunnel, session, &mut listener, shutdown.as_mut(), socket).await?;
            }
            Err(error) => tracing::debug!(%error, "mux client session setup failed"),
        }
    }
    Ok(())
}

async fn client_session(
    tunnel: &Tunnel,
    mut session: Session,
    listener: &mut Option<TcpListener>,
    mut shutdown: Pin<&mut impl Future<Output = ()>>,
    first: TcpStream,
) -> io::Result<()> {
    let limits = tunnel.limits;
    let mut jobs = JoinSet::new();
    let mut waiting = Some((first, Instant::now() + limits.connect_timeout));
    let mut draining = None;
    let (cancel_setup, setup_status) = watch::channel(());
    let mut cancel_setup = Some(cancel_setup);
    loop {
        if let Some(deadline) = draining.filter(|_| jobs.is_empty()) {
            let _ = timeout_at(deadline, poll_fn(|cx| session.poll_close(cx))).await;
            break;
        }

        tokio::select! {
            biased;
            () = &mut shutdown, if listener.is_some() => {
                listener.take();
                waiting.take();
                cancel_setup.take();
                draining = Some(Instant::now() + limits.shutdown_timeout);
            }
            () = wait_until(draining) => break,
            () = wait_until(waiting.as_ref().map(|(_, deadline)| *deadline)) => {
                waiting.take();
            }
            Some(result) = jobs.join_next(), if !jobs.is_empty() => log_worker(result),
            event = poll_fn(|cx| {
                // Always drive inbound frames, including stream ACKs and close frames.
                if let Poll::Ready(result) = session.poll_next_inbound(cx) {
                    return Poll::Ready(Err(result));
                }
                if waiting.is_some() {
                    return session.poll_new_outbound(cx).map(Ok);
                }
                Poll::Pending
            }) => match event {
                Ok(Ok(stream)) => {
                    let (socket, _) = waiting.take().expect("outbound stream has a local socket");
                    let mut setup_status = setup_status.clone();
                    jobs.spawn(async move {
                        if let Err(error) = client_stream(socket, stream, limits, &mut setup_status).await {
                            tracing::debug!(%error, "mux client stream closed");
                        }
                    });
                }
                Ok(Err(error)) | Err(Some(Err(error))) => {
                    tracing::debug!(%error, "mux client session ended");
                    break;
                }
                Err(Some(Ok(_))) => {
                    tracing::warn!("mux server attempted to initiate a stream");
                    break;
                }
                Err(None) => {
                    let deadline = draining.unwrap_or_else(|| Instant::now() + limits.shutdown_timeout);
                    let _ = timeout_at(deadline, drain_jobs(&mut jobs)).await;
                    break;
                }
            },
            accepted = async { listener.as_ref().expect("active listener").accept().await },
                if listener.is_some() && waiting.is_none() && jobs.len() < limits.max_connections.get() => {
                match accepted {
                    Ok((socket, _)) => waiting = Some((socket, Instant::now() + limits.connect_timeout)),
                    Err(error) if retry_accept(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    jobs.shutdown().await;
    Ok(())
}

async fn client_stream(
    socket: TcpStream,
    stream: Stream,
    limits: super::TunnelLimits,
    setup_status: &mut watch::Receiver<()>,
) -> Result<(), super::ConnectionError> {
    nodelay(&socket)?;
    let mut stream = stream.compat();
    tokio::select! {
        biased;
        _ = setup_status.changed() => return Ok(()),
        ready = async {
            io_deadline(limits.connect_timeout, "mux stream open", async {
                stream.write_u8(OPEN).await?;
                stream.flush().await
            }).await?;
            let marker = io_deadline(limits.connect_timeout, "mux stream readiness", stream.read_u8()).await?;
            if marker != STREAM_READY {
                return Err(super::ConnectionError::InvalidReadiness);
            }
            Ok(())
        } => ready?,
    }
    transfer(socket, stream, limits).await
}

async fn server_session(
    socket: TcpStream,
    endpoint: &HybridServer,
    config: Config,
    tunnel: &Tunnel,
    capacity: Arc<Semaphore>,
    mut drain: ConnectionDrain,
) -> Result<(), super::ConnectionError> {
    let limits = tunnel.limits;
    let mut tls = tokio::select! {
        biased;
        _ = drain.started() => return Ok(()),
        tls = async {
            nodelay(&socket)?;
            let tls = timeout(limits.connect_timeout, endpoint.accept(socket))
                .await
                .map_err(|_| super::ConnectionError::Timeout("tunnel TLS handshake"))??;
            Ok::<_, super::ConnectionError>(tls)
        } => tls?,
    };
    tokio::select! {
        biased;
        _ = drain.started() => return Ok(()),
        ready = tunnel.write_ready(&mut tls, READY) => ready?,
    }
    tracing::debug!("authenticated mux server session ready");
    let mut session = Connection::new(tls.compat(), config, yamux::Mode::Server);
    let mut jobs = JoinSet::new();
    // Closing the sender cancels setup only. Relays that have started keep draining.
    let (cancel_setup, setup_status) = watch::channel(());
    let mut cancel_setup = Some(cancel_setup);
    loop {
        if cancel_setup.is_none() && jobs.is_empty() {
            let _ = timeout(limits.connect_timeout, poll_fn(|cx| session.poll_close(cx))).await;
            break;
        }

        tokio::select! {
            biased;
            _ = drain.started(), if cancel_setup.is_some() => {
                cancel_setup.take();
            }
            Some(result) = jobs.join_next(), if !jobs.is_empty() => log_worker(result),
            inbound = poll_fn(|cx| session.poll_next_inbound(cx)) => match inbound {
                Some(Ok(stream)) if cancel_setup.is_some() => {
                    let Ok(permit) = Arc::clone(&capacity).try_acquire_owned() else {
                        // Dropping an unaccepted stream resets it without opening a backend socket.
                        continue;
                    };
                    let destination = tunnel.destination.clone();
                    let mut setup_status = setup_status.clone();
                    jobs.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = server_stream(stream, destination, limits, &mut setup_status).await {
                            tracing::debug!(%error, "mux server stream closed");
                        }
                    });
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    tracing::debug!(%error, "mux server transport closed");
                    break;
                }
                None => {
                    // A peer GOAWAY can arrive while final frames are still buffered
                    // in the streams. Give relays time to deliver them to TCP.
                    let _ = timeout(limits.shutdown_timeout, drain_jobs(&mut jobs)).await;
                    break;
                }
            }
        }
    }
    jobs.shutdown().await;
    Ok(())
}

async fn server_stream(
    stream: Stream,
    destination: Arc<[std::net::SocketAddr]>,
    limits: super::TunnelLimits,
    setup_status: &mut watch::Receiver<()>,
) -> Result<(), super::ConnectionError> {
    let mut stream = stream.compat();
    let target = tokio::select! {
        biased;
        _ = setup_status.changed() => return Ok(()),
        target = async {
            let marker = io_deadline(limits.connect_timeout, "mux stream open", stream.read_u8()).await?;
            if marker != OPEN {
                return Err(super::ConnectionError::InvalidReadiness);
            }
            let target = super::dial(&destination, limits.connect_timeout).await?;
            io_deadline(limits.connect_timeout, "mux stream readiness", async {
                stream.write_u8(STREAM_READY).await?;
                stream.flush().await
            }).await?;
            Ok::<_, super::ConnectionError>(target)
        } => target?,
    };
    transfer(target, stream, limits).await
}

async fn transfer(
    socket: TcpStream,
    stream: Compat<Stream>,
    limits: super::TunnelLimits,
) -> Result<(), super::ConnectionError> {
    relay::transfer(socket, stream, limits.idle_timeout)
        .await
        .map_err(|source| super::ConnectionError::Io {
            stage: "mux relay",
            source,
        })?;
    Ok(())
}

async fn drain_jobs(jobs: &mut JoinSet<()>) {
    while let Some(result) = jobs.join_next().await {
        log_worker(result);
    }
}

async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}

fn retry_accept(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
    )
}

fn log_worker(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        tracing::warn!(%error, "mux stream task failed");
    }
}
