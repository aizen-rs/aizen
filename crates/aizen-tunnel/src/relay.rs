use std::{
    io,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use aizen_core::crypto::AuthorizedHybridStream;
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::{sleep, Instant},
};

/// The relay accepts only the TLS stream admitted by core.
pub(crate) async fn copy(
    local: TcpStream,
    peer: AuthorizedHybridStream<TcpStream>,
    idle: Duration,
) -> io::Result<(u64, u64)> {
    transfer(local, peer, idle).await
}

pub(crate) async fn transfer<A, B>(left: A, right: B, idle: Duration) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Activity {
        epoch: Instant::now(),
        last: AtomicU64::new(0),
    };
    let mut left = Observed {
        io: left,
        activity: &activity,
    };
    let mut right = Observed {
        io: right,
        activity: &activity,
    };
    let relay = copy_bidirectional(&mut left, &mut right);
    tokio::pin!(relay);

    // One timer covers the whole connection. Progress in either direction keeps it alive.
    let deadline = async {
        loop {
            let remaining = idle.saturating_sub(activity.since_last_progress());
            if remaining.is_zero() {
                return io::Error::new(io::ErrorKind::TimedOut, "tunnel idle deadline reached");
            }
            sleep(remaining).await;
        }
    };

    tokio::select! {
        biased;
        transferred = &mut relay => transferred,
        error = deadline => Err(error),
    }
}

struct Activity {
    epoch: Instant,
    last: AtomicU64,
}

impl Activity {
    fn record(&self) {
        let nanos = u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last.store(nanos, Ordering::Relaxed);
    }

    fn since_last_progress(&self) -> Duration {
        self.epoch
            .elapsed()
            .saturating_sub(Duration::from_nanos(self.last.load(Ordering::Relaxed)))
    }
}

struct Observed<'a, IO> {
    io: IO,
    activity: &'a Activity,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Observed<'_, IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.io).poll_read(context, buffer);
        if matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            this.activity.record();
        }
        result
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Observed<'_, IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_write(context, bytes);
        if matches!(result, Poll::Ready(Ok(written)) if written != 0) {
            this.activity.record();
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn one_way_progress_prevents_idle_timeout() {
        let (mut source, left) = duplex(8);
        let (right, mut destination) = duplex(8);
        let relay = tokio::spawn(transfer(left, right, Duration::from_secs(5)));
        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(4)).await;
            source.write_all(b"x").await.unwrap();
            assert_eq!(destination.read_u8().await.unwrap(), b'x');
        }
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            relay.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
