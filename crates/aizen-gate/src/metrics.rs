//! Fixed-cardinality gateway counters and a bounded pull endpoint.

use std::{
    convert::Infallible,
    fmt::Write,
    future::pending,
    io,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};

use aizen_core::net::serve_bounded;
use hyper::{
    body::{Body, Bytes, Frame},
    server::conn::http1,
    service::service_fn,
    Method, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{net::TcpListener, time::timeout};

#[derive(Debug)]
pub(crate) struct Metrics {
    pub(crate) hybrid: AtomicU64,
    pub(crate) classical: AtomicU64,
    pub(crate) rejected: AtomicU64,
    pub(crate) active: AtomicU64,
    pub(crate) reloads: AtomicU64,
    statuses: [AtomicU64; 900],
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            hybrid: AtomicU64::new(0),
            classical: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            active: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            statuses: [const { AtomicU64::new(0) }; 900],
        }
    }
}

impl Metrics {
    pub(crate) fn response(&self, status: StatusCode) {
        self.statuses[usize::from(status.as_u16()) - 100].fetch_add(1, Relaxed);
    }

    pub(crate) fn connection(&self) -> Active<'_> {
        self.active.fetch_add(1, Relaxed);
        Active(&self.active)
    }

    fn render(&self) -> String {
        let mut output = String::new();
        writeln!(output, "# TYPE aizen_gate_tls_handshakes_total counter").unwrap();
        writeln!(
            output,
            "aizen_gate_tls_handshakes_total{{outcome=\"X25519MLKEM768\"}} {}",
            self.hybrid.load(Relaxed)
        )
        .unwrap();
        writeln!(
            output,
            "aizen_gate_tls_handshakes_total{{outcome=\"classical\"}} {}",
            self.classical.load(Relaxed)
        )
        .unwrap();
        writeln!(
            output,
            "aizen_gate_tls_handshakes_total{{outcome=\"rejected\"}} {}",
            self.rejected.load(Relaxed)
        )
        .unwrap();
        writeln!(
            output,
            "# TYPE aizen_gate_active_connections gauge\naizen_gate_active_connections {}",
            self.active.load(Relaxed)
        )
        .unwrap();
        writeln!(output, "# TYPE aizen_gate_certificate_reloads_total counter\naizen_gate_certificate_reloads_total {}", self.reloads.load(Relaxed)).unwrap();
        writeln!(output, "# TYPE aizen_gate_http_responses_total counter").unwrap();
        for (index, count) in self.statuses.iter().enumerate() {
            let count = count.load(Relaxed);
            if count != 0 {
                writeln!(
                    output,
                    "aizen_gate_http_responses_total{{status=\"{}\"}} {count}",
                    index + 100
                )
                .unwrap();
            }
        }
        output
    }
}

pub(crate) struct Active<'a>(&'a AtomicU64);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

pub(crate) async fn serve(listener: TcpListener, metrics: Arc<Metrics>) -> io::Result<()> {
    let deadline = Duration::from_secs(5);
    serve_bounded(
        listener,
        NonZeroUsize::new(16).unwrap(),
        deadline,
        pending(),
        move |socket, _, _| {
            let metrics = Arc::clone(&metrics);
            async move {
                let service = service_fn(move |request: hyper::Request<_>| {
                    let response =
                        if request.method() == Method::GET && request.uri().path() == "/metrics" {
                            Response::builder()
                                .header("content-type", "text/plain; version=0.0.4")
                                .body(Text(Some(metrics.render().into())))
                        } else {
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Text(None))
                        };
                    std::future::ready(Ok::<_, Infallible>(
                        response.expect("static response headers"),
                    ))
                });
                let _ = timeout(
                    deadline,
                    http1::Builder::new()
                        .keep_alive(false)
                        .timer(TokioTimer::new())
                        .header_read_timeout(deadline)
                        .serve_connection(TokioIo::new(socket), service),
                )
                .await;
            }
        },
    )
    .await
}

struct Text(Option<Bytes>);

impl Body for Text {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        std::task::Poll::Ready(self.0.take().map(|data| Ok(Frame::data(data))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    #[tokio::test]
    async fn exposes_counters_and_tracks_connection_guard() {
        let metrics = Arc::new(Metrics::default());
        let active = metrics.connection();
        metrics.hybrid.fetch_add(1, Relaxed);
        metrics.response(StatusCode::NOT_FOUND);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(serve(listener, Arc::clone(&metrics)));
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("aizen_gate_tls_handshakes_total{outcome=\"X25519MLKEM768\"} 1"));
        assert!(response.contains("aizen_gate_http_responses_total{status=\"404\"} 1"));
        assert!(response.contains("aizen_gate_active_connections 1"));
        drop(active);
        assert_eq!(metrics.active.load(Relaxed), 0);
        task.abort();
    }
}
