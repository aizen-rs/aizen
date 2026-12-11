use std::{
    convert::Infallible,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use hyper::{
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    upgrade::{self, OnUpgrade},
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
};

use crate::{upstream::Upstream, GateLimits};
use hyper_util::rt::TokioIo;

use tokio::{
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    time::{sleep, Sleep},
};

const PQC_GROUP: &str = "x-aizen-pqc-group";

pub(crate) struct IngressMetadata {
    pub(crate) peer_ip: HeaderValue,
    pub(crate) hybrid: bool,
}

pub(crate) struct WebSocket {
    downstream: OnUpgrade,
    upstream: OnUpgrade,
    _permit: Arc<OwnedSemaphorePermit>,
}

impl WebSocket {
    pub(crate) async fn relay(self) {
        match tokio::try_join!(self.downstream, self.upstream) {
            Ok((downstream, upstream)) => {
                if let Err(error) = tokio::io::copy_bidirectional(
                    &mut TokioIo::new(downstream),
                    &mut TokioIo::new(upstream),
                )
                .await
                {
                    tracing::debug!(%error, "WebSocket relay stopped");
                }
            }
            Err(error) => tracing::debug!(%error, "WebSocket upgrade failed"),
        }
    }
}

/// Streams data frames and applies an idle deadline to each body independently.
pub(crate) struct ProxyBody {
    incoming: Option<Incoming>,
    deadline: Option<Pin<Box<Sleep>>>,
    armed: bool,
    idle_timeout: std::time::Duration,
    _request: Option<Arc<OwnedSemaphorePermit>>,
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        let Some(incoming) = &mut this.incoming else {
            return Poll::Ready(None);
        };
        loop {
            match Pin::new(&mut *incoming).poll_frame(context) {
                Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => continue,
                Poll::Ready(frame) => {
                    this.armed = false;
                    return Poll::Ready(frame.map(|result| result.map_err(Into::into)));
                }
                Poll::Pending => {
                    if !this.armed {
                        let timer = sleep(this.idle_timeout);
                        if let Some(deadline) = &mut this.deadline {
                            deadline.as_mut().reset(timer.deadline());
                        } else {
                            this.deadline = Some(Box::pin(timer));
                        }
                        this.armed = true;
                    }
                    let deadline = this.deadline.as_mut().expect("timer has been installed");
                    return if deadline.as_mut().poll(context).is_ready() {
                        Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP body stalled",
                        )
                        .into())))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.incoming
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }

    fn is_end_stream(&self) -> bool {
        self.incoming.as_ref().is_none_or(Body::is_end_stream)
    }
}

pub(crate) async fn forward(
    mut request: Request<Incoming>,
    upstream: &Upstream,
    ingress: &IngressMetadata,
    limits: GateLimits,
    inflight: &Arc<Semaphore>,
    upgrades: Option<&mpsc::Sender<WebSocket>>,
) -> Result<Response<ProxyBody>, Infallible> {
    let websocket = upgrades.is_some()
        && request.version() == Version::HTTP_11
        && request.method() == Method::GET
        && request.body().is_end_stream()
        && is_websocket_upgrade(request.headers());
    if request.method() == Method::CONNECT
        || (request.headers().contains_key(header::UPGRADE) && !websocket)
    {
        return Ok(empty(StatusCode::METHOD_NOT_ALLOWED));
    }
    let downstream_upgrade = websocket.then(|| upgrade::on(&mut request));
    let Ok(permit) = Arc::clone(inflight).try_acquire_owned() else {
        return Ok(empty(StatusCode::SERVICE_UNAVAILABLE));
    };
    let downstream_version = request.version();
    let path = match request.uri().path_and_query().cloned() {
        Some(path) => path,
        None => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    *request.uri_mut() = Uri::from(path);
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    strip_hop_headers(headers);
    if websocket {
        set_websocket_headers(headers);
    }
    headers.remove("forwarded");
    headers.remove("x-forwarded-host");
    headers.remove(PQC_GROUP);
    headers.insert(header::HOST, upstream.authority.clone());
    headers.insert("x-forwarded-for", ingress.peer_ip.clone());
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if ingress.hybrid {
        headers.insert(PQC_GROUP, HeaderValue::from_static("X25519MLKEM768"));
    }

    let started = tokio::time::Instant::now();
    let permit = Arc::new(permit);
    let request = request.map(|body| ProxyBody {
        incoming: Some(body),
        deadline: None,
        armed: false,
        idle_timeout: limits.read_timeout,
        _request: Some(Arc::clone(&permit)),
    });
    let response = match upstream.request(request, limits, websocket).await {
        Ok(mut response) => {
            if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                let (Some(downstream), Some(upgrades)) = (downstream_upgrade, upgrades) else {
                    return Ok(empty(StatusCode::BAD_GATEWAY));
                };
                if response.version() != Version::HTTP_11
                    || !is_websocket_upgrade(response.headers())
                {
                    return Ok(empty(StatusCode::BAD_GATEWAY));
                }
                let upstream = upgrade::on(&mut response);
                if upgrades
                    .try_send(WebSocket {
                        downstream,
                        upstream,
                        _permit: permit,
                    })
                    .is_err()
                {
                    return Ok(empty(StatusCode::BAD_GATEWAY));
                }
                let mut switching = empty(StatusCode::SWITCHING_PROTOCOLS);
                *switching.headers_mut() = std::mem::take(response.headers_mut());
                strip_hop_headers(switching.headers_mut());
                set_websocket_headers(switching.headers_mut());
                return Ok(switching);
            }
            *response.version_mut() = downstream_version;
            strip_hop_headers(response.headers_mut());
            tracing::debug!(
                link = "upstream",
                status = response.status().as_u16(),
                response_ms = started.elapsed().as_millis() as u64,
                "upstream responded"
            );
            response.map(|body| ProxyBody {
                incoming: Some(body),
                deadline: None,
                armed: false,
                idle_timeout: limits.read_timeout,
                _request: Some(permit),
            })
        }
        Err(error) => {
            tracing::debug!(link = "upstream", %error, "upstream request failed");
            empty(error.status())
        }
    };
    Ok(response)
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let mut protocols = headers.get_all(header::UPGRADE).iter();
    protocols.next().is_some_and(|value| {
        value
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"websocket")
    }) && protocols.next().is_none()
        && headers.get_all(header::CONNECTION).iter().any(|value| {
            value
                .as_bytes()
                .split(|byte| *byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        })
}

fn set_websocket_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

pub(crate) fn empty(status: StatusCode) -> Response<ProxyBody> {
    let mut response = Response::new(ProxyBody {
        incoming: None,
        deadline: None,
        armed: false,
        idle_timeout: std::time::Duration::ZERO,
        _request: None,
    });
    *response.status_mut() = status;
    response
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    // Parse all Connection lines before mutating the map.
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|token| {
            let name = HeaderName::from_bytes(token.trim_ascii()).ok()?;
            (!matches!(
                name.as_str(),
                "close" | "keep-alive" | "upgrade" | "connection"
            ))
            .then_some(name)
        })
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}
