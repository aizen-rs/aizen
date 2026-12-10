use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

use hyper::{
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
};

use crate::{
    upstream::{Driver, Upstream},
    GateLimits,
};

const PQC_GROUP: &str = "x-aizen-pqc-group";

pub(crate) struct IngressMetadata {
    pub(crate) peer_ip: HeaderValue,
    pub(crate) hybrid: bool,
}

/// Streams data frames without collecting payloads. The response owns its driver.
pub(crate) struct ProxyBody {
    incoming: Option<Incoming>,
    _driver: Option<Driver>,
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Some(incoming) = &mut self.incoming {
            loop {
                match Pin::new(&mut *incoming).poll_frame(context) {
                    Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => continue,
                    other => return other,
                }
            }
        }
        Poll::Ready(None)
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
) -> Result<Response<ProxyBody>, Infallible> {
    if request.method() == Method::CONNECT || request.headers().contains_key(header::UPGRADE) {
        return Ok(empty(StatusCode::METHOD_NOT_ALLOWED));
    }
    let path = match request.uri().path_and_query().cloned() {
        Some(path) => path,
        None => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    *request.uri_mut() = Uri::from(path);
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    strip_hop_headers(headers);
    headers.remove("forwarded");
    headers.remove("x-forwarded-host");
    headers.remove(PQC_GROUP);
    headers.insert(header::HOST, upstream.authority.clone());
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    headers.insert("x-forwarded-for", ingress.peer_ip.clone());
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if ingress.hybrid {
        headers.insert(PQC_GROUP, HeaderValue::from_static("X25519MLKEM768"));
    }

    let started = tokio::time::Instant::now();
    let request = request.map(|body| ProxyBody {
        incoming: Some(body),
        _driver: None,
    });
    let response = match upstream.request(request, limits).await {
        Ok((mut response, driver)) => {
            if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                return Ok(empty(StatusCode::BAD_GATEWAY));
            }
            strip_hop_headers(response.headers_mut());
            tracing::debug!(
                link = "upstream",
                status = response.status().as_u16(),
                response_ms = started.elapsed().as_millis() as u64,
                "upstream responded"
            );
            response.map(|body| ProxyBody {
                incoming: Some(body),
                _driver: Some(driver),
            })
        }
        Err(error) => {
            tracing::debug!(link = "upstream", %error, "upstream request failed");
            empty(if error.is_timeout() {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            })
        }
    };
    Ok(response)
}

pub(crate) fn empty(status: StatusCode) -> Response<ProxyBody> {
    let mut response = Response::new(ProxyBody {
        incoming: None,
        _driver: None,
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
