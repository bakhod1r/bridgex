//! Admin HTTP endpoint: `/metrics` (Prometheus) and `/healthz`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::metrics::Metrics;

const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const METRICS_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Serve until `stop` is cancelled. `shutting_down` flips `/healthz` to 503 while the server
/// drains; the admin endpoint itself outlives the drain so orchestrators can observe it.
pub(crate) async fn serve(
    listener: TcpListener,
    metrics: Arc<Metrics>,
    shutting_down: CancellationToken,
    stop: CancellationToken,
    conns: TaskTracker,
) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            res = listener.accept() => match res {
                Ok((sock, _)) => {
                    conns.spawn(connection(
                        sock,
                        Arc::clone(&metrics),
                        shutting_down.clone(),
                        stop.clone(),
                    ));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "admin accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

async fn connection(
    sock: tokio::net::TcpStream,
    metrics: Arc<Metrics>,
    shutting_down: CancellationToken,
    stop: CancellationToken,
) {
    let svc = service_fn(move |req| {
        let (m, s) = (Arc::clone(&metrics), shutting_down.clone());
        async move { Ok::<_, Infallible>(route(&req, &m, &s)) }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(sock), svc);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "admin connection ended");
            }
        }
        () = stop.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

fn text(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

fn route(
    req: &Request<Incoming>,
    metrics: &Metrics,
    shutting_down: &CancellationToken,
) -> Response<Full<Bytes>> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return text(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain",
            b"method not allowed\n".to_vec(),
        );
    }
    match req.uri().path() {
        "/metrics" => text(StatusCode::OK, METRICS_TYPE, metrics.render()),
        "/healthz" if shutting_down.is_cancelled() => text(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            b"shutting down\n".to_vec(),
        ),
        "/healthz" => text(StatusCode::OK, "text/plain", b"ok\n".to_vec()),
        _ => text(StatusCode::NOT_FOUND, "text/plain", b"not found\n".to_vec()),
    }
}
