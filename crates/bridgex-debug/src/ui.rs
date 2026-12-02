//! Inspector web UI: a static page plus a small JSON API over the shared [`Store`].

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::store::Store;

const INDEX: &str = include_str!("index.html");
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Serve the UI until `stop` is cancelled.
pub async fn serve(listener: TcpListener, store: Arc<Store>, stop: CancellationToken) {
    let conns = TaskTracker::new();
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            res = listener.accept() => match res {
                Ok((sock, _)) => {
                    conns.spawn(connection(sock, Arc::clone(&store), stop.clone()));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "ui accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
    conns.close();
    conns.wait().await;
}

async fn connection(sock: tokio::net::TcpStream, store: Arc<Store>, stop: CancellationToken) {
    let svc = service_fn(move |req| {
        let store = Arc::clone(&store);
        async move { Ok::<_, Infallible>(route(&req, &store)) }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(sock), svc);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "ui connection ended");
            }
        }
        () = stop.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

fn respond(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn route(req: &Request<Incoming>, store: &Store) -> Response<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => respond(
            StatusCode::OK,
            "text/html; charset=utf-8",
            INDEX.as_bytes().to_vec(),
        ),
        (&Method::GET, "/api/requests") => match serde_json::to_vec(&store.snapshot()) {
            Ok(body) => respond(StatusCode::OK, "application/json", body),
            Err(_) => respond(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                b"encode error\n".to_vec(),
            ),
        },
        (&Method::POST, "/api/clear") => {
            store.clear();
            respond(StatusCode::NO_CONTENT, "text/plain", Vec::new())
        }
        (_, "/" | "/api/requests" | "/api/clear") => respond(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain",
            b"method not allowed\n".to_vec(),
        ),
        _ => respond(StatusCode::NOT_FOUND, "text/plain", b"not found\n".to_vec()),
    }
}
