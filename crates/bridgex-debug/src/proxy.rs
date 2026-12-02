//! Recording TCP proxy: forwards bytes untouched and tees the first part of each direction.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::store::Store;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CHUNK: usize = 16 * 1024;

/// Accept connections until `stop` fires, proxying each to `upstream`.
pub async fn serve(
    listener: TcpListener,
    upstream: String,
    store: Arc<Store>,
    capture_limit: usize,
    stop: CancellationToken,
) {
    let tasks = TaskTracker::new();
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            res = listener.accept() => match res {
                Ok((sock, peer)) => {
                    let (upstream, store, stop) = (upstream.clone(), Arc::clone(&store), stop.clone());
                    tasks.spawn(async move {
                        let id = store.begin(peer.to_string());
                        tokio::select! {
                            () = stop.cancelled() => {}
                            res = handle(sock, &upstream, &store, id, capture_limit) => {
                                if let Err(e) = res {
                                    tracing::debug!(%peer, error = %e, "proxied connection failed");
                                }
                            }
                        }
                        store.finish(id);
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
    tasks.close();
    tasks.wait().await;
}

async fn handle(
    client: TcpStream,
    upstream: &str,
    store: &Store,
    id: u64,
    limit: usize,
) -> io::Result<()> {
    let server = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(upstream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out"))??;
    let (cr, cw) = client.into_split();
    let (sr, sw) = server.into_split();
    let up = pump(cr, sw, limit, |cap, total| {
        store.update(id, |e| e.observe_request(cap, total));
    });
    let down = pump(sr, cw, limit, |cap, total| {
        store.update(id, |e| e.observe_response(cap, total));
    });
    tokio::pin!(up, down);
    // The upstream closing ends the exchange. The client half-closing only ends the request
    // direction; the response may still be streaming.
    tokio::select! {
        res = &mut down => { res?; }
        res = &mut up => {
            res?;
            down.await?;
        }
    }
    Ok(())
}

/// Copy `r` to `w`, reporting the captured prefix and running byte total after every read.
async fn pump<R, W>(
    mut r: R,
    mut w: W,
    limit: usize,
    mut tap: impl FnMut(&[u8], u64),
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; CHUNK];
    let mut captured = Vec::new();
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n]).await?;
        total += n as u64;
        let room = limit.saturating_sub(captured.len());
        captured.extend_from_slice(&buf[..n.min(room)]);
        tap(&captured, total);
    }
    // Propagate half-close so the peer sees EOF.
    w.shutdown().await?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn records_exchange_and_forwards_bytes() {
        // Upstream: reads a request head, replies with a fixed response, closes.
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = up.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let store = Arc::new(Store::new(10));
        let stop = CancellationToken::new();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let task = tokio::spawn(serve(
            l,
            up_addr.to_string(),
            Arc::clone(&store),
            4096,
            stop.clone(),
        ));

        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"POST /x HTTP/1.1\r\nHost: t.test\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert!(out.ends_with(b"ok"));

        // The proxy task finishes the entry slightly after the client sees EOF.
        let entry = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(e) = store.snapshot().into_iter().find(|e| e.done) {
                    return e;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(entry.method.as_deref(), Some("POST"));
        assert_eq!(entry.path.as_deref(), Some("/x"));
        assert_eq!(entry.host.as_deref(), Some("t.test"));
        assert_eq!(entry.status, Some(201));
        assert_eq!(entry.bytes_down, out.len() as u64);

        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn capture_is_capped() {
        let mut seen = 0usize;
        let data = [b'a'; 100];
        let n = pump(&data[..], tokio::io::sink(), 10, |cap, _| seen = cap.len())
            .await
            .unwrap();
        assert_eq!((n, seen), (100, 10));
    }
}
