//! Device flow against a mock GitHub (no live calls).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridgex_client::device_flow::{login, DeviceFlowConfig, DeviceFlowError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves `/login/device/code` and cycles through `polls` for `/login/oauth/access_token`.
async fn mock(
    code_body: &'static str,
    polls: Vec<&'static str>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&bodies);
    let n = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (seen, n, polls) = (Arc::clone(&seen), Arc::clone(&n), polls.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let (head_end, len) = loop {
                    let k = sock.read(&mut chunk).await.unwrap_or(0);
                    if k == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..k]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (p + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let k = sock.read(&mut chunk).await.unwrap_or(0);
                    if k == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..k]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
                let out = if head.starts_with("POST /login/device/code") {
                    seen.lock().unwrap().push(body);
                    code_body.to_owned()
                } else {
                    seen.lock().unwrap().push(body);
                    let i = n.fetch_add(1, Ordering::SeqCst).min(polls.len() - 1);
                    polls[i].to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (base, bodies)
}

fn cfg(base: &str) -> DeviceFlowConfig {
    let mut c = DeviceFlowConfig::new("cid123", "read:org");
    c.base_url = base.to_owned();
    c.request_timeout = Duration::from_secs(2);
    c.min_interval = Duration::from_millis(10);
    c.slow_down_step = Duration::from_millis(10);
    c
}

const CODE: &str = r#"{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":60,"interval":0}"#;

#[tokio::test]
async fn pending_slow_down_then_success() {
    let (base, bodies) = mock(
        CODE,
        vec![
            r#"{"error":"authorization_pending"}"#,
            r#"{"error":"slow_down"}"#,
            r#"{"access_token":"gho_abc","token_type":"bearer"}"#,
        ],
    )
    .await;
    let mut prompt = None;
    let tok = login(&cfg(&base), |p| prompt = Some(p.clone()))
        .await
        .unwrap();
    assert_eq!(tok.expose(), "github:gho_abc");
    assert_eq!(format!("{tok:?}"), "SecretToken(<redacted>)");
    let p = prompt.unwrap();
    assert_eq!(p.user_code, "ABCD-1234");
    assert_eq!(p.verification_uri, "https://github.com/login/device");
    let bodies = bodies.lock().unwrap();
    assert!(bodies[0].contains("client_id=cid123") && bodies[0].contains("scope=read%3Aorg"));
    assert!(bodies[1].contains("device_code=dc") && bodies[1].contains("grant_type=urn"));
}

#[tokio::test]
async fn denied_and_expired_are_typed() {
    let (base, _) = mock(CODE, vec![r#"{"error":"access_denied"}"#]).await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Denied)
    ));
    let (base, _) = mock(CODE, vec![r#"{"error":"expired_token"}"#]).await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Expired)
    ));
    let (base, _) = mock(CODE, vec![r#"{"error":"incorrect_client_credentials"}"#]).await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Rejected(_))
    ));
}

#[tokio::test]
async fn local_deadline_expires() {
    let code = r#"{"device_code":"dc","user_code":"X","verification_uri":"u","expires_in":0,"interval":0}"#;
    let (base, _) = mock(code, vec![r#"{"error":"authorization_pending"}"#]).await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Expired)
    ));
}

#[tokio::test]
async fn garbage_response_is_malformed() {
    let (base, _) = mock("<html>", vec![]).await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Malformed)
    ));
}

/// Answers every request with the given raw HTTP response.
async fn raw(response: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let response = response.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(&response).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    base
}

#[tokio::test]
async fn non_json_error_status_is_reported_as_status() {
    let base = raw(
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope"
            .to_vec(),
    )
    .await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Status(503))
    ));
}

#[tokio::test]
async fn oversized_response_is_rejected_as_malformed() {
    let body = vec![b'a'; 70 * 1024];
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(&body);
    let base = raw(resp).await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Malformed)
    ));
}

#[tokio::test]
async fn unreachable_github_is_an_http_error_that_hides_the_url() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    let err = login(&cfg(&base), |_| {}).await.unwrap_err();
    assert!(matches!(err, DeviceFlowError::Http(_)), "{err:?}");
    assert!(!err.to_string().contains(&base), "{err}");
}

#[tokio::test]
async fn slow_down_honours_server_interval_and_empty_token_keeps_polling() {
    let (base, bodies) = mock(
        CODE,
        vec![
            r#"{"error":"slow_down","interval":0}"#,
            r#"{"access_token":"","error":"authorization_pending"}"#,
            r#"{"access_token":"gho_z"}"#,
        ],
    )
    .await;
    let tok = login(&cfg(&base), |_| {}).await.unwrap();
    assert_eq!(tok.expose(), "github:gho_z");
    assert_eq!(bodies.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn poll_without_token_or_error_is_malformed() {
    let (base, _) = mock(CODE, vec!["{}"]).await;
    assert!(matches!(
        login(&cfg(&base), |_| {}).await,
        Err(DeviceFlowError::Malformed)
    ));
}
