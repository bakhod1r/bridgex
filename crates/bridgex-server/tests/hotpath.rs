//! The event queue never slows or blocks the tunnel hot path (phase A3).

mod common;

use std::time::{Duration, Instant};

use common::*;
use rusqlite::Connection;
use tokio::time::timeout;

async fn latencies(s: &TestServer, n: usize) -> Vec<Duration> {
    let backend = spawn_http_hello().await;
    let (c, o) = open(s.control, Some("app"), TOKEN).await.unwrap();
    let _h = forward_loop(c, o.clone(), backend);
    let mut out = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        let r = http_get(s.http, &o.hostname, "/p").await;
        assert_eq!(status(&r), 200, "{r}");
        out.push(t.elapsed());
    }
    out.sort();
    out
}

fn p99(v: &[Duration]) -> Duration {
    v[(v.len() * 99 / 100).min(v.len() - 1)]
}

#[tokio::test]
async fn full_queue_and_stalled_writer_do_not_slow_requests() {
    let baseline = {
        let s = spawn_server(|_| {}).await;
        latencies(&s, 200).await
    };

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let s = spawn_server(|c| {
        c.state = Some(
            toml::from_str(&format!(
                "dir = {state:?}\nevent_queue = 1\nwriter_flush_ms = 10"
            ))
            .unwrap(),
        );
    })
    .await;
    // Hold the SQLite write lock so the writer thread stalls inside its first commit.
    let blocker = Connection::open(state.join("bridgex.db")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let with_state = latencies(&s, 200).await;

    let (b, w) = (p99(&baseline), p99(&with_state));
    // Plan: within 2x of baseline. A few ms of slack keeps a loaded CI box from flaking.
    assert!(
        w <= b * 2 + Duration::from_millis(25),
        "p99 {w:?} vs baseline {b:?}"
    );
    let metrics = http_get(s.admin, "x", "/metrics").await;
    let dropped: u64 = metrics
        .lines()
        .find_map(|l| l.strip_prefix("bridgex_console_events_dropped_total "))
        .expect("metric present")
        .trim()
        .parse()
        .unwrap();
    assert!(dropped > 0, "{metrics}");
    blocker.execute_batch("ROLLBACK").unwrap();
    s.shutdown.cancel();
    timeout(T, s.join).await.unwrap().unwrap();
}
