//! The compiled `bridgex-debug` binary: argument errors and signal-driven stop.

#![cfg(unix)]

use std::net::TcpListener as StdListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_bridgex-debug");

#[test]
fn inspect_requires_upstream() {
    let out = Command::new(BIN).arg("inspect").output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--upstream"));
}

#[test]
fn inspect_reports_port_in_use() {
    let taken = StdListener::bind("127.0.0.1:0").unwrap();
    let out = Command::new(BIN)
        .args(["inspect", "--upstream", "127.0.0.1:1", "--listen"])
        .arg(taken.local_addr().unwrap().to_string())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("binding"));
}

#[test]
fn inspect_serves_ui_until_sigint() {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;
    // Port 0 for both listeners: no free-port race with other tests. The child reports when
    // both sockets are bound (after its SIGINT handler is installed), so the signal is only
    // sent once it is ready, and we never connect to some other process's port.
    let mut child = Command::new(BIN)
        .args([
            "inspect",
            "--upstream",
            "127.0.0.1:1",
            "--listen",
            "127.0.0.1:0",
            "--ui",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let ui_url = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(l) if l.contains("inspector UI at http://") => break l,
            Ok(_) => {}
            Err(_) => {
                let _ = child.kill();
                panic!("UI never came up");
            }
        }
    };
    let addr = ui_url
        .split("http://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap()
        .trim();
    assert!(
        std::net::TcpStream::connect(addr).is_ok(),
        "UI not reachable at {addr}"
    );
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("ignored SIGINT");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(code.success(), "{code:?}");
}
