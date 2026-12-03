//! The compiled `bridgex-debug` binary: argument errors and signal-driven stop.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener as StdListener};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_bridgex-debug");

fn free_addr() -> SocketAddr {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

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
    let (listen, ui) = (free_addr(), free_addr());
    let mut child = Command::new(BIN)
        .args(["inspect", "--upstream", "127.0.0.1:1", "--listen"])
        .arg(listen.to_string())
        .arg("--ui")
        .arg(ui.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(ui).is_err() {
        assert!(Instant::now() < deadline, "UI never came up");
        assert!(child.try_wait().unwrap().is_none(), "exited early");
        std::thread::sleep(Duration::from_millis(50));
    }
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
