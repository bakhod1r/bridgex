//! The compiled `bridgex-server` binary: startup failures and signal-driven graceful stop.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_bridgex-server");

fn free_addr() -> SocketAddr {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn write_config(dir: &Path) -> std::path::PathBuf {
    let tokens = dir.join("tokens.toml");
    std::fs::write(&tokens, "").unwrap();
    let cfg = dir.join("server.toml");
    std::fs::write(
        &cfg,
        format!(
            "domain = \"example.test\"\ncontrol_addr = \"127.0.0.1:4321\"\ntokens_file = \"{}\"\nhttp_addr = \"{}\"\nprivate_bind_ip = \"127.0.0.1\"\nprivate_port_range = [0, 0]\npublic_bind_ip = \"127.0.0.1\"\npublic_tcp_port_range = [0, 0]\n",
            tokens.display(),
            free_addr()
        ),
    )
    .unwrap();
    cfg
}

#[test]
fn missing_config_exits_nonzero_with_a_clear_message() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .arg("--config")
        .arg(dir.path().join("absent.toml"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("loading config"), "{err}");
}

#[test]
fn config_flag_is_required_and_help_works() {
    let out = Command::new(BIN)
        .env_remove("BRIDGEX_CONFIG")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--config"));
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("--control-addr"));
}

#[test]
fn sigterm_stops_a_running_server_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_config(dir.path());
    let control = free_addr();
    let mut child = Command::new(BIN)
        .arg("--config")
        .arg(&cfg)
        .arg("--control-addr")
        .arg(control.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(control).is_err() {
        assert!(Instant::now() < deadline, "server never listened");
        assert!(child.try_wait().unwrap().is_none(), "server exited early");
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(20);
    let code = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("server ignored SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(code.success(), "{code:?}");
}

#[test]
fn hash_password_subcommand_prints_a_verifiable_hash_and_refuses_empty() {
    use std::io::Write;
    let run = |input: &str| {
        let mut child = Command::new(BIN)
            .arg("hash-password")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let out = run("a temporary password\n");
    assert!(out.status.success());
    let phc = String::from_utf8(out.stdout).unwrap();
    assert!(phc.starts_with("$argon2id$"), "{phc}");
    assert!(bridgex_server::verify_phc(
        phc.trim(),
        "a temporary password"
    ));
    let out = run("\n");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("empty"));
}
