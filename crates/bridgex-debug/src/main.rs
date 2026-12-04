//! bridgex debugging tools.
//!
//! * `inspect`: recording proxy with a web UI. Point a tunnel at its listen port instead of
//!   your app (`bridgex http 8090`) and every request shows up at the UI address.
//! * `frames`: dump the control-protocol frames a server sends.

#![forbid(unsafe_code)]

mod frames;
mod proxy;
mod store;
mod ui;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

/// Default inspector proxy address; distinct from the server's usual `http_addr` port (8081).
const DEFAULT_LISTEN: &str = "127.0.0.1:8090";

#[derive(Parser)]
#[command(name = "bridgex-debug", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Proxy to a local service and show captured HTTP exchanges in a web UI.
    Inspect {
        /// Address to accept proxied traffic on (point `bridgex http` here).
        #[arg(long, default_value = DEFAULT_LISTEN)]
        listen: SocketAddr,
        /// Local service to forward to (host:port).
        #[arg(long)]
        upstream: String,
        /// Address of the web UI. Keep it on loopback: captures may contain secrets.
        #[arg(long, default_value = "127.0.0.1:4040")]
        ui: SocketAddr,
        /// Extra `Host` value (host:port) the UI accepts besides loopback. Repeatable.
        #[arg(long = "allow-host")]
        allow_host: Vec<String>,
        /// Bytes captured per direction per connection.
        #[arg(long, default_value_t = 16 * 1024)]
        capture_bytes: usize,
        /// Connections kept in history.
        #[arg(long, default_value_t = 200)]
        history: usize,
    },
    /// Connect to a server control port and print the frames it sends.
    Frames {
        /// Server control address (host:port).
        addr: String,
        /// Also send OpenTunnel with this token (HTTP tunnel).
        #[arg(long, env = "BRIDGEX_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Subdomain to request (needs --token).
        #[arg(long)]
        subdomain: Option<String>,
        /// Stop after this many seconds.
        #[arg(long, default_value_t = 20)]
        seconds: u64,
        /// PEM file with extra trusted root certificates (TLS is the default for non-loopback
        /// servers; setting this also enables it on loopback).
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Speak plaintext even to a non-loopback server (dev servers with `control_tls = false`).
        #[arg(long)]
        insecure_plaintext: bool,
    },
}

/// Install the SIGINT handler now, so a signal sent right after startup is never lost.
#[cfg(unix)]
fn signal_waiter() -> impl std::future::Future<Output = ()> {
    use tokio::signal::unix::{signal, SignalKind};
    let sig = signal(SignalKind::interrupt());
    async move {
        match sig {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => tracing::error!(error = %e, "signal handler failed"),
        }
    }
}

#[cfg(not(unix))]
fn signal_waiter() -> impl std::future::Future<Output = ()> {
    async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "signal handler failed");
        }
    }
}

/// Run one subcommand until it finishes or `stop` is cancelled.
async fn run(command: Command, stop: CancellationToken) -> anyhow::Result<()> {
    match command {
        Command::Frames {
            addr,
            token,
            subdomain,
            seconds,
            ca_cert,
            insecure_plaintext,
        } => {
            let opts = frames::Options {
                addr,
                token,
                subdomain,
                duration: Duration::from_secs(seconds),
                ca_cert,
                insecure_plaintext,
            };
            tokio::select! {
                res = frames::run(opts, |line| eprintln!("{line}")) => res,
                () = stop.cancelled() => Ok(()),
            }
        }
        Command::Inspect {
            listen,
            upstream,
            ui,
            allow_host,
            capture_bytes,
            history,
        } => {
            let proxy_listener = TcpListener::bind(listen)
                .await
                .with_context(|| format!("binding {listen}"))?;
            let ui_listener = TcpListener::bind(ui)
                .await
                .with_context(|| format!("binding {ui}"))?;
            tracing::info!(%listen, %upstream, "proxying");
            tracing::info!("inspector UI at http://{}/", ui_listener.local_addr()?);
            let store = Arc::new(store::Store::new(history));
            tokio::join!(
                proxy::serve(
                    proxy_listener,
                    upstream,
                    Arc::clone(&store),
                    capture_bytes,
                    stop.clone()
                ),
                ui::serve(ui_listener, store, stop, allow_host),
            );
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let command = Cli::parse().command;
    let stop = CancellationToken::new();
    let trigger = stop.clone();
    let waiter = signal_waiter();
    tokio::spawn(async move {
        waiter.await;
        trigger.cancel();
    });
    run(command, stop).await
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn inspect_listens_on_8090_by_default() {
        let cli = Cli::try_parse_from(["bridgex-debug", "inspect", "--upstream", "x:1"]).unwrap();
        let Command::Inspect { listen, .. } = cli.command else {
            panic!("not inspect");
        };
        assert_eq!(listen, "127.0.0.1:8090".parse().unwrap());
        let help = Cli::command()
            .find_subcommand_mut("inspect")
            .unwrap()
            .render_help()
            .to_string();
        assert!(help.contains("8090"), "{help}");
        assert!(!help.contains("8081"), "{help}");
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn free_addr() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    }

    async fn http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn parses_frames_flags() {
        let cli = Cli::try_parse_from([
            "bridgex-debug",
            "frames",
            "h:1",
            "--token",
            "t",
            "--subdomain",
            "abc",
            "--seconds",
            "3",
            "--insecure-plaintext",
        ])
        .unwrap();
        let Command::Frames {
            addr,
            token,
            subdomain,
            seconds,
            insecure_plaintext,
            ..
        } = cli.command
        else {
            panic!("not frames");
        };
        assert_eq!(addr, "h:1");
        assert_eq!(token.as_deref(), Some("t"));
        assert_eq!(subdomain.as_deref(), Some("abc"));
        assert_eq!(seconds, 3);
        assert!(insecure_plaintext);
    }

    #[test]
    fn inspect_requires_upstream_and_rejects_bad_addr() {
        assert!(Cli::try_parse_from(["bridgex-debug", "inspect"]).is_err());
        assert!(Cli::try_parse_from([
            "bridgex-debug",
            "inspect",
            "--upstream",
            "x:1",
            "--listen",
            "nope"
        ])
        .is_err());
        assert!(Cli::try_parse_from(["bridgex-debug"]).is_err());
    }

    #[tokio::test]
    async fn inspect_proxies_records_and_stops_on_cancel() {
        // Upstream answering a fixed response.
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = up.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        let (listen, ui) = (free_addr().await, free_addr().await);
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(
            Command::Inspect {
                listen,
                upstream: up_addr.to_string(),
                ui,
                allow_host: Vec::new(),
                capture_bytes: 1024,
                history: 10,
            },
            stop.clone(),
        ));
        // Wait for both listeners.
        let mut tries = 0;
        while TcpStream::connect(ui).await.is_err() || TcpStream::connect(listen).await.is_err() {
            tries += 1;
            assert!(tries < 200, "listeners never came up");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let resp = http(
            listen,
            "GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.ends_with("ok"), "{resp}");
        let mut seen = String::new();
        for _ in 0..100 {
            seen = http(
                ui,
                &format!(
                    "GET /api/requests HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    ui.port()
                ),
            )
            .await;
            if seen.contains("/hello") && seen.contains("\"status\":200") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(seen.contains("/hello"), "{seen}");
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("run did not stop")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn inspect_fails_when_port_taken() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken_addr = taken.local_addr().unwrap();
        let err = run(
            Command::Inspect {
                listen: taken_addr,
                upstream: "x:1".into(),
                ui: free_addr().await,
                allow_host: Vec::new(),
                capture_bytes: 1,
                history: 1,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("binding"), "{err:#}");

        let err = run(
            Command::Inspect {
                listen: free_addr().await,
                upstream: "x:1".into(),
                ui: taken_addr,
                allow_host: Vec::new(),
                capture_bytes: 1,
                history: 1,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("binding"), "{err:#}");
    }

    #[tokio::test]
    async fn frames_subdomain_without_token_is_an_error() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (_s, _) = l.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let err = run(
            Command::Frames {
                addr: addr.to_string(),
                token: None,
                subdomain: Some("abc".into()),
                seconds: 5,
                ca_cert: None,
                insecure_plaintext: false,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("--subdomain needs --token"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn frames_stops_when_cancelled() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (_s, _) = l.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let stop = CancellationToken::new();
        let trigger = stop.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            trigger.cancel();
        });
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            run(
                Command::Frames {
                    addr: addr.to_string(),
                    token: None,
                    subdomain: None,
                    seconds: 60,
                    ca_cert: None,
                    insecure_plaintext: false,
                },
                stop,
            ),
        )
        .await
        .expect("did not stop on cancel");
        assert!(res.is_ok(), "{res:?}");
    }
}
