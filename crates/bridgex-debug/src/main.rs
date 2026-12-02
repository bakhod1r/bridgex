//! bridgex debugging tools.
//!
//! * `inspect`: recording proxy with a web UI. Point a tunnel at its listen port instead of
//!   your app (`bridgex http 8081`) and every request shows up at the UI address.
//! * `frames`: dump the control-protocol frames a server sends.

#![forbid(unsafe_code)]

mod frames;
mod proxy;
mod store;
mod ui;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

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
        #[arg(long, default_value = "127.0.0.1:8081")]
        listen: SocketAddr,
        /// Local service to forward to (host:port).
        #[arg(long)]
        upstream: String,
        /// Address of the web UI. Keep it on loopback: captures may contain secrets.
        #[arg(long, default_value = "127.0.0.1:4040")]
        ui: SocketAddr,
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
    },
}

async fn wait_for_signal() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %e, "signal handler failed");
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    match Cli::parse().command {
        Command::Frames {
            addr,
            token,
            subdomain,
            seconds,
        } => {
            tokio::select! {
                res = frames::run(&addr, token, subdomain, Duration::from_secs(seconds)) => res,
                () = wait_for_signal() => Ok(()),
            }
        }
        Command::Inspect {
            listen,
            upstream,
            ui,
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
            let stop = CancellationToken::new();
            let trigger = stop.clone();
            tokio::spawn(async move {
                wait_for_signal().await;
                trigger.cancel();
            });
            tokio::join!(
                proxy::serve(
                    proxy_listener,
                    upstream,
                    Arc::clone(&store),
                    capture_bytes,
                    stop.clone()
                ),
                ui::serve(ui_listener, store, stop),
            );
            Ok(())
        }
    }
}
