#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

/// bridgex tunnel server.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Path to the TOML config file.
    #[arg(long, env = "BRIDGEX_CONFIG")]
    config: PathBuf,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    control_addr: Option<SocketAddr>,
    #[arg(long)]
    http_addr: Option<SocketAddr>,
    #[arg(long)]
    https_addr: Option<SocketAddr>,
    #[arg(long)]
    admin_addr: Option<SocketAddr>,
    #[arg(long)]
    tokens_file: Option<PathBuf>,
}

async fn wait_for_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r,
            _ = term.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let mut cfg = bridgex_server::Config::load(&args.config).context("loading config")?;
    if let Some(v) = args.domain {
        cfg.domain = v;
    }
    if let Some(v) = args.control_addr {
        cfg.control_addr = v;
    }
    if let Some(v) = args.http_addr {
        cfg.http_addr = v;
    }
    if let Some(v) = args.https_addr {
        cfg.https_addr = Some(v);
    }
    if let Some(v) = args.admin_addr {
        cfg.admin_addr = Some(v);
    }
    if let Some(v) = args.tokens_file {
        cfg.tokens_file = v;
    }

    cfg.validate().context("validating config")?;

    let shutdown = CancellationToken::new();
    let trigger = shutdown.clone();
    tokio::spawn(async move {
        if let Err(e) = wait_for_signal().await {
            tracing::error!(error = %e, "signal handler failed");
        }
        trigger.cancel();
    });
    bridgex_server::run(cfg, shutdown).await?;
    Ok(())
}
