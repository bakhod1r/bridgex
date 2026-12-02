#![forbid(unsafe_code)]

use std::process::ExitCode;

use anyhow::Context;
use bridgex_client::cli::{Cli, Command, LogFormat};
use bridgex_client::config::ConfigFile;
use bridgex_client::device_flow::{self, DeviceFlowConfig};
use bridgex_client::{ClientError, TunnelInfo};
use bridgex_proto::Protocol;
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

/// Exit code for errors retrying cannot fix (bad token, invalid subdomain, version mismatch).
const EXIT_FATAL: u8 = 2;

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

fn init_logging(cli: &Cli) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| cli.log_filter().into());
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    match cli.log_format {
        LogFormat::Pretty => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

fn banner(info: &TunnelInfo, local: &str) {
    println!(
        "bridgex  {}  {}  ->  {local}",
        match info.protocol {
            Protocol::Http => "http",
            Protocol::Tcp => "tcp",
        },
        info.public_url()
    );
}

async fn real_main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    init_logging(&cli);
    let path = cli.config_path()?;
    let file = ConfigFile::load(&path)?;

    if let Command::Auth {
        value,
        github,
        github_client_id,
        github_scope,
    } = &cli.command
    {
        let mut file = file;
        let token = if *github {
            let client_id = github_client_id
                .clone()
                .filter(|c| !c.is_empty())
                .context("--github needs --github-client-id or BRIDGEX_GITHUB_CLIENT_ID")?;
            let flow = DeviceFlowConfig::new(client_id, github_scope.clone());
            let login = device_flow::login(&flow, |p| {
                eprintln!(
                    "Open {} and enter the code: {}",
                    p.verification_uri, p.user_code
                );
                eprintln!("Waiting for authorization (Ctrl-C to cancel)...");
            });
            let secret = tokio::select! {
                r = login => r.context("GitHub login failed")?,
                _ = tokio::signal::ctrl_c() => anyhow::bail!("login cancelled"),
            };
            secret.expose().to_owned()
        } else {
            value.clone().context("missing token")?
        };
        file.token = Some(token);
        if let Some(server) = &cli.server {
            file.server = Some(server.clone());
        }
        file.save(&path)?;
        println!("token saved to {}", path.display());
        return Ok(ExitCode::SUCCESS);
    }

    let cfg = cli
        .client_config(&file)?
        .context("no tunnel command given")?;
    let local = format!("{}:{}", cfg.spec.local_host, cfg.spec.local_port);

    let shutdown = CancellationToken::new();
    let trigger = shutdown.clone();
    tokio::spawn(async move {
        if let Err(e) = wait_for_signal().await {
            tracing::error!(error = %e, "signal handler failed");
        }
        trigger.cancel();
    });

    let client = bridgex_client::spawn(cfg, shutdown);
    let mut info = client.info();
    let printer = tokio::spawn(async move {
        while info.changed().await.is_ok() {
            if let Some(i) = info.borrow_and_update().as_ref() {
                banner(i, &local);
            }
        }
    });
    let result = client.wait().await;
    printer.abort();

    match result {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) => {
            eprintln!("error: {e}");
            Ok(ExitCode::from(exit_code(&e)))
        }
    }
}

fn exit_code(e: &ClientError) -> u8 {
    if e.is_fatal() {
        EXIT_FATAL
    } else {
        1
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match real_main().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}
