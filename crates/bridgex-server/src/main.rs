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

/// Load the config file, apply command-line overrides and validate the result.
fn build_config(args: Args) -> anyhow::Result<bridgex_server::Config> {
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
    for w in cfg.warnings() {
        tracing::warn!("{w}");
    }
    Ok(cfg)
}

/// Build the config and serve until `shutdown` is cancelled.
async fn run(args: Args, shutdown: CancellationToken) -> anyhow::Result<()> {
    let cfg = build_config(args)?;
    bridgex_server::run(cfg, shutdown).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let shutdown = CancellationToken::new();
    let trigger = shutdown.clone();
    tokio::spawn(async move {
        if let Err(e) = wait_for_signal().await {
            tracing::error!(error = %e, "signal handler failed");
        }
        trigger.cancel();
    });
    run(args, shutdown).await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn args(config: &std::path::Path) -> Args {
        Args {
            config: config.to_owned(),
            domain: None,
            control_addr: None,
            http_addr: None,
            https_addr: None,
            admin_addr: None,
            tokens_file: None,
        }
    }

    fn write_config(dir: &std::path::Path, extra: &str) -> PathBuf {
        let tokens = dir.join("tokens.toml");
        std::fs::write(
            &tokens,
            "[[user]]\nid = \"alice\"\ntoken_sha256 = \"4c5dc9b7708905f77f5e5d16316b5dfb425e68cb326dcd55a860e90a7707031e\"\n",
        )
        .unwrap();
        let cfg = dir.join("server.toml");
        std::fs::write(
            &cfg,
            format!(
                "domain = \"example.test\"\ntokens_file = \"{}\"\ncontrol_addr = \"127.0.0.1:0\"\nhttp_addr = \"127.0.0.1:0\"\nprivate_bind_ip = \"127.0.0.1\"\nprivate_port_range = [0, 0]\npublic_bind_ip = \"127.0.0.1\"\npublic_tcp_port_range = [0, 0]\n{extra}",
                tokens.display()
            ),
        )
        .unwrap();
        cfg
    }

    #[test]
    fn args_parse_overrides_and_require_config() {
        assert!(Args::try_parse_from(["bridgex-server"]).is_err());
        let a = Args::try_parse_from([
            "bridgex-server",
            "--config",
            "c.toml",
            "--domain",
            "d.test",
            "--control-addr",
            "127.0.0.1:1",
            "--admin-addr",
            "127.0.0.1:2",
        ])
        .unwrap();
        assert_eq!(a.domain.as_deref(), Some("d.test"));
        assert_eq!(a.control_addr, Some("127.0.0.1:1".parse().unwrap()));
        assert_eq!(a.admin_addr, Some("127.0.0.1:2".parse().unwrap()));
        assert!(
            Args::try_parse_from(["bridgex-server", "--config", "c", "--http-addr", "x"]).is_err()
        );
    }

    #[test]
    fn overrides_win_over_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = write_config(dir.path(), "");
        let other_tokens = dir.path().join("other.toml");
        let mut a = args(&cfg_path);
        a.domain = Some("override.test".into());
        a.control_addr = Some("127.0.0.1:7001".parse().unwrap());
        a.http_addr = Some("127.0.0.1:7002".parse().unwrap());
        a.admin_addr = Some("127.0.0.1:7004".parse().unwrap());
        a.tokens_file = Some(other_tokens.clone());
        let cfg = build_config(a).unwrap();
        assert_eq!(cfg.domain, "override.test");
        assert_eq!(cfg.control_addr.port(), 7001);
        assert_eq!(cfg.http_addr.port(), 7002);
        assert_eq!(cfg.admin_addr.unwrap().port(), 7004);
        assert_eq!(cfg.tokens_file, other_tokens);
    }

    #[test]
    fn https_override_without_cert_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(&write_config(dir.path(), ""));
        a.https_addr = Some("127.0.0.1:7003".parse().unwrap());
        let err = build_config(a).unwrap_err();
        assert!(format!("{err:#}").contains("tls_cert"), "{err:#}");
    }

    #[test]
    fn file_values_kept_without_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = build_config(args(&write_config(dir.path(), ""))).unwrap();
        assert_eq!(cfg.domain, "example.test");
        assert!(cfg.https_addr.is_none());
        assert!(cfg.admin_addr.is_none());
    }

    #[test]
    fn missing_config_is_reported_with_context() {
        let dir = tempfile::tempdir().unwrap();
        let err = build_config(args(&dir.path().join("absent.toml"))).unwrap_err();
        assert!(format!("{err:#}").starts_with("loading config"), "{err:#}");
    }

    #[test]
    fn override_producing_invalid_config_fails_validation() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(&write_config(dir.path(), ""));
        a.domain = Some("UPPER.test".into());
        let err = build_config(a).unwrap_err();
        assert!(
            format!("{err:#}").starts_with("validating config"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn run_fails_on_missing_tokens_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(&write_config(dir.path(), ""));
        a.tokens_file = Some(dir.path().join("nope.toml"));
        assert!(run(a, CancellationToken::new()).await.is_err());
    }

    #[tokio::test]
    async fn run_serves_until_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let a = args(&write_config(dir.path(), ""));
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(a, stop.clone()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!task.is_finished(), "server exited early");
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .expect("no graceful stop")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_starts_with_github_auth_enabled_and_rejects_empty_allow_list() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = write_config(
            dir.path(),
            "[github]\nenabled = true\nallow_any_user = true\napi_base = \"http://127.0.0.1:1\"\n",
        );
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(args(&cfg), stop.clone()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!task.is_finished(), "server exited early");
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .expect("no graceful stop")
            .unwrap()
            .unwrap();

        let bad = write_config(dir.path(), "[github]\nenabled = true\n");
        let err = run(args(&bad), CancellationToken::new()).await.unwrap_err();
        assert!(format!("{err:#}").contains("allow"), "{err:#}");
    }
}
