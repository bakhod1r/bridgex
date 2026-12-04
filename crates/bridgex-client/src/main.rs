#![forbid(unsafe_code)]

use std::process::ExitCode;

use anyhow::Context;
use bridgex_client::cli::{read_token_from, Cli, Command, LogFormat};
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

/// Run the parsed command. `shutdown` is cancelled by the signal handler (or a test).
async fn run(mut cli: Cli, shutdown: CancellationToken) -> anyhow::Result<ExitCode> {
    let stdin_token = if cli.token_stdin {
        Some(read_token_from(std::io::stdin().lock()).context("--token-stdin: no token on stdin")?)
    } else {
        None
    };
    if stdin_token.is_some() {
        cli.token.clone_from(&stdin_token);
    }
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
                () = shutdown.cancelled() => anyhow::bail!("login cancelled"),
            };
            secret.expose().to_owned()
        } else {
            value.clone().or(stdin_token).context("missing token")?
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
    let cli = Cli::parse();
    init_logging(&cli);
    let shutdown = CancellationToken::new();
    let trigger = shutdown.clone();
    tokio::spawn(async move {
        if let Err(e) = wait_for_signal().await {
            tracing::error!(error = %e, "signal handler failed");
        }
        trigger.cancel();
    });
    match run(cli, shutdown).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use bridgex_server::{Config, TokenFileAuth};
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;

    const TOKEN: &str = "test-token-not-secret";

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("bridgex").chain(args.iter().copied())).unwrap()
    }

    fn cfg_arg(dir: &tempfile::TempDir) -> String {
        dir.path().join("config.toml").display().to_string()
    }

    async fn server() -> (std::net::SocketAddr, CancellationToken) {
        let mut cfg = Config::new("test.local", "unused.toml");
        cfg.control_addr = "127.0.0.1:0".parse().unwrap();
        cfg.http_addr = "127.0.0.1:0".parse().unwrap();
        cfg.private_bind_ip = "127.0.0.1".parse().unwrap();
        cfg.private_port_range = [0, 0];
        cfg.public_bind_ip = "127.0.0.1".parse().unwrap();
        cfg.public_tcp_port_range = [0, 0];
        cfg.limits.shutdown_grace_secs = 2;
        let hash = hex::encode(Sha256::digest(TOKEN.as_bytes()));
        let auth = TokenFileAuth::from_toml_str(&format!(
            "[[user]]\nid = \"alice\"\ntoken_sha256 = \"{hash}\"\n"
        ))
        .unwrap();
        let stop = CancellationToken::new();
        let srv = Arc::new(
            bridgex_server::start(cfg, Arc::new(auth), stop.clone())
                .await
                .unwrap(),
        );
        let addr = srv.control_addr;
        tokio::spawn(async move { srv.wait().await });
        (addr, stop)
    }

    #[test]
    fn exit_codes_separate_fatal_from_retryable() {
        assert_eq!(exit_code(&ClientError::ServerClosed), 1);
        assert_eq!(exit_code(&ClientError::Timeout("hello")), 1);
        assert_eq!(
            exit_code(&ClientError::VersionMismatch {
                server: 2,
                client: 1
            }),
            EXIT_FATAL
        );
        assert_eq!(exit_code(&ClientError::NoCaCerts("x".into())), EXIT_FATAL);
    }

    #[tokio::test]
    async fn auth_saves_token_and_server() {
        let dir = tempfile::tempdir().unwrap();
        let path = cfg_arg(&dir);
        let code = run(
            cli(&["--config", &path, "--server", "h:1", "auth", "tok123"]),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let saved = ConfigFile::load(std::path::Path::new(&path)).unwrap();
        assert_eq!(saved.token.as_deref(), Some("tok123"));
        assert_eq!(saved.server.as_deref(), Some("h:1"));
    }

    #[tokio::test]
    async fn auth_keeps_existing_server_when_flag_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = cfg_arg(&dir);
        std::fs::write(&path, "server = \"keep:9\"\ntoken = \"old\"\n").unwrap();
        let code = run(
            cli(&["--config", &path, "auth", "new"]),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let saved = ConfigFile::load(std::path::Path::new(&path)).unwrap();
        assert_eq!(saved.token.as_deref(), Some("new"));
        assert_eq!(saved.server.as_deref(), Some("keep:9"));
    }

    #[tokio::test]
    async fn auth_github_needs_client_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = cfg_arg(&dir);
        let err = run(
            cli(&["--config", &path, "auth", "--github"]),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("--github-client-id"), "{err:#}");
        let err = run(
            cli(&[
                "--config",
                &path,
                "auth",
                "--github",
                "--github-client-id",
                "",
            ]),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("--github-client-id"), "{err:#}");
        assert!(
            !std::path::Path::new(&path).exists(),
            "nothing saved on failure"
        );
    }

    #[tokio::test]
    async fn invalid_config_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = cfg_arg(&dir);
        std::fs::write(&path, "server = [").unwrap();
        let err = run(
            cli(&["--config", &path, "http", "1"]),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("invalid config file"), "{err:#}");
    }

    #[tokio::test]
    async fn tunnel_without_token_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = cfg_arg(&dir);
        // BRIDGEX_TOKEN from the environment would mask the missing token.
        if std::env::var_os("BRIDGEX_TOKEN").is_some() {
            return;
        }
        let err = run(
            cli(&["--config", &path, "http", "1"]),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no auth token"), "{err:#}");
    }

    #[tokio::test]
    async fn bad_token_exits_fatal_2() {
        let (addr, stop) = server().await;
        let dir = tempfile::tempdir().unwrap();
        let code = tokio::time::timeout(
            Duration::from_secs(10),
            run(
                cli(&[
                    "--config",
                    &cfg_arg(&dir),
                    "--server",
                    &addr.to_string(),
                    "--token",
                    "wrong",
                    "--insecure-plaintext",
                    "http",
                    "1",
                ]),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("client hung")
        .unwrap();
        assert_eq!(code, ExitCode::from(EXIT_FATAL));
        stop.cancel();
    }

    #[tokio::test]
    async fn unreachable_server_without_reconnect_exits_1() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let dir = tempfile::tempdir().unwrap();
        let code = tokio::time::timeout(
            Duration::from_secs(10),
            run(
                cli(&[
                    "--config",
                    &cfg_arg(&dir),
                    "--server",
                    &addr.to_string(),
                    "--token",
                    TOKEN,
                    "--insecure-plaintext",
                    "--no-reconnect",
                    "tcp",
                    "1",
                ]),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("client hung")
        .unwrap();
        assert_eq!(code, ExitCode::from(1));
    }

    #[tokio::test]
    async fn tunnel_opens_then_exits_success_on_shutdown() {
        let (addr, srv_stop) = server().await;
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = local.accept().await {
                let _ = s.shutdown().await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let stop = CancellationToken::new();
        let port = local_port.to_string();
        let c = cli(&[
            "--config",
            &cfg_arg(&dir),
            "--server",
            &addr.to_string(),
            "--token",
            TOKEN,
            "--insecure-plaintext",
            "http",
            &port,
            "-s",
            "mine",
        ]);
        let task = tokio::spawn(run(c, stop.clone()));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!task.is_finished(), "client exited before shutdown");
        stop.cancel();
        let code = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("client did not stop")
            .unwrap()
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        srv_stop.cancel();
    }
}
