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

/// `bridgex-server hash-password`: read one line from `input` and write its argon2id PHC hash
/// (the format `admin.super_admin_password_hash_file` expects) to `out`.
fn hash_password_cmd(
    input: &mut impl std::io::BufRead,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let mut line = String::new();
    input.read_line(&mut line).context("reading password")?;
    let pw = line.strip_suffix('\n').unwrap_or(&line);
    let pw = pw.strip_suffix('\r').unwrap_or(pw);
    anyhow::ensure!(!pw.is_empty(), "refusing an empty password");
    anyhow::ensure!(
        pw.len() <= bridgex_server::MAX_PASSWORD_BYTES,
        "password longer than {} bytes",
        bridgex_server::MAX_PASSWORD_BYTES
    );
    let phc = bridgex_server::hash_password(pw).map_err(|e| anyhow::anyhow!(e))?;
    writeln!(out, "{phc}").context("writing hash")?;
    Ok(())
}

const DB_USAGE: &str = "usage:\n  bridgex-server backup <dest-file> [--config <server.toml> | --state-dir <dir>] [--audit-key-file <file>]\n  bridgex-server restore-check <file> [--config <server.toml>] [--audit-key-file <file>]";

/// Parsed `backup` / `restore-check` options.
struct DbOpts {
    file: PathBuf,
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    key_file: Option<PathBuf>,
}

fn parse_db_opts(args: &[String]) -> anyhow::Result<DbOpts> {
    let mut file = None;
    let (mut config, mut state_dir, mut key_file) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| -> anyhow::Result<PathBuf> {
            it.next()
                .map(PathBuf::from)
                .with_context(|| format!("{name} needs a value\n{DB_USAGE}"))
        };
        match a.as_str() {
            "--config" => config = Some(val("--config")?),
            "--state-dir" => state_dir = Some(val("--state-dir")?),
            "--audit-key-file" => key_file = Some(val("--audit-key-file")?),
            f if f.starts_with("--") => anyhow::bail!("unknown option {f}\n{DB_USAGE}"),
            f => {
                anyhow::ensure!(file.is_none(), "unexpected argument {f}\n{DB_USAGE}");
                file = Some(PathBuf::from(f));
            }
        }
    }
    Ok(DbOpts {
        file: file.with_context(|| format!("missing file argument\n{DB_USAGE}"))?,
        config: config.or_else(|| std::env::var_os("BRIDGEX_CONFIG").map(PathBuf::from)),
        state_dir,
        key_file,
    })
}

/// Audit key from `--audit-key-file`, else from the config's `state.audit_key_file`.
fn db_key(
    o: &DbOpts,
    cfg: Option<&bridgex_server::Config>,
) -> anyhow::Result<Option<bridgex_server::store::audit::AuditKey>> {
    use bridgex_server::store::audit::AuditKey;
    let path = o
        .key_file
        .clone()
        .or_else(|| cfg.and_then(|c| c.state.as_ref()?.audit_key_file.clone()));
    path.map(|p| AuditKey::load(&p).map_err(Into::into))
        .transpose()
}

fn describe(r: &bridgex_server::store::backup::DbReport) -> String {
    format!(
        "schema version {}, audit chain ok ({} rows)",
        r.schema_version, r.audit_rows
    )
}

/// `bridgex-server backup <dest>` and `restore-check <file>`; `args` follow the subcommand.
fn db_cmd(cmd: &str, args: &[String], out: &mut impl std::io::Write) -> anyhow::Result<()> {
    use bridgex_server::store::{backup, DB_FILE};
    let o = parse_db_opts(args)?;
    let cfg = o
        .config
        .as_deref()
        .map(bridgex_server::Config::load)
        .transpose()
        .context("loading config")?;
    let key = db_key(&o, cfg.as_ref())?;
    if cmd == "backup" {
        let dir = o
            .state_dir
            .clone()
            .or_else(|| cfg.as_ref()?.state.as_ref().map(|s| s.dir.clone()))
            .context("no state directory: pass --config (with [state]) or --state-dir")?;
        let r = backup::backup(&dir.join(DB_FILE), &o.file, key.as_ref())?;
        writeln!(
            out,
            "backup written to {}: {}",
            o.file.display(),
            describe(&r)
        )?;
    } else {
        let r = backup::restore_check(&o.file, key.as_ref()).map_err(|e| {
            if key.is_none() && e.to_string().contains("audit chain") {
                anyhow::anyhow!(
                    "{e} (if the audit log is keyed, pass --config or --audit-key-file)"
                )
            } else {
                e.into()
            }
        })?;
        writeln!(out, "{}: ok, {}", o.file.display(), describe(&r))?;
    }
    Ok(())
}

const PRUNE_USAGE: &str = "usage: bridgex-server prune-audit --older-than <days> [--dry-run] [--config <server.toml> | --state-dir <dir>] [--audit-key-file <file>]";

/// `bridgex-server prune-audit`: drops audit rows older than N days and leaves a verifiable
/// chain (checkpoint plus an `audit.pruned` row). `--older-than` is mandatory.
fn prune_audit_cmd(
    args: &[String],
    now_ms: i64,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let (mut days, mut dry_run) = (None, false);
    let (mut config, mut state_dir, mut key_file) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| -> anyhow::Result<String> {
            it.next()
                .cloned()
                .with_context(|| format!("{name} needs a value\n{PRUNE_USAGE}"))
        };
        match a.as_str() {
            "--older-than" => {
                let v = val("--older-than")?;
                let n = v
                    .strip_suffix('d')
                    .unwrap_or(&v)
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n >= 1)
                    .with_context(|| {
                        format!("--older-than must be a whole number of days >= 1\n{PRUNE_USAGE}")
                    })?;
                days = Some(n);
            }
            "--dry-run" => dry_run = true,
            "--config" => config = Some(PathBuf::from(val("--config")?)),
            "--state-dir" => state_dir = Some(PathBuf::from(val("--state-dir")?)),
            "--audit-key-file" => key_file = Some(PathBuf::from(val("--audit-key-file")?)),
            f => anyhow::bail!("unexpected argument {f}\n{PRUNE_USAGE}"),
        }
    }
    let days = days.with_context(|| {
        format!("--older-than <days> is required; refusing to prune without it\n{PRUNE_USAGE}")
    })?;
    let config = config.or_else(|| std::env::var_os("BRIDGEX_CONFIG").map(PathBuf::from));
    let cfg = config
        .as_deref()
        .map(bridgex_server::Config::load)
        .transpose()
        .context("loading config")?;
    let o = DbOpts {
        file: PathBuf::new(),
        config,
        state_dir,
        key_file,
    };
    let key = db_key(&o, cfg.as_ref())?;
    let dir = o
        .state_dir
        .clone()
        .or_else(|| cfg.as_ref()?.state.as_ref().map(|s| s.dir.clone()))
        .context("no state directory: pass --config (with [state]) or --state-dir")?;
    let r = bridgex_server::store::audit::prune_file(
        &dir.join(bridgex_server::store::DB_FILE),
        key.as_ref(),
        days,
        now_ms,
        dry_run,
    )?;
    match (r.up_to_id, dry_run) {
        (None, _) => writeln!(out, "nothing to prune: no audit rows older than {days} days")?,
        (Some(id), true) => writeln!(
            out,
            "dry run: would delete {} audit rows (ids up to {id}), {} would remain; nothing changed",
            r.rows, r.remaining
        )?,
        (Some(id), false) => writeln!(
            out,
            "deleted {} audit rows (ids up to {id}); {} remain, chain verified",
            r.rows, r.remaining
        )?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(cmd @ ("backup" | "restore-check")) = argv.first().map(String::as_str) {
        return db_cmd(cmd, &argv[1..], &mut std::io::stdout().lock());
    }
    if argv.first().map(String::as_str) == Some("prune-audit") {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        return prune_audit_cmd(&argv[1..], now, &mut std::io::stdout().lock());
    }
    if std::env::args().nth(1).as_deref() == Some("hash-password") {
        return hash_password_cmd(&mut std::io::stdin().lock(), &mut std::io::stdout().lock());
    }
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

    fn sv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn backup_and_restore_check_commands() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        bridgex_server::store::Store::open(&state).unwrap();
        let dest = dir.path().join("out.db");
        let mut out = Vec::new();
        let args = sv(&[
            dest.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
        ]);
        let conn = bridgex_server::store::Store::open(&state)
            .unwrap()
            .writer_connection()
            .unwrap();
        let d = serde_json::json!({});
        bridgex_server::store::audit::append(
            &conn,
            None,
            1,
            &bridgex_server::store::audit::AuditEntry {
                actor: "t",
                action: "a.b",
                target: None,
                details: &d,
                ip: None,
            },
        )
        .unwrap();
        db_cmd("backup", &args, &mut out).unwrap();
        assert!(dest.exists());
        assert!(String::from_utf8(out.clone())
            .unwrap()
            .contains("audit chain ok (1 rows)"));
        assert!(db_cmd("backup", &args, &mut out).is_err(), "no overwrite");
        db_cmd("restore-check", &sv(&[dest.to_str().unwrap()]), &mut out).unwrap();
        assert!(db_cmd("backup", &sv(&[]), &mut out).is_err());
        assert!(db_cmd("restore-check", &sv(&["x", "--bogus"]), &mut out).is_err());
        assert!(db_cmd("restore-check", &sv(&["a", "b"]), &mut out).is_err());
    }

    #[test]
    fn prune_audit_command() {
        use bridgex_server::store::audit::{append, verify_chain, AuditEntry};
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let conn = bridgex_server::store::Store::open(&state)
            .unwrap()
            .writer_connection()
            .unwrap();
        let d = serde_json::json!({});
        let day = 86_400_000_i64;
        for ts in [day, 2 * day, 100 * day, 101 * day] {
            let e = AuditEntry {
                actor: "t",
                action: "a.b",
                target: None,
                details: &d,
                ip: None,
            };
            append(&conn, None, ts, &e).unwrap();
        }
        let st = state.to_str().unwrap();
        let now = 102 * day;
        let mut out = Vec::new();
        // The flag is mandatory.
        assert!(prune_audit_cmd(&sv(&["--state-dir", st]), now, &mut out).is_err());
        assert!(prune_audit_cmd(
            &sv(&["--state-dir", st, "--older-than", "0"]),
            now,
            &mut out
        )
        .is_err());
        assert!(prune_audit_cmd(
            &sv(&["--state-dir", st, "--older-than", "x"]),
            now,
            &mut out
        )
        .is_err());
        assert!(prune_audit_cmd(&sv(&["--older-than", "30"]), now, &mut out).is_err());
        let rows = || -> i64 {
            conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
                .unwrap()
        };
        let a = sv(&["--state-dir", st, "--older-than", "30", "--dry-run"]);
        prune_audit_cmd(&a, now, &mut out).unwrap();
        assert!(String::from_utf8(out.clone())
            .unwrap()
            .contains("would delete 2"));
        assert_eq!(rows(), 4);
        prune_audit_cmd(
            &sv(&["--state-dir", st, "--older-than", "30d"]),
            now,
            &mut out,
        )
        .unwrap();
        assert_eq!(rows(), 3, "2 deleted, audit.pruned appended");
        assert!(verify_chain(&conn, None).unwrap().ok());
        let ck = dir.path().join("ck.db");
        let args = sv(&[ck.to_str().unwrap(), "--state-dir", st]);
        db_cmd("backup", &args, &mut out).unwrap();
        db_cmd("restore-check", &sv(&[ck.to_str().unwrap()]), &mut out).unwrap();
    }

    #[test]
    fn hash_password_cmd_round_trips_and_refuses_empty() {
        let mut out = Vec::new();
        hash_password_cmd(&mut &b"hunter2-hunter2\r\n"[..], &mut out).unwrap();
        let phc = String::from_utf8(out).unwrap();
        assert!(bridgex_server::verify_phc(phc.trim(), "hunter2-hunter2"));
        assert!(!bridgex_server::verify_phc(phc.trim(), "hunter2-hunter2\r"));
        for empty in [&b""[..], b"\n", b"\r\n"] {
            let mut out = Vec::new();
            assert!(hash_password_cmd(&mut &empty[..], &mut out).is_err());
            assert!(out.is_empty());
        }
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
