//! Command-line interface.

use std::path::PathBuf;

use bridgex_proto::Protocol;
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config::{ConfigFile, DEFAULT_SERVER};
use crate::error::ConfigError;
use crate::{ClientConfig, TunnelSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    Pretty,
    Json,
}

/// Expose a local service through a bridgex server.
#[derive(Debug, Parser)]
#[command(name = "bridgex", version)]
pub struct Cli {
    /// Server control address (host:port).
    #[arg(long, global = true, env = "BRIDGEX_SERVER")]
    pub server: Option<String>,
    /// Auth token (overrides the config file).
    #[arg(long, global = true, env = "BRIDGEX_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
    /// Read the auth token from stdin (trimmed) instead of `--token` or an argument. Keeps it
    /// out of shell history and `ps`; also works for `auth`.
    #[arg(long, global = true, conflicts_with = "token")]
    pub token_stdin: bool,
    /// Config file path (default: the platform config dir).
    #[arg(long, global = true, env = "BRIDGEX_CONFIG")]
    pub config: Option<PathBuf>,
    /// More logging (-v debug, -vv trace).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// Less logging (-q warn, -qq error).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub quiet: u8,
    #[arg(long, global = true, value_enum, default_value = "pretty")]
    pub log_format: LogFormat,
    /// Connect to the server without TLS. Dev only: the token and all tunneled traffic are
    /// sent unencrypted. TLS is the default except for loopback servers.
    #[arg(long, global = true, env = "BRIDGEX_INSECURE_PLAINTEXT")]
    pub insecure_plaintext: bool,
    /// PEM file with extra trusted root certificates for the server (private CA or
    /// self-signed certificate). Also enables TLS for loopback servers.
    #[arg(long, global = true, env = "BRIDGEX_CA_CERT")]
    pub ca_cert: Option<PathBuf>,
    /// Exit instead of reconnecting when the session ends.
    #[arg(long, global = true)]
    pub no_reconnect: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Save an auth token to the config file (or log in with GitHub via `--github`).
    Auth {
        /// Token issued by the server operator. Deprecated: it lands in shell history and
        /// `ps`; prefer `--token-stdin`.
        #[arg(
            value_name = "TOKEN",
            required_unless_present_any = ["github", "token_stdin"],
            conflicts_with_all = ["github", "token_stdin"]
        )]
        value: Option<String>,
        /// Log in with GitHub's device flow instead of a server-issued token.
        #[arg(long)]
        github: bool,
        /// OAuth app client id for the device flow (public, not a secret).
        #[arg(long, requires = "github", env = "BRIDGEX_GITHUB_CLIENT_ID")]
        github_client_id: Option<String>,
        /// OAuth scopes to request; use `read:org` if the server allow-lists orgs.
        #[arg(long, requires = "github", default_value = "")]
        github_scope: String,
    },
    /// Expose a local HTTP service.
    Http {
        /// Local port to forward to.
        port: u16,
        /// Requested subdomain (random if omitted).
        #[arg(short, long)]
        subdomain: Option<String>,
        /// Custom hostname (CNAME) to serve.
        #[arg(long)]
        cname: Option<String>,
        #[command(flatten)]
        local: LocalArgs,
    },
    /// Expose a local TCP service.
    Tcp {
        /// Local port to forward to.
        port: u16,
        #[command(flatten)]
        local: LocalArgs,
    },
}

#[derive(Debug, Args)]
pub struct LocalArgs {
    /// Local interface the service listens on.
    #[arg(long, default_value = "127.0.0.1")]
    pub local_host: String,
}

/// Read a token from `reader` (normally stdin): up to 8 KiB, trimmed.
pub fn read_token_from(reader: impl std::io::Read) -> Result<String, ConfigError> {
    let mut buf = String::new();
    // A token is short; cap the read so a wrong pipe cannot fill memory.
    std::io::Read::read_to_string(&mut std::io::Read::take(reader, 8192), &mut buf)
        .map_err(|_| ConfigError::MissingToken)?;
    let t = buf.trim();
    if t.is_empty() {
        return Err(ConfigError::MissingToken);
    }
    Ok(t.to_owned())
}

impl Cli {
    /// `tracing` filter directive implied by `-v`/`-q`.
    pub fn log_filter(&self) -> &'static str {
        match i16::from(self.verbose) - i16::from(self.quiet) {
            i16::MIN..=-2 => "error",
            -1 => "warn",
            0 => "info",
            1 => "debug",
            _ => "trace",
        }
    }

    /// Config file location: `--config` or the platform default.
    pub fn config_path(&self) -> Result<PathBuf, ConfigError> {
        match &self.config {
            Some(p) => Ok(p.clone()),
            None => crate::config::default_path(),
        }
    }

    /// Build the runtime config for a tunnel subcommand. Flags and env beat the config file.
    /// Returns `None` for `auth`.
    pub fn client_config(&self, file: &ConfigFile) -> Result<Option<ClientConfig>, ConfigError> {
        let (protocol, port, subdomain, cname, local) = match &self.command {
            Command::Auth { .. } => return Ok(None),
            Command::Http {
                port,
                subdomain,
                cname,
                local,
            } => (
                Protocol::Http,
                *port,
                subdomain.clone(),
                cname.clone(),
                local,
            ),
            Command::Tcp { port, local } => (Protocol::Tcp, *port, None, None, local),
        };
        let token = self
            .token
            .clone()
            .or_else(|| file.token.clone())
            .filter(|t| !t.is_empty())
            .ok_or(ConfigError::MissingToken)?;
        let server = self
            .server
            .clone()
            .or_else(|| file.server.clone())
            .unwrap_or_else(|| DEFAULT_SERVER.to_owned());
        Ok(Some(ClientConfig {
            server,
            token,
            spec: TunnelSpec {
                protocol,
                subdomain,
                cname,
                local_host: local.local_host.clone(),
                local_port: port,
            },
            reconnect: !self.no_reconnect,
            insecure_plaintext: self.insecure_plaintext || file.insecure_plaintext == Some(true),
            ca_cert: self.ca_cert.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("bridgex").chain(args.iter().copied())).unwrap()
    }

    fn file(token: Option<&str>, server: Option<&str>) -> ConfigFile {
        ConfigFile {
            token: token.map(Into::into),
            server: server.map(Into::into),
            insecure_plaintext: None,
        }
    }

    #[test]
    fn token_from_config_file() {
        let cli = parse(&["http", "3000"]);
        let cfg = cli
            .client_config(&file(Some("filetok"), Some("srv:1")))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.token, "filetok");
        assert_eq!(cfg.server, "srv:1");
        assert_eq!(cfg.spec.local_port, 3000);
        assert_eq!(cfg.spec.local_host, "127.0.0.1");
        assert!(cfg.reconnect);
    }

    #[test]
    fn flag_overrides_file() {
        let cli = parse(&[
            "--token", "flag", "--server", "x:9", "http", "1", "-s", "foo",
        ]);
        let cfg = cli
            .client_config(&file(Some("filetok"), Some("srv:1")))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.token, "flag");
        assert_eq!(cfg.server, "x:9");
        assert_eq!(cfg.spec.subdomain.as_deref(), Some("foo"));
    }

    #[test]
    fn missing_token_errors_and_default_server() {
        let cli = parse(&["tcp", "22", "--no-reconnect"]);
        assert!(matches!(
            cli.client_config(&file(None, None)),
            Err(ConfigError::MissingToken)
        ));
        let cfg = cli.client_config(&file(Some("t"), None)).unwrap().unwrap();
        assert_eq!(cfg.server, DEFAULT_SERVER);
        assert_eq!(cfg.spec.protocol, Protocol::Tcp);
        assert!(!cfg.reconnect);
    }

    #[test]
    fn plaintext_is_opt_in_via_flag_or_file() {
        let cli = parse(&["http", "1"]);
        let cfg = cli.client_config(&file(Some("t"), None)).unwrap().unwrap();
        assert!(!cfg.insecure_plaintext);
        let mut f = file(Some("t"), None);
        f.insecure_plaintext = Some(true);
        assert!(cli.client_config(&f).unwrap().unwrap().insecure_plaintext);
        let cli = parse(&["--insecure-plaintext", "--ca-cert", "ca.pem", "http", "1"]);
        let cfg = cli.client_config(&file(Some("t"), None)).unwrap().unwrap();
        assert!(cfg.insecure_plaintext);
        assert_eq!(cfg.ca_cert.as_deref(), Some(std::path::Path::new("ca.pem")));
    }

    #[test]
    fn auth_has_no_tunnel_config() {
        let cli = parse(&["auth", "abc"]);
        assert!(cli.client_config(&file(None, None)).unwrap().is_none());
    }

    #[test]
    fn auth_github_flags() {
        assert!(Cli::try_parse_from(["bridgex", "auth"]).is_err());
        assert!(Cli::try_parse_from(["bridgex", "auth", "tok", "--github"]).is_err());
        assert!(Cli::try_parse_from(["bridgex", "auth", "--github-client-id", "x"]).is_err());
        let cli = parse(&["auth", "--github", "--github-client-id", "abc"]);
        assert!(matches!(
            cli.command,
            Command::Auth {
                github: true,
                value: None,
                ..
            }
        ));
    }

    #[test]
    fn token_stdin_flag_parses_and_conflicts() {
        assert!(parse(&["--token-stdin", "http", "1"]).token_stdin);
        let cli = parse(&["auth", "--token-stdin"]);
        assert!(cli.token_stdin);
        assert!(matches!(cli.command, Command::Auth { value: None, .. }));
        assert!(Cli::try_parse_from(["bridgex", "auth", "tok", "--token-stdin"]).is_err());
        assert!(
            Cli::try_parse_from(["bridgex", "--token", "a", "--token-stdin", "http", "1"]).is_err()
        );
    }

    #[test]
    fn read_token_trims_and_rejects_empty() {
        assert_eq!(read_token_from(&b"  tok123\r\n"[..]).unwrap(), "tok123");
        assert!(read_token_from(&b" \n"[..]).is_err());
        assert!(read_token_from(&b""[..]).is_err());
    }

    #[test]
    fn verbosity_maps_to_filter() {
        assert_eq!(parse(&["-qq", "auth", "x"]).log_filter(), "error");
        assert_eq!(parse(&["-q", "auth", "x"]).log_filter(), "warn");
        assert_eq!(parse(&["auth", "x"]).log_filter(), "info");
        assert_eq!(parse(&["-vv", "auth", "x"]).log_filter(), "trace");
    }
}
