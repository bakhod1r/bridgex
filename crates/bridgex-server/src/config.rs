//! Server configuration (TOML file plus CLI overrides).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::cidr::Cidr;

/// Errors produced while loading or validating configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("cannot parse config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

/// Operational limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub tunnels_per_user: usize,
    pub conns_per_tunnel: usize,
    pub pending_timeout_secs: u64,
    pub http_head_max_bytes: usize,
    pub http_head_timeout_secs: u64,
    pub heartbeat_secs: u32,
    pub heartbeat_miss_limit: u32,
    pub shutdown_grace_secs: u64,
    /// A spliced connection with no traffic in either direction for this long is closed.
    pub idle_timeout_secs: u64,
    /// Control connections allowed per client IP per minute; `0` disables the limit.
    pub control_conns_per_min: u32,
    /// Accepted private-port sockets per tunnel that have not paired yet (TLS handshake and
    /// `Pair` read included). Over the cap a socket is closed at once. Default: twice
    /// `conns_per_tunnel`.
    pub unpaired_data_conns_per_tunnel: Option<usize>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tunnels_per_user: 3,
            conns_per_tunnel: 64,
            pending_timeout_secs: 10,
            http_head_max_bytes: 16 * 1024,
            http_head_timeout_secs: 5,
            heartbeat_secs: 15,
            heartbeat_miss_limit: 3,
            shutdown_grace_secs: 30,
            idle_timeout_secs: 600,
            control_conns_per_min: 10,
            unpaired_data_conns_per_tunnel: None,
        }
    }
}

impl Limits {
    pub fn pending_timeout(&self) -> Duration {
        Duration::from_secs(self.pending_timeout_secs)
    }

    pub fn http_head_timeout(&self) -> Duration {
        Duration::from_secs(self.http_head_timeout_secs)
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.heartbeat_secs))
    }

    /// Silence longer than this drops the control connection.
    pub fn heartbeat_deadline(&self) -> Duration {
        self.heartbeat_interval() * self.heartbeat_miss_limit
    }

    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(self.shutdown_grace_secs)
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    /// Effective cap on unpaired data sockets per tunnel.
    pub fn unpaired_cap(&self) -> usize {
        self.unpaired_data_conns_per_tunnel
            .unwrap_or_else(|| self.conns_per_tunnel.saturating_mul(2))
    }
}

/// GitHub login (`github:<access token>` tokens), verified against the GitHub API.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GithubConfig {
    pub enabled: bool,
    /// GitHub logins allowed to open tunnels (case-insensitive).
    pub allowed_users: Vec<String>,
    /// GitHub orgs whose members may open tunnels (token needs `read:org`).
    pub allowed_orgs: Vec<String>,
    /// Explicit opt-in to accept every valid GitHub account.
    pub allow_any_user: bool,
    pub cache_ttl_secs: u64,
    pub negative_cache_secs: u64,
    pub request_timeout_secs: u64,
    pub api_base: String,
}

impl Default for GithubConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_users: Vec::new(),
            allowed_orgs: Vec::new(),
            allow_any_user: false,
            cache_ttl_secs: 600,
            negative_cache_secs: 30,
            request_timeout_secs: 10,
            api_base: "https://api.github.com".to_owned(),
        }
    }
}

impl GithubConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if self.allowed_users.is_empty() && self.allowed_orgs.is_empty() && !self.allow_any_user {
            return bad(
                "github.enabled needs allowed_users, allowed_orgs or allow_any_user = true",
            );
        }
        if self
            .allowed_users
            .iter()
            .chain(&self.allowed_orgs)
            .any(|s| s.trim().is_empty())
        {
            return bad("github allow-list entries must not be empty");
        }
        if self.request_timeout_secs == 0 || self.request_timeout_secs > 60 {
            return bad("github.request_timeout_secs must be 1..=60");
        }
        if self.cache_ttl_secs > 3600 {
            return bad("github.cache_ttl_secs must be <= 3600");
        }
        if !(self.api_base.starts_with("https://") || self.api_base.starts_with("http://")) {
            return bad("github.api_base must be an http(s) URL");
        }
        Ok(())
    }
}

/// Top-level server configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Base domain; tunnels live at `<sub>.<domain>`.
    pub domain: String,
    #[serde(default = "default_control_addr")]
    pub control_addr: SocketAddr,
    #[serde(default = "default_http_addr")]
    pub http_addr: SocketAddr,
    /// Optional TLS listener for HTTPS tunnels; needs `tls_cert` and `tls_key`.
    #[serde(default)]
    pub https_addr: Option<SocketAddr>,
    /// PEM certificate chain, normally a wildcard for `*.domain`.
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key matching `tls_cert`.
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    /// Poll the certificate and key files this often (seconds) and reload on change; `0`
    /// disables polling (reload then happens on `SIGHUP` only).
    #[serde(default)]
    pub tls_reload_secs: u64,
    /// Whether tunnel hostnames are served over HTTPS (reported to clients as
    /// `TunnelOpened.tls`). Defaults to `https_addr.is_some()`; set `true` when a
    /// TLS-terminating proxy such as nginx sits in front.
    #[serde(default)]
    pub public_https: Option<bool>,
    /// Answer plain-HTTP requests with a 308 to HTTPS (needs `https_addr`).
    #[serde(default)]
    pub http_redirect: bool,
    /// Admin listener serving `/metrics` and `/healthz`; disabled when unset.
    #[serde(default)]
    pub admin_addr: Option<SocketAddr>,
    /// TLS for the control listener and the private data listeners (tokens and tunneled
    /// traffic then never cross the network in plaintext). Defaults to on when `tls_cert` is
    /// set; `false` is for dev and tests only.
    #[serde(default)]
    pub control_tls: Option<bool>,
    /// Peers (typically a local reverse proxy) whose `X-Forwarded-*` headers are honored and
    /// extended instead of replaced.
    #[serde(default)]
    pub trusted_proxies: Vec<Cidr>,
    /// Add `X-Forwarded-For/Proto/Host` to the first request of each HTTP connection
    /// (client-supplied values are discarded).
    #[serde(default = "default_true")]
    pub forwarded_headers: bool,
    /// Interface the per-tunnel private (data) listeners bind to.
    #[serde(default = "default_bind_ip")]
    pub private_bind_ip: IpAddr,
    /// Inclusive private port range; `[0, 0]` lets the OS pick ephemeral ports.
    #[serde(default = "default_private_range")]
    pub private_port_range: [u16; 2],
    /// Interface the public TCP tunnel listeners bind to.
    #[serde(default = "default_bind_ip")]
    pub public_bind_ip: IpAddr,
    /// Inclusive public TCP port range; `[0, 0]` lets the OS pick ephemeral ports.
    #[serde(default = "default_public_tcp_range")]
    pub public_tcp_port_range: [u16; 2],
    pub tokens_file: PathBuf,
    /// Accept custom hostnames (`cname`) without DNS verification.
    #[serde(default)]
    pub allow_unverified_cname: bool,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub github: GithubConfig,
}

fn default_true() -> bool {
    true
}

fn default_control_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 4321))
}

fn default_http_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 80))
}

fn default_bind_ip() -> IpAddr {
    Ipv4Addr::UNSPECIFIED.into()
}

fn default_private_range() -> [u16; 2] {
    [20000, 29999]
}

fn default_public_tcp_range() -> [u16; 2] {
    [30000, 39999]
}

fn check_range(name: &str, [lo, hi]: [u16; 2]) -> Result<(), ConfigError> {
    if lo > hi {
        return Err(ConfigError::Invalid(format!("{name} start must be <= end")));
    }
    if (lo == 0) != (hi == 0) {
        return Err(ConfigError::Invalid(format!(
            "{name} must be [0, 0] or a range of real ports"
        )));
    }
    Ok(())
}

impl Config {
    /// Config with defaults for everything except the required fields.
    pub fn new(domain: impl Into<String>, tokens_file: impl Into<PathBuf>) -> Self {
        Self {
            domain: domain.into(),
            control_addr: default_control_addr(),
            http_addr: default_http_addr(),
            https_addr: None,
            tls_cert: None,
            tls_key: None,
            tls_reload_secs: 0,
            public_https: None,
            http_redirect: false,
            control_tls: None,
            trusted_proxies: Vec::new(),
            admin_addr: None,
            forwarded_headers: true,
            private_bind_ip: default_bind_ip(),
            private_port_range: default_private_range(),
            public_bind_ip: default_bind_ip(),
            public_tcp_port_range: default_public_tcp_range(),
            tokens_file: tokens_file.into(),
            allow_unverified_cname: false,
            limits: Limits::default(),
            github: GithubConfig::default(),
        }
    }

    /// Whether clients should advertise `https://` URLs for HTTP tunnels.
    pub fn public_https_enabled(&self) -> bool {
        self.public_https.unwrap_or(self.https_addr.is_some())
    }

    /// Whether control and data connections are TLS-wrapped.
    pub fn control_tls_enabled(&self) -> bool {
        self.control_tls.unwrap_or(self.tls_cert.is_some())
    }

    /// Read and validate a TOML config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let cfg: Self = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if self.domain.is_empty()
            || self.domain.starts_with('.')
            || self.domain != self.domain.to_ascii_lowercase()
        {
            return bad("domain must be non-empty, lowercase and not start with '.'");
        }
        check_range("private_port_range", self.private_port_range)?;
        check_range("public_tcp_port_range", self.public_tcp_port_range)?;
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return bad("tls_cert and tls_key must be set together");
        }
        let has_cert = self.tls_cert.is_some();
        if self.https_addr.is_some() && !has_cert {
            return bad("https_addr requires tls_cert and tls_key");
        }
        if self.control_tls == Some(true) && !has_cert {
            return bad("control_tls requires tls_cert and tls_key");
        }
        if has_cert && self.https_addr.is_none() && !self.control_tls_enabled() {
            return bad("tls_cert is unused: set https_addr or enable control_tls");
        }
        if self.http_redirect && self.https_addr.is_none() {
            return bad("http_redirect requires https_addr");
        }
        self.github.validate()?;
        let l = &self.limits;
        if l.tunnels_per_user == 0 {
            return bad("limits.tunnels_per_user must be >= 1");
        }
        if l.conns_per_tunnel == 0 || l.conns_per_tunnel > u32::MAX as usize >> 4 {
            return bad("limits.conns_per_tunnel out of range");
        }
        if l.unpaired_data_conns_per_tunnel == Some(0) {
            return bad("limits.unpaired_data_conns_per_tunnel must be >= 1");
        }
        if l.heartbeat_secs == 0 || l.heartbeat_miss_limit == 0 {
            return bad("limits.heartbeat_secs and heartbeat_miss_limit must be >= 1");
        }
        if l.idle_timeout_secs == 0 {
            return bad("limits.idle_timeout_secs must be >= 1");
        }
        if l.http_head_max_bytes < 256 {
            return bad("limits.http_head_max_bytes must be >= 256");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_toml_gets_defaults() {
        let cfg: Config = toml::from_str(
            "domain = \"x.dev\"\ntokens_file = \"t.toml\"\nhttps_addr = \"0.0.0.0:443\"\n\
             tls_cert = \"c.pem\"\ntls_key = \"k.pem\"\nhttp_redirect = true",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.public_tcp_port_range, [30000, 39999]);
        assert_eq!(cfg.control_addr.port(), 4321);
        assert_eq!(cfg.limits.heartbeat_deadline(), Duration::from_secs(45));
    }

    #[test]
    fn control_tls_defaults_follow_cert_and_proxies_parse() {
        let mut cfg: Config = toml::from_str(
            "domain=\"x.dev\"\ntokens_file=\"t\"\ntrusted_proxies=[\"127.0.0.1/32\",\"::1\"]",
        )
        .unwrap();
        assert!(!cfg.control_tls_enabled());
        assert_eq!(cfg.trusted_proxies.len(), 2);
        cfg.tls_cert = Some("c.pem".into());
        cfg.tls_key = Some("k.pem".into());
        assert!(cfg.control_tls_enabled());
        cfg.control_tls = Some(false);
        assert!(!cfg.control_tls_enabled());
        assert!(toml::from_str::<Config>(
            "domain=\"x.dev\"\ntokens_file=\"t\"\ntrusted_proxies=[\"bogus\"]"
        )
        .is_err());
    }

    #[test]
    fn shipped_configs_parse_and_validate() {
        let docker: Config =
            toml::from_str(include_str!("../../../config/server.docker.toml")).unwrap();
        docker.validate().unwrap();
        assert!(docker.control_tls_enabled());
        assert_eq!(docker.http_addr, "127.0.0.1:8081".parse().unwrap());
        assert_eq!(docker.private_port_range, [40000, 40999]);
        assert_eq!(docker.public_tcp_port_range, [41000, 41999]);
        assert_eq!(docker.trusted_proxies.len(), 2);
        assert_eq!(docker.admin_addr, Some("127.0.0.1:9090".parse().unwrap()));
        assert!(docker.public_https_enabled());
        assert!(docker.https_addr.is_none());
        let example: Config =
            toml::from_str(include_str!("../../../config/server.example.toml")).unwrap();
        example.validate().unwrap();
    }

    #[test]
    fn public_https_defaults_to_https_addr_and_can_be_forced() {
        let mut cfg = Config::new("x.dev", "t");
        assert!(!cfg.public_https_enabled());
        cfg.public_https = Some(true);
        assert!(cfg.public_https_enabled());
        cfg.public_https = None;
        cfg.https_addr = Some("127.0.0.1:443".parse().unwrap());
        assert!(cfg.public_https_enabled());
        cfg.public_https = Some(false);
        assert!(!cfg.public_https_enabled());
    }

    #[test]
    fn unpaired_cap_defaults_to_twice_conns_per_tunnel() {
        let mut cfg = Config::new("x.dev", "t");
        cfg.limits.conns_per_tunnel = 5;
        assert_eq!(cfg.limits.unpaired_cap(), 10);
        cfg.limits.unpaired_data_conns_per_tunnel = Some(3);
        assert_eq!(cfg.limits.unpaired_cap(), 3);
        cfg.limits.unpaired_data_conns_per_tunnel = Some(0);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn github_requires_allow_list() {
        let mut cfg = Config::new("x.dev", "t");
        cfg.github.enabled = true;
        assert!(cfg.validate().is_err());
        cfg.github.allowed_users = vec!["alice".into()];
        cfg.validate().unwrap();
        cfg.github.allowed_users.clear();
        cfg.github.allow_any_user = true;
        cfg.validate().unwrap();
        cfg.github.request_timeout_secs = 0;
        assert!(cfg.validate().is_err());
        let parsed: Config = toml::from_str(
            "domain=\"x.dev\"\ntokens_file=\"t\"\n[github]\nenabled=true\nallowed_orgs=[\"acme\"]",
        )
        .unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.github.cache_ttl_secs, 600);
    }

    #[test]
    fn invalid_values_rejected() {
        let mut cfg = Config::new("x.dev", "t");
        cfg.private_port_range = [10, 5];
        assert!(cfg.validate().is_err());
        let mut cfg = Config::new("X.dev", "t");
        assert!(cfg.validate().is_err());
        cfg.domain = "x.dev".into();
        cfg.limits.heartbeat_secs = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn tls_options_must_be_consistent() {
        let mut cfg = Config::new("x.dev", "t");
        cfg.https_addr = Some("127.0.0.1:443".parse().unwrap());
        assert!(cfg.validate().is_err());
        cfg.tls_cert = Some("c.pem".into());
        assert!(cfg.validate().is_err(), "key missing");
        cfg.tls_key = Some("k.pem".into());
        cfg.validate().unwrap();
        // Certificate without https_addr is fine: it secures the control listener.
        cfg.https_addr = None;
        cfg.validate().unwrap();
        cfg.control_tls = Some(false);
        assert!(cfg.validate().is_err(), "cert would be unused");
        cfg.tls_cert = None;
        cfg.tls_key = None;
        assert!(cfg.validate().is_ok());
        cfg.control_tls = Some(true);
        assert!(cfg.validate().is_err(), "control_tls needs a cert");
        cfg.control_tls = None;
        cfg.http_redirect = true;
        assert!(cfg.validate().is_err());
        cfg.http_redirect = false;
        cfg.public_tcp_port_range = [5, 1];
        assert!(cfg.validate().is_err());
    }
}
