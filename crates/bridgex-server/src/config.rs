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
    /// Unpaired private-port sockets per source IP (IPv6: /64) from addresses other than the
    /// control connection's; `0` disables the sub-cap.
    pub unpaired_data_conns_per_ip: usize,
    /// Close private-port sockets from any IP but the control connection's before the handshake.
    pub pair_from_control_ip_only: bool,
    /// Concurrent public connections per visitor IP (IPv6: /64) per tunnel; over it HTTP gets
    /// 429 and TCP is closed. `0` disables.
    pub conns_per_ip_per_tunnel: usize,
    /// Global cap on public connections (HTTP, HTTPS and TCP); excess is closed before any
    /// handshake. `0` disables.
    pub max_public_conns: usize,
    /// Seconds a released subdomain stays reserved for its previous owner so nobody else can
    /// claim it during a reconnect gap. `0` disables; max 86400.
    pub name_hold_secs: u64,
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
            unpaired_data_conns_per_ip: 8,
            pair_from_control_ip_only: false,
            conns_per_ip_per_tunnel: 16,
            max_public_conns: 16_384,
            name_hold_secs: 600,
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

/// `https://` always; `http://` only when the host is loopback (127.0.0.0/8, ::1, localhost).
fn base_url_ok(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if auth.contains('@') {
        return false;
    }
    let host = if let Some(r) = auth.strip_prefix('[') {
        r.split(']').next().unwrap_or("")
    } else {
        auth.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `scheme://authority` of a base URL accepted by [`base_url_ok`], for CSP `form-action`.
pub(crate) fn origin_of(url: &str) -> Option<String> {
    if !base_url_ok(url) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    (!auth.is_empty()).then(|| format!("{scheme}://{auth}"))
}

impl GithubConfig {
    /// With `approval` registration the lists only auto-approve, so they may be empty.
    fn validate(&self, approval: bool) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if !approval
            && self.allowed_users.is_empty()
            && self.allowed_orgs.is_empty()
            && !self.allow_any_user
        {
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
        if !base_url_ok(&self.api_base) {
            return bad(
                "github.api_base must be an https:// URL (http:// only for a loopback host)",
            );
        }
        Ok(())
    }
}

/// Persistent state (SQLite); the admin console and everything built on it needs it.
/// Absent section = all console features off (behaves like v0.1.x).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateConfig {
    /// Directory holding `bridgex.db`.
    pub dir: PathBuf,
    #[serde(default = "default_event_queue")]
    pub event_queue: usize,
    #[serde(default = "default_writer_batch")]
    pub writer_batch: usize,
    #[serde(default = "default_writer_flush_ms")]
    pub writer_flush_ms: u64,
    /// File holding the HMAC key (32+ bytes, mode 0600) for the audit hash chain. Unset keeps
    /// the unkeyed chain and logs a startup warning.
    #[serde(default)]
    pub audit_key_file: Option<PathBuf>,
}

fn default_event_queue() -> usize {
    8192
}

fn default_writer_batch() -> usize {
    500
}

fn default_writer_flush_ms() -> u64 {
    1000
}

impl StateConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if self.dir.as_os_str().is_empty() {
            return bad("state.dir must not be empty");
        }
        if self
            .audit_key_file
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            return bad("state.audit_key_file must not be empty");
        }
        if !(1..=1_000_000).contains(&self.event_queue) {
            return bad("state.event_queue must be 1..=1000000");
        }
        if !(1..=10_000).contains(&self.writer_batch) {
            return bad("state.writer_batch must be 1..=10000");
        }
        if !(10..=60_000).contains(&self.writer_flush_ms) {
            return bad("state.writer_flush_ms must be 10..=60000");
        }
        Ok(())
    }
}

/// How long console data is kept. The audit log is never pruned automatically.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub request_log_days: u32,
    pub request_log_max_rows: u64,
    pub minute_rollup_days: u32,
    pub hour_rollup_days: u32,
    pub tunnel_history_days: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            request_log_days: 30,
            request_log_max_rows: 5_000_000,
            minute_rollup_days: 7,
            hour_rollup_days: 400,
            tunnel_history_days: 90,
        }
    }
}

const MAX_RETENTION_DAYS: u32 = 3650;

impl RetentionConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let days = [
            ("request_log_days", self.request_log_days),
            ("minute_rollup_days", self.minute_rollup_days),
            ("hour_rollup_days", self.hour_rollup_days),
            ("tunnel_history_days", self.tunnel_history_days),
        ];
        for (name, v) in days {
            if !(1..=MAX_RETENTION_DAYS).contains(&v) {
                return Err(ConfigError::Invalid(format!(
                    "retention.{name} must be 1..={MAX_RETENTION_DAYS}"
                )));
            }
        }
        if self.request_log_max_rows == 0 {
            return Err(ConfigError::Invalid(
                "retention.request_log_max_rows must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// How client IPs are persisted in the request log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpMode {
    /// IPv4 /24 and IPv6 /48 only.
    #[default]
    Truncated,
    /// Full addresses (operator opt-in).
    Full,
    /// No address is persisted.
    None,
}

/// What the request log records.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestLogConfig {
    pub enabled: bool,
    pub ip_mode: IpMode,
    /// `false` stores only the first path segment.
    pub log_paths: bool,
    /// Fraction of requests stored as rows (rollups are never sampled).
    pub sample_rate: f64,
}

impl Default for RequestLogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ip_mode: IpMode::Truncated,
            log_paths: true,
            sample_rate: 1.0,
        }
    }
}

impl RequestLogConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(0.0..=1.0).contains(&self.sample_rate) {
            return Err(ConfigError::Invalid(
                "request_log.sample_rate must be within 0.0..=1.0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Admin web console (served on the apex host). Off unless `enabled = true`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    pub enabled: bool,
    /// Console host; empty = the base domain.
    pub host: String,
    /// GitHub logins allowed to sign in (case-insensitive).
    pub admin_users: Vec<String>,
    /// Second GitHub OAuth app, used only for web login (not the CLI device-flow app).
    pub github_client_id: String,
    /// File holding that app's client secret.
    pub github_client_secret_file: Option<PathBuf>,
    /// GitHub web base URL; tests point it at a mock.
    pub github_oauth_base: String,
    /// Google OAuth client id (all-or-none with the secret file and `admin_emails`).
    pub google_client_id: String,
    /// File holding the Google client secret.
    pub google_client_secret_file: Option<PathBuf>,
    /// Google OAuth base URL; tests point it at a mock.
    pub google_oauth_base: String,
    /// Google account emails allowed to sign in (lowercased on validation).
    pub admin_emails: Vec<String>,
    /// Allow local username/password sign-in (super admin bootstrap).
    pub local_login: bool,
    /// File holding a PHC hash of the temporary super-admin password.
    pub super_admin_password_hash_file: Option<PathBuf>,
    /// Let the super admin create more local users from the console.
    pub local_users: bool,
    pub session_idle_mins: u32,
    pub session_max_hours: u32,
    pub login_per_min: u32,
    /// All-IP cap on `/admin/auth/*` per minute.
    pub login_global_per_min: u32,
    pub sse_max_clients: usize,
    pub sse_tick_secs: u32,
    /// Anomaly detector window in minutes (compared with the hour before it).
    pub anomaly_window_mins: u32,
    /// 5xx share of the window's requests that raises a finding (`0.0..=1.0`).
    pub anomaly_5xx_ratio: f64,
    /// Fewest requests in the window before 5xx and traffic findings are considered.
    pub anomaly_min_requests: u64,
    /// Window request rate over the trailing per-window baseline that counts as a spike.
    pub anomaly_traffic_factor: f64,
    /// Failed console sign-ins from one address prefix within 10 minutes.
    pub anomaly_auth_failures: u32,
    /// Tunnels one user opened within 10 minutes.
    pub anomaly_new_tunnels: u32,
    /// Allow plain HTTP from loopback peers (tests and local dev only).
    pub dev_insecure_http: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            admin_users: Vec::new(),
            github_client_id: String::new(),
            github_client_secret_file: None,
            github_oauth_base: "https://github.com".to_owned(),
            google_client_id: String::new(),
            google_client_secret_file: None,
            google_oauth_base: "https://accounts.google.com".to_owned(),
            admin_emails: Vec::new(),
            local_login: false,
            super_admin_password_hash_file: None,
            local_users: false,
            session_idle_mins: 30,
            session_max_hours: 12,
            login_per_min: 10,
            login_global_per_min: 60,
            sse_max_clients: 32,
            sse_tick_secs: 2,
            anomaly_window_mins: 5,
            anomaly_5xx_ratio: 0.25,
            anomaly_min_requests: 50,
            anomaly_traffic_factor: 5.0,
            anomaly_auth_failures: 20,
            anomaly_new_tunnels: 20,
            dev_insecure_http: false,
        }
    }
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('.')
        && !h.ends_with('.')
        && h.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn valid_github_login(l: &str) -> bool {
    !l.is_empty() && l.len() <= 39 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Sign-in methods enabled for the admin console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInMethods {
    pub github: bool,
    pub google: bool,
    pub local: bool,
}

fn path_set(p: &Option<PathBuf>) -> bool {
    p.as_ref().is_some_and(|p| !p.as_os_str().is_empty())
}

fn valid_email(e: &str) -> bool {
    match e.split_once('@') {
        Some((l, d)) => {
            !l.is_empty()
                && d.contains('.')
                && !d.starts_with('.')
                && !d.ends_with('.')
                && !d.contains('@')
                && !e.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

impl AdminConfig {
    /// Console host after applying the default (the base domain).
    pub fn effective_host<'a>(&'a self, domain: &'a str) -> &'a str {
        if self.host.is_empty() {
            domain
        } else {
            &self.host
        }
    }

    fn github_any(&self) -> bool {
        !self.admin_users.is_empty()
            || !self.github_client_id.trim().is_empty()
            || self.github_client_secret_file.is_some()
    }

    fn google_any(&self) -> bool {
        !self.admin_emails.is_empty()
            || !self.google_client_id.trim().is_empty()
            || self.google_client_secret_file.is_some()
    }

    /// Which sign-in methods are configured (valid only after validation).
    pub fn sign_in_methods(&self) -> SignInMethods {
        SignInMethods {
            github: self.github_any(),
            google: self.google_any(),
            local: self.local_login,
        }
    }

    /// Lowercase `admin_emails` in place; called before validation on load.
    fn normalize(&mut self) {
        for e in &mut self.admin_emails {
            *e = e.trim().to_lowercase();
        }
    }

    fn validate(&self, domain: &str, has_state: bool) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if !(1..=1440).contains(&self.session_idle_mins) {
            return bad("admin.session_idle_mins must be 1..=1440");
        }
        if !(1..=720).contains(&self.session_max_hours) {
            return bad("admin.session_max_hours must be 1..=720");
        }
        if u64::from(self.session_idle_mins) > u64::from(self.session_max_hours) * 60 {
            return bad("admin.session_idle_mins must not exceed session_max_hours");
        }
        if !(1..=1000).contains(&self.login_per_min) {
            return bad("admin.login_per_min must be 1..=1000");
        }
        if !(1..=100_000).contains(&self.login_global_per_min) {
            return bad("admin.login_global_per_min must be 1..=100000");
        }
        if !(1..=10_000).contains(&self.sse_max_clients) {
            return bad("admin.sse_max_clients must be 1..=10000");
        }
        if !(1..=60).contains(&self.sse_tick_secs) {
            return bad("admin.sse_tick_secs must be 1..=60");
        }
        if !(1..=60).contains(&self.anomaly_window_mins) {
            return bad("admin.anomaly_window_mins must be 1..=60");
        }
        if !(self.anomaly_5xx_ratio > 0.0 && self.anomaly_5xx_ratio <= 1.0) {
            return bad("admin.anomaly_5xx_ratio must be > 0.0 and <= 1.0");
        }
        if !(1..=10_000_000).contains(&self.anomaly_min_requests) {
            return bad("admin.anomaly_min_requests must be 1..=10000000");
        }
        if !(self.anomaly_traffic_factor >= 1.5 && self.anomaly_traffic_factor <= 10_000.0) {
            return bad("admin.anomaly_traffic_factor must be 1.5..=10000");
        }
        if !(1..=1_000_000).contains(&self.anomaly_auth_failures) {
            return bad("admin.anomaly_auth_failures must be 1..=1000000");
        }
        if !(1..=1_000_000).contains(&self.anomaly_new_tunnels) {
            return bad("admin.anomaly_new_tunnels must be 1..=1000000");
        }
        if !self.enabled {
            return Ok(());
        }
        if !has_state {
            return bad("admin.enabled requires a [state] section");
        }
        let m = self.sign_in_methods();
        if !(m.github || m.google || m.local) {
            return bad(
                "admin.enabled requires at least one sign-in method: github, google or local_login",
            );
        }
        if self.local_users && !self.local_login {
            return bad("admin.local_users requires local_login = true");
        }
        if !self.admin_users.iter().all(|u| valid_github_login(u)) {
            return bad("admin.admin_users entries must be valid GitHub logins");
        }
        if self.github_any() {
            if self.admin_users.is_empty() {
                return bad("admin github sign-in requires at least one admin_users entry");
            }
            if self.github_client_id.trim().is_empty() {
                return bad("admin github sign-in requires github_client_id");
            }
            if !path_set(&self.github_client_secret_file) {
                return bad("admin github sign-in requires github_client_secret_file");
            }
        }
        if self.google_any() {
            if self.admin_emails.is_empty() {
                return bad("admin google sign-in requires at least one admin_emails entry");
            }
            if self.google_client_id.trim().is_empty() {
                return bad("admin google sign-in requires google_client_id");
            }
            if !path_set(&self.google_client_secret_file) {
                return bad("admin google sign-in requires google_client_secret_file");
            }
            if !self.admin_emails.iter().all(|e| valid_email(e)) {
                return bad("admin.admin_emails entries must look like local@domain");
            }
        }
        if self.local_login && !path_set(&self.super_admin_password_hash_file) {
            return bad("admin.local_login requires super_admin_password_hash_file");
        }
        if !base_url_ok(&self.google_oauth_base) {
            return bad(
                "admin.google_oauth_base must be an https:// URL (http:// only for a loopback host)",
            );
        }
        if !base_url_ok(&self.github_oauth_base) {
            return bad(
                "admin.github_oauth_base must be an https:// URL (http:// only for a loopback host)",
            );
        }
        if !self.host.is_empty() {
            if !valid_host(&self.host) {
                return bad("admin.host must be a lowercase hostname without port or path");
            }
            if self.host.ends_with(&format!(".{domain}")) {
                return bad("admin.host must not be a subdomain of domain (tunnels could take it)");
            }
        }
        Ok(())
    }
}

/// Who may open tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    /// Today's behavior: allow-lists decide.
    #[default]
    AllowList,
    /// New identities wait for admin approval.
    Approval,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrationConfig {
    pub mode: RegistrationMode,
    /// Tunnel cap for newly approved users; `0` = `limits.tunnels_per_user`.
    pub default_max_tunnels: usize,
}

impl RegistrationConfig {
    fn validate(&self, has_state: bool, github_enabled: bool) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if self.default_max_tunnels > 10_000 {
            return bad("registration.default_max_tunnels must be <= 10000");
        }
        if self.mode == RegistrationMode::Approval {
            if !has_state {
                return bad("registration.mode = \"approval\" requires a [state] section");
            }
            if !github_enabled {
                return bad("registration.mode = \"approval\" requires [github] enabled");
            }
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
    ///
    /// A non-loopback `control_addr` without TLS refuses to start unless this is set to
    /// `false` explicitly (audit L15).
    #[serde(default)]
    pub control_tls: Option<bool>,
    /// File this config was loaded from; lets `SIGHUP` re-read the `[github]` lists.
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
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
    /// Console state; `None` keeps every console feature off.
    #[serde(default)]
    pub state: Option<StateConfig>,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub request_log: RequestLogConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub registration: RegistrationConfig,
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
            source_path: None,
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
            state: None,
            retention: RetentionConfig::default(),
            request_log: RequestLogConfig::default(),
            admin: AdminConfig::default(),
            registration: RegistrationConfig::default(),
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
        let mut cfg: Self = toml::from_str(&text)?;
        cfg.source_path = Some(path.to_owned());
        cfg.admin.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Non-fatal startup warnings (audit M7).
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.admin.enabled && self.admin.effective_host(&self.domain) == self.domain {
            w.push(format!(
                "admin console is served on the apex domain {:?}: tunnel pages are same-site with it; set admin.host to a separate registrable domain",
                self.domain
            ));
        }
        w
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
        if !self.control_tls_enabled()
            && self.control_tls != Some(false)
            && !self.control_addr.ip().is_loopback()
        {
            return bad(
                "control listener is non-loopback without TLS: set tls_cert and tls_key, or set control_tls = false explicitly to accept plaintext tokens",
            );
        }
        if self.http_redirect && self.https_addr.is_none() {
            return bad("http_redirect requires https_addr");
        }
        self.github
            .validate(self.registration.mode == RegistrationMode::Approval)?;
        if let Some(state) = &self.state {
            state.validate()?;
        }
        self.retention.validate()?;
        self.request_log.validate()?;
        self.admin.validate(&self.domain, self.state.is_some())?;
        if self.admin.dev_insecure_http {
            if !self.http_addr.ip().is_loopback() {
                return bad("admin.dev_insecure_http requires a loopback http_addr");
            }
            if !self.trusted_proxies.is_empty() {
                return bad(
                    "admin.dev_insecure_http cannot be combined with trusted_proxies (a proxy peer is always loopback)",
                );
            }
        }
        self.registration
            .validate(self.state.is_some(), self.github.enabled)?;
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
        if l.unpaired_data_conns_per_ip > u32::MAX as usize >> 4
            || l.conns_per_ip_per_tunnel > u32::MAX as usize >> 4
        {
            return bad("limits.*_per_ip caps out of range");
        }
        if l.max_public_conns > 1 << 24 {
            return bad("limits.max_public_conns out of range (max 16777216)");
        }
        if l.name_hold_secs > 86_400 {
            return bad("limits.name_hold_secs out of range (max 86400)");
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
    /// `Config::new` listens on 0.0.0.0 (plaintext is refused there); tests use loopback.
    fn loopback_cfg(domain: impl Into<String>, tokens: impl Into<PathBuf>) -> Config {
        let mut c = Config::new(domain, tokens);
        c.control_addr = "127.0.0.1:4321".parse().unwrap();
        c
    }

    use super::*;

    #[test]
    fn minimal_toml_gets_defaults() {
        let cfg: Config = toml::from_str(
            "domain = \"x.dev\"\ncontrol_addr = \"127.0.0.1:4321\"\ntokens_file = \"t.toml\"\nhttps_addr = \"0.0.0.0:443\"\n\
             tls_cert = \"c.pem\"\ntls_key = \"k.pem\"\nhttp_redirect = true",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.public_tcp_port_range, [30000, 39999]);
        assert_eq!(cfg.control_addr.port(), 4321);
        assert_eq!(cfg.limits.heartbeat_deadline(), Duration::from_secs(45));
    }

    #[test]
    fn non_loopback_plaintext_control_needs_explicit_opt_out() {
        let mut cfg = Config::new("x.test", "t.toml");
        cfg.control_addr = "0.0.0.0:4321".parse().unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("control_tls = false"), "{err}");
        cfg.control_tls = Some(false);
        cfg.validate().unwrap();
        cfg.control_tls = None;
        cfg.control_addr = "127.0.0.1:4321".parse().unwrap();
        cfg.validate().unwrap();
        cfg.control_addr = "[::1]:4321".parse().unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn control_tls_defaults_follow_cert_and_proxies_parse() {
        let mut cfg: Config = toml::from_str(
            "domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"\ntrusted_proxies=[\"127.0.0.1/32\",\"::1\"]",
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
            "domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"\ntrusted_proxies=[\"bogus\"]"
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
        let mut cfg = loopback_cfg("x.dev", "t");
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
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.limits.conns_per_tunnel = 5;
        assert_eq!(cfg.limits.unpaired_cap(), 10);
        cfg.limits.unpaired_data_conns_per_tunnel = Some(3);
        assert_eq!(cfg.limits.unpaired_cap(), 3);
        cfg.limits.unpaired_data_conns_per_tunnel = Some(0);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn github_requires_allow_list() {
        let mut cfg = loopback_cfg("x.dev", "t");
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
            "domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"\n[github]\nenabled=true\nallowed_orgs=[\"acme\"]",
        )
        .unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.github.cache_ttl_secs, 600);
    }

    #[test]
    fn invalid_values_rejected() {
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.private_port_range = [10, 5];
        assert!(cfg.validate().is_err());
        let mut cfg = loopback_cfg("X.dev", "t");
        assert!(cfg.validate().is_err());
        cfg.domain = "x.dev".into();
        cfg.limits.heartbeat_secs = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn tls_options_must_be_consistent() {
        let mut cfg = loopback_cfg("x.dev", "t");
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

    fn github_on() -> Config {
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.github.enabled = true;
        cfg.github.allow_any_user = true;
        cfg
    }

    #[test]
    fn github_settings_are_bounds_checked_only_when_enabled() {
        github_on().validate().unwrap();

        let mut cfg = github_on();
        cfg.github.allowed_users = vec!["  ".into()];
        assert!(cfg
            .validate()
            .unwrap_err()
            .to_string()
            .contains("must not be empty"));
        let mut cfg = github_on();
        cfg.github.allowed_orgs = vec![String::new()];
        assert!(cfg.validate().is_err());

        for secs in [0, 61] {
            let mut cfg = github_on();
            cfg.github.request_timeout_secs = secs;
            assert!(cfg
                .validate()
                .unwrap_err()
                .to_string()
                .contains("request_timeout_secs"));
        }
        let mut cfg = github_on();
        cfg.github.cache_ttl_secs = 3601;
        assert!(cfg
            .validate()
            .unwrap_err()
            .to_string()
            .contains("cache_ttl_secs"));
        let mut cfg = github_on();
        cfg.github.api_base = "ftp://example.com".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("api_base"));
        cfg.github.api_base = "http://127.0.0.1:1".into();
        cfg.validate().unwrap();
        cfg.github.api_base = "http://api.github.com".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("api_base"));
        cfg.github.api_base = "https://api.github.com".into();
        cfg.validate().unwrap();

        // Disabled: nonsense is ignored.
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.github.request_timeout_secs = 0;
        cfg.github.api_base = "nope".into();
        cfg.validate().unwrap();
    }

    #[test]
    fn port_ranges_must_be_zero_zero_or_real() {
        for bad in [[0, 5], [5, 0], [9, 3]] {
            let mut cfg = loopback_cfg("x.dev", "t");
            cfg.private_port_range = bad;
            assert!(cfg.validate().is_err(), "{bad:?}");
            let mut cfg = loopback_cfg("x.dev", "t");
            cfg.public_tcp_port_range = bad;
            assert!(cfg.validate().is_err(), "{bad:?}");
        }
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.private_port_range = [4000, 4000];
        cfg.validate().unwrap();
    }

    #[test]
    fn limits_are_bounds_checked() {
        type Tweak = fn(&mut Config);
        let tweaks: [(&str, Tweak); 11] = [
            ("per_ip", |c| c.limits.conns_per_ip_per_tunnel = usize::MAX),
            ("per_ip", |c| {
                c.limits.unpaired_data_conns_per_ip = usize::MAX
            }),
            ("max_public_conns", |c| {
                c.limits.max_public_conns = usize::MAX
            }),
            ("name_hold_secs", |c| c.limits.name_hold_secs = 86_401),
            ("tunnels_per_user", |c| c.limits.tunnels_per_user = 0),
            ("conns_per_tunnel", |c| c.limits.conns_per_tunnel = 0),
            ("conns_per_tunnel", |c| {
                c.limits.conns_per_tunnel = usize::MAX
            }),
            ("unpaired_data_conns_per_tunnel", |c| {
                c.limits.unpaired_data_conns_per_tunnel = Some(0);
            }),
            ("heartbeat", |c| c.limits.heartbeat_miss_limit = 0),
            ("idle_timeout_secs", |c| c.limits.idle_timeout_secs = 0),
            ("http_head_max_bytes", |c| {
                c.limits.http_head_max_bytes = 255
            }),
        ];
        for (what, tweak) in tweaks {
            let mut cfg = loopback_cfg("x.dev", "t");
            tweak(&mut cfg);
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains(what), "{what}: {err}");
        }
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.limits.http_head_max_bytes = 256;
        cfg.validate().unwrap();
    }

    #[test]
    fn public_cap_defaults_and_zero_disables() {
        let l = Limits::default();
        assert_eq!(l.max_public_conns, 16_384);
        assert_eq!(l.conns_per_ip_per_tunnel, 16);
        assert_eq!(l.unpaired_data_conns_per_ip, 8);
        assert!(!l.pair_from_control_ip_only);
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.limits.max_public_conns = 0;
        cfg.limits.conns_per_ip_per_tunnel = 0;
        cfg.limits.unpaired_data_conns_per_ip = 0;
        cfg.validate().unwrap();
        cfg.limits.max_public_conns = 1 << 24;
        cfg.validate().unwrap();
        let ok: Limits =
            toml::from_str("max_public_conns = 5\nconns_per_ip_per_tunnel = 2").unwrap();
        assert_eq!((ok.max_public_conns, ok.conns_per_ip_per_tunnel), (5, 2));
    }

    #[test]
    fn name_hold_default_zero_and_bounds() {
        assert_eq!(Limits::default().name_hold_secs, 600);
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.limits.name_hold_secs = 0;
        cfg.validate().unwrap();
        cfg.limits.name_hold_secs = 86_400;
        cfg.validate().unwrap();
        cfg.limits.name_hold_secs = 86_401;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn domain_rules() {
        for bad in ["", ".x.dev", "X.dev"] {
            let cfg = loopback_cfg(bad, "t");
            assert!(cfg.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn load_reports_missing_and_malformed_files() {
        let dir = tempfile::tempdir().unwrap();
        let err = Config::load(&dir.path().join("none.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }), "{err:?}");
        let p = dir.path().join("bad.toml");
        std::fs::write(&p, "domain = [").unwrap();
        assert!(matches!(
            Config::load(&p).unwrap_err(),
            ConfigError::Parse(_)
        ));
        std::fs::write(&p, "domain = \"UP.dev\"\ntokens_file = \"t\"\n").unwrap();
        assert!(matches!(
            Config::load(&p).unwrap_err(),
            ConfigError::Invalid(_)
        ));
        std::fs::write(
            &p,
            "domain = \"a.dev\"\ntokens_file = \"t\"\n[github]\nenabled = true\nallow_any_user_typo = true\n",
        )
        .unwrap();
        assert!(
            Config::load(&p).is_err(),
            "unknown [github] keys must be refused"
        );
    }

    const ALL_SECTIONS: &str = r#"
domain = "x.dev"
control_addr = "127.0.0.1:4321"
tokens_file = "t.toml"
http_addr = "127.0.0.1:8080"
[github]
enabled = true
allowed_users = ["alice"]
[state]
dir = "/var/lib/bridgex"
event_queue = 100
writer_batch = 10
writer_flush_ms = 50
[retention]
request_log_days = 14
request_log_max_rows = 1000
minute_rollup_days = 2
hour_rollup_days = 30
tunnel_history_days = 10
[request_log]
enabled = false
ip_mode = "full"
log_paths = false
sample_rate = 0.5
[admin]
enabled = true
host = "console.example.org"
admin_users = ["Alice", "bob-1"]
github_client_id = "cid"
github_client_secret_file = "/opt/bridgex/secret"
github_oauth_base = "http://127.0.0.1:1"
session_idle_mins = 5
session_max_hours = 1
login_per_min = 3
sse_max_clients = 4
sse_tick_secs = 5
dev_insecure_http = true
[registration]
mode = "approval"
default_max_tunnels = 7
"#;

    fn full() -> Config {
        toml::from_str(ALL_SECTIONS).unwrap()
    }

    fn err_of(c: &Config) -> String {
        c.validate().unwrap_err().to_string()
    }

    #[test]
    fn base_url_rules() {
        for ok in [
            "https://x.example",
            "http://127.0.0.1:1",
            "http://127.9.9.9/a",
            "http://[::1]:80",
            "http://localhost:9",
        ] {
            assert!(base_url_ok(ok), "{ok}");
        }
        for bad in [
            "http://example.com",
            "http://127.0.0.1.evil.com",
            "http://localhost@evil.com",
            "ftp://x",
            "nope",
        ] {
            assert!(!base_url_ok(bad), "{bad}");
        }
        let mut cfg = full();
        cfg.admin.github_oauth_base = "http://evil.example".into();
        assert!(err_of(&cfg).contains("github_oauth_base"));
        let mut cfg = full();
        cfg.admin.google_oauth_base = "http://evil.example".into();
        assert!(err_of(&cfg).contains("google_oauth_base"));
        cfg.admin.google_oauth_base = "https://accounts.google.com".into();
        cfg.validate().unwrap();
    }

    #[test]
    fn dev_insecure_http_rules() {
        let mut cfg = full();
        cfg.validate().unwrap();
        cfg.http_addr = "0.0.0.0:80".parse().unwrap();
        assert!(err_of(&cfg).contains("loopback http_addr"));
        let mut cfg = full();
        cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
        assert!(err_of(&cfg).contains("trusted_proxies"));
        cfg.admin.dev_insecure_http = false;
        cfg.validate().unwrap();
    }

    #[test]
    fn apex_console_warning() {
        let mut cfg = full();
        cfg.admin.host = String::new();
        assert_eq!(cfg.warnings().len(), 1);
        cfg.admin.host = "x.dev".into();
        assert_eq!(cfg.warnings().len(), 1);
        cfg.admin.host = "console.example.org".into();
        assert!(cfg.warnings().is_empty());
        cfg.admin.host = String::new();
        cfg.admin.enabled = false;
        assert!(cfg.warnings().is_empty());
    }

    #[test]
    fn defaults_keep_console_off() {
        let cfg = loopback_cfg("x.dev", "t");
        cfg.validate().unwrap();
        assert!(cfg.state.is_none());
        assert!(!cfg.admin.enabled);
        assert_eq!(cfg.registration.mode, RegistrationMode::AllowList);
        assert_eq!(cfg.request_log.ip_mode, IpMode::Truncated);
        assert_eq!(cfg.retention.request_log_days, 30);
        assert_eq!(cfg.admin.github_oauth_base, "https://github.com");
        assert_eq!(cfg.admin.effective_host("x.dev"), "x.dev");
        let parsed: Config =
            toml::from_str("domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"")
                .unwrap();
        assert!(parsed.state.is_none() && !parsed.admin.enabled);
        // Empty sections are accepted and equal the defaults.
        let parsed: Config = toml::from_str(
            "domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"\n[retention]\n[request_log]\n[admin]\n[registration]",
        )
        .unwrap();
        parsed.validate().unwrap();
        assert!(!parsed.admin.enabled);
    }

    #[test]
    fn all_new_sections_parse_and_validate() {
        let cfg = full();
        cfg.validate().unwrap();
        let st = cfg.state.as_ref().unwrap();
        assert_eq!(
            (st.event_queue, st.writer_batch, st.writer_flush_ms),
            (100, 10, 50)
        );
        assert_eq!(cfg.request_log.ip_mode, IpMode::Full);
        assert_eq!(cfg.registration.mode, RegistrationMode::Approval);
        assert_eq!(cfg.admin.effective_host("x.dev"), "console.example.org");
        let only_dir: Config =
            toml::from_str("domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"\n[state]\ndir=\"/d\"").unwrap();
        only_dir.validate().unwrap();
        let st = only_dir.state.unwrap();
        assert_eq!(
            (st.event_queue, st.writer_batch, st.writer_flush_ms),
            (8192, 500, 1000)
        );
    }

    #[test]
    fn old_binary_shape_ignores_new_sections() {
        // Mirrors the pre-admin `Config`: no new fields and no deny_unknown_fields on the top
        // level. Rollback safety: an old binary must still parse a new config file.
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OldConfig {
            domain: String,
            tokens_file: PathBuf,
            #[serde(default)]
            github: GithubConfig,
            #[serde(default)]
            limits: Limits,
        }
        let old: OldConfig = toml::from_str(ALL_SECTIONS).unwrap();
        assert_eq!(old.domain, "x.dev");
        // The new keys must not live inside `[github]`, which old binaries reject.
        assert!(toml::from_str::<GithubConfig>("oauth_base = \"x\"").is_err());
    }

    #[test]
    fn unknown_keys_in_new_sections_are_refused() {
        for section in [
            "state\ndir=\"/d\"\nbogus=1",
            "retention\nbogus=1",
            "request_log\nbogus=1",
            "admin\nbogus=1",
            "registration\nbogus=1",
        ] {
            let text = format!(
                "domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"\n[{section}"
            );
            assert!(toml::from_str::<Config>(&text).is_err(), "{section}");
        }
        for bad in [
            "[request_log]\nip_mode=\"truncate\"",
            "[registration]\nmode=\"open\"",
            "[state]",
        ] {
            let text = format!(
                "domain=\"x.dev\"\ncontrol_addr=\"127.0.0.1:4321\"\ntokens_file=\"t\"\n{bad}"
            );
            assert!(toml::from_str::<Config>(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn state_rules() {
        type Tweak = fn(&mut StateConfig);
        let cases: [(&str, Tweak); 8] = [
            ("state.dir", |s| s.dir = PathBuf::new()),
            ("audit_key_file", |s| {
                s.audit_key_file = Some(PathBuf::new())
            }),
            ("event_queue", |s| s.event_queue = 0),
            ("event_queue", |s| s.event_queue = 1_000_001),
            ("writer_batch", |s| s.writer_batch = 0),
            ("writer_batch", |s| s.writer_batch = 10_001),
            ("writer_flush_ms", |s| s.writer_flush_ms = 9),
            ("writer_flush_ms", |s| s.writer_flush_ms = 60_001),
        ];
        for (what, tweak) in cases {
            let mut cfg = full();
            tweak(cfg.state.as_mut().unwrap());
            assert!(err_of(&cfg).contains(what), "{what}");
        }
    }

    #[test]
    fn retention_rules() {
        type Tweak = fn(&mut RetentionConfig);
        let cases: [(&str, Tweak); 9] = [
            ("request_log_days", |r| r.request_log_days = 0),
            ("request_log_days", |r| r.request_log_days = 3651),
            ("minute_rollup_days", |r| r.minute_rollup_days = 0),
            ("hour_rollup_days", |r| r.hour_rollup_days = 0),
            ("tunnel_history_days", |r| r.tunnel_history_days = 0),
            ("minute_rollup_days", |r| r.minute_rollup_days = 4000),
            ("hour_rollup_days", |r| r.hour_rollup_days = 4000),
            ("tunnel_history_days", |r| r.tunnel_history_days = 4000),
            ("request_log_max_rows", |r| r.request_log_max_rows = 0),
        ];
        for (what, tweak) in cases {
            let mut cfg = loopback_cfg("x.dev", "t");
            tweak(&mut cfg.retention);
            assert!(err_of(&cfg).contains(what), "{what}");
        }
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.retention.request_log_days = 3650;
        cfg.validate().unwrap();
    }

    #[test]
    fn request_log_sample_rate_bounds() {
        for bad in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            let mut cfg = loopback_cfg("x.dev", "t");
            cfg.request_log.sample_rate = bad;
            assert!(err_of(&cfg).contains("sample_rate"), "{bad}");
        }
        for ok in [0.0, 0.25, 1.0] {
            let mut cfg = loopback_cfg("x.dev", "t");
            cfg.request_log.sample_rate = ok;
            cfg.validate().unwrap();
        }
    }

    #[test]
    fn admin_enabled_requirements() {
        type Tweak = fn(&mut Config);
        let cases: [(&str, Tweak); 12] = [
            ("[state]", |c| c.state = None),
            ("admin_users", |c| c.admin.admin_users.clear()),
            ("valid GitHub logins", |c| {
                c.admin.admin_users = vec!["a b".into()]
            }),
            ("valid GitHub logins", |c| {
                c.admin.admin_users = vec![String::new()]
            }),
            ("valid GitHub logins", |c| {
                c.admin.admin_users = vec!["a".repeat(40)]
            }),
            ("github_client_id", |c| {
                c.admin.github_client_id = "  ".into()
            }),
            ("github_client_secret_file", |c| {
                c.admin.github_client_secret_file = None
            }),
            ("github_client_secret_file", |c| {
                c.admin.github_client_secret_file = Some(PathBuf::new());
            }),
            ("github_oauth_base", |c| {
                c.admin.github_oauth_base = "ftp://x".into()
            }),
            ("admin.host", |c| c.admin.host = "x.dev:8080".into()),
            ("admin.host", |c| c.admin.host = "Console.dev".into()),
            ("subdomain", |c| c.admin.host = "console.x.dev".into()),
        ];
        for (what, tweak) in cases {
            let mut cfg = full();
            tweak(&mut cfg);
            assert!(err_of(&cfg).contains(what), "{what}: {}", err_of(&cfg));
        }
        // Apex and outside hosts are fine; so is a disabled console with junk requirements.
        let mut cfg = full();
        cfg.admin.host = "x.dev".into();
        cfg.validate().unwrap();
        cfg.admin.host = String::new();
        cfg.validate().unwrap();
        for host in ["", ".x.dev", "x.dev."] {
            assert!(!valid_host(host), "{host:?}");
        }
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.admin.admin_users = vec!["!!".into()];
        cfg.validate().unwrap();
    }

    #[test]
    fn admin_numeric_bounds() {
        type Tweak = fn(&mut AdminConfig);
        let cases: [(&str, Tweak); 17] = [
            ("anomaly_window_mins", |a| a.anomaly_window_mins = 0),
            ("anomaly_5xx_ratio", |a| a.anomaly_5xx_ratio = 0.0),
            ("anomaly_5xx_ratio", |a| a.anomaly_5xx_ratio = 1.5),
            ("anomaly_min_requests", |a| a.anomaly_min_requests = 0),
            ("anomaly_traffic_factor", |a| a.anomaly_traffic_factor = 1.0),
            ("anomaly_auth_failures", |a| a.anomaly_auth_failures = 0),
            ("anomaly_new_tunnels", |a| a.anomaly_new_tunnels = 0),
            ("session_idle_mins", |a| a.session_idle_mins = 0),
            ("session_idle_mins", |a| a.session_idle_mins = 1441),
            ("session_max_hours", |a| a.session_max_hours = 0),
            ("session_max_hours", |a| a.session_max_hours = 721),
            ("must not exceed", |a| {
                a.session_idle_mins = 61;
                a.session_max_hours = 1;
            }),
            ("login_per_min", |a| a.login_per_min = 0),
            ("login_global_per_min", |a| a.login_global_per_min = 0),
            ("sse_max_clients", |a| a.sse_max_clients = 0),
            ("sse_tick_secs", |a| a.sse_tick_secs = 0),
            ("sse_tick_secs", |a| a.sse_tick_secs = 61),
        ];
        for (what, tweak) in cases {
            let mut cfg = loopback_cfg("x.dev", "t");
            tweak(&mut cfg.admin);
            assert!(err_of(&cfg).contains(what), "{what}");
        }
        let mut cfg = loopback_cfg("x.dev", "t");
        cfg.admin.login_per_min = 1001;
        assert!(err_of(&cfg).contains("login_per_min"));
        cfg.admin.login_per_min = 10;
        cfg.admin.sse_max_clients = 10_001;
        assert!(err_of(&cfg).contains("sse_max_clients"));
    }

    #[test]
    fn registration_rules() {
        let mut cfg = full();
        cfg.registration.default_max_tunnels = 10_001;
        assert!(err_of(&cfg).contains("default_max_tunnels"));
        let mut cfg = full();
        cfg.state = None;
        cfg.admin.enabled = false;
        assert!(err_of(&cfg).contains("requires a [state]"));
        let mut cfg = full();
        cfg.github.enabled = false;
        assert!(err_of(&cfg).contains("requires [github]"));
        cfg.registration.mode = RegistrationMode::AllowList;
        cfg.validate().unwrap();
    }

    fn admin_cfg(tweak: fn(&mut AdminConfig)) -> Config {
        let mut cfg = full();
        cfg.admin.admin_users.clear();
        cfg.admin.github_client_id.clear();
        cfg.admin.github_client_secret_file = None;
        tweak(&mut cfg.admin);
        cfg
    }

    fn google(a: &mut AdminConfig) {
        a.google_client_id = "gid".into();
        a.google_client_secret_file = Some(PathBuf::from("/s/g"));
        a.admin_emails = vec!["Bob@Example.com".into()];
    }

    fn local(a: &mut AdminConfig) {
        a.local_login = true;
        a.super_admin_password_hash_file = Some(PathBuf::from("/s/h"));
    }

    #[test]
    fn each_sign_in_method_alone_validates() {
        admin_cfg(google).validate().unwrap();
        admin_cfg(local).validate().unwrap();
        full().validate().unwrap();
        let m = admin_cfg(google).admin.sign_in_methods();
        assert!(m.google && !m.github && !m.local);
        let m = admin_cfg(local).admin.sign_in_methods();
        assert!(m.local && !m.github && !m.google);
        assert!(full().admin.sign_in_methods().github);
        admin_cfg(|a| {
            google(a);
            local(a);
            a.local_users = true;
        })
        .validate()
        .unwrap();
    }

    #[test]
    fn partial_and_missing_sign_in_groups_fail() {
        type Tweak = fn(&mut AdminConfig);
        let cases: [(&str, Tweak); 9] = [
            ("at least one sign-in method", |_| {}),
            ("google_client_id", |a| {
                google(a);
                a.google_client_id.clear();
            }),
            ("google_client_secret_file", |a| {
                google(a);
                a.google_client_secret_file = None;
            }),
            ("admin_emails", |a| {
                google(a);
                a.admin_emails.clear();
            }),
            ("local@domain", |a| {
                google(a);
                a.admin_emails = vec!["no-at-sign".into()];
            }),
            ("local@domain", |a| {
                google(a);
                a.admin_emails = vec!["a b@x.com".into()];
            }),
            ("super_admin_password_hash_file", |a| {
                local(a);
                a.super_admin_password_hash_file = Some(PathBuf::new());
            }),
            ("local_users requires local_login", |a| {
                google(a);
                a.local_users = true;
            }),
            ("github_client_id", |a| a.admin_users = vec!["alice".into()]),
        ];
        for (what, tweak) in cases {
            let cfg = admin_cfg(tweak);
            assert!(err_of(&cfg).contains(what), "{what}: {}", err_of(&cfg));
        }
    }

    #[test]
    fn admin_emails_lowercased_on_load_and_unknown_key_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        let body = "domain = \"x.dev\"\ncontrol_addr = \"127.0.0.1:4321\"\ntokens_file = \"t\"\n[state]\ndir = \"/d\"\n[admin]\nenabled = true\ngoogle_client_id = \"g\"\ngoogle_client_secret_file = \"/s\"\nadmin_emails = [\"Bob@Example.COM\"]\n";
        std::fs::write(&p, body).unwrap();
        let cfg = Config::load(&p).unwrap();
        assert_eq!(cfg.admin.admin_emails, ["bob@example.com"]);
        std::fs::write(&p, format!("{body}google_secret = \"x\"\n")).unwrap();
        assert!(matches!(
            Config::load(&p).unwrap_err(),
            ConfigError::Parse(_)
        ));
    }

    #[test]
    fn load_reads_new_sections_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(&p, ALL_SECTIONS).unwrap();
        let cfg = Config::load(&p).unwrap();
        assert!(cfg.admin.enabled);
    }
}
