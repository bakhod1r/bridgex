//! GitHub OAuth device flow (RFC 8628). Uses a public client id, so no secret is involved.
//!
//! The resulting access token is what the server verifies; it is never logged here.

use std::fmt;
use std::time::Duration;

use reqwest::{header, redirect, Client};
use serde::Deserialize;
use tokio::time::{sleep, Instant};

/// Wire prefix telling the server to verify the token with GitHub.
pub const TOKEN_PREFIX: &str = "github:";
const DEFAULT_BASE: &str = "https://github.com";
const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DeviceFlowError {
    #[error("cannot build HTTP client: {0}")]
    Client(reqwest::Error),
    #[error("request to GitHub failed: {0}")]
    Http(reqwest::Error),
    #[error("GitHub returned HTTP {0}")]
    Status(u16),
    #[error("GitHub returned an unexpected response")]
    Malformed,
    #[error("GitHub rejected the login request: {0}")]
    Rejected(String),
    #[error("authorization was denied")]
    Denied,
    #[error("the device code expired before authorization completed")]
    Expired,
}

/// Device flow settings. `base_url`/intervals are overridable for tests.
#[derive(Debug, Clone)]
pub struct DeviceFlowConfig {
    pub client_id: String,
    /// Space separated OAuth scopes (empty = public profile only). Use `read:org` when the
    /// server allow-lists orgs.
    pub scope: String,
    pub base_url: String,
    pub request_timeout: Duration,
    /// Lower bound on the poll interval, regardless of what GitHub suggests.
    pub min_interval: Duration,
    /// Extra wait added on a `slow_down` answer.
    pub slow_down_step: Duration,
}

impl DeviceFlowConfig {
    pub fn new(client_id: impl Into<String>, scope: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            scope: scope.into(),
            base_url: DEFAULT_BASE.to_owned(),
            request_timeout: Duration::from_secs(15),
            min_interval: Duration::from_secs(1),
            slow_down_step: Duration::from_secs(5),
        }
    }
}

/// What the user has to do to approve the login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub verification_uri: String,
    pub user_code: String,
}

#[derive(Deserialize)]
struct CodeResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct PollResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
}

/// Run the flow: request a code, show it via `on_prompt`, poll until approved.
/// Returns the server-ready token (`github:<access_token>`).
pub async fn login(
    cfg: &DeviceFlowConfig,
    on_prompt: impl FnOnce(&Prompt),
) -> Result<SecretToken, DeviceFlowError> {
    let http = Client::builder()
        .timeout(cfg.request_timeout)
        .connect_timeout(cfg.request_timeout.min(Duration::from_secs(5)))
        .redirect(redirect::Policy::none())
        .user_agent(concat!("bridgex-client/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| DeviceFlowError::Client(e.without_url()))?;
    let base = cfg.base_url.trim_end_matches('/');

    let code: CodeResponse = post_form(
        &http,
        &format!("{base}/login/device/code"),
        &[("client_id", &cfg.client_id), ("scope", &cfg.scope)],
    )
    .await?;
    on_prompt(&Prompt {
        verification_uri: code.verification_uri.clone(),
        user_code: code.user_code.clone(),
    });

    let deadline = Instant::now() + Duration::from_secs(code.expires_in);
    let mut interval = Duration::from_secs(code.interval.unwrap_or(5)).max(cfg.min_interval);
    loop {
        sleep(interval).await;
        if Instant::now() >= deadline {
            return Err(DeviceFlowError::Expired);
        }
        let poll: PollResponse = post_form(
            &http,
            &format!("{base}/login/oauth/access_token"),
            &[
                ("client_id", cfg.client_id.as_str()),
                ("device_code", code.device_code.as_str()),
                ("grant_type", GRANT_TYPE),
            ],
        )
        .await?;
        if let Some(tok) = poll.access_token.filter(|t| !t.is_empty()) {
            return Ok(SecretToken(format!("{TOKEN_PREFIX}{tok}")));
        }
        match poll.error.as_deref() {
            Some("authorization_pending") => {}
            Some("slow_down") => {
                interval = poll
                    .interval
                    .map_or(interval + cfg.slow_down_step, Duration::from_secs)
                    .max(interval + Duration::from_millis(1));
            }
            Some("expired_token") => return Err(DeviceFlowError::Expired),
            Some("access_denied") => return Err(DeviceFlowError::Denied),
            Some(other) => return Err(DeviceFlowError::Rejected(truncate(other))),
            None => return Err(DeviceFlowError::Malformed),
        }
    }
}

fn truncate(s: &str) -> String {
    s.chars().take(64).collect()
}

async fn post_form<T: serde::de::DeserializeOwned>(
    http: &Client,
    url: &str,
    form: &[(&str, &str)],
) -> Result<T, DeviceFlowError> {
    let mut resp = http
        .post(url)
        .header(header::ACCEPT, "application/json")
        .form(form)
        .send()
        .await
        .map_err(|e| DeviceFlowError::Http(e.without_url()))?;
    let status = resp.status();
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| DeviceFlowError::Http(e.without_url()))?
    {
        if buf.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(DeviceFlowError::Malformed);
        }
        buf.extend_from_slice(&chunk);
    }
    // GitHub reports pending/denied as 200 with an `error` field, but be lenient: parse first
    // and only fall back to the status when the body is not the JSON we expect.
    match serde_json::from_slice(&buf) {
        Ok(v) => Ok(v),
        Err(_) if !status.is_success() => Err(DeviceFlowError::Status(status.as_u16())),
        Err(_) => Err(DeviceFlowError::Malformed),
    }
}

/// An access token that cannot be printed by accident.
pub struct SecretToken(String);

impl SecretToken {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken(<redacted>)")
    }
}
