//! Web sign-in providers for the console (ADMIN_PLAN section 7): GitHub here, Google OIDC in
//! [`super::oidc`], both behind the same trait. Local login is not a redirect flow and lives in
//! [`super::local`].

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use reqwest::{header, redirect, Client};
use serde::Deserialize;

/// Cap on any provider response body.
pub(super) const MAX_BODY: usize = 64 * 1024;
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Who the provider says signed in. `provider:subject` is the identity key everywhere;
/// `display` (the login) is only used for the allow-list and the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub provider: &'static str,
    pub subject: String,
    pub display: String,
}

impl Identity {
    pub fn key(&self) -> String {
        format!("{}:{}", self.provider, self.subject)
    }
}

/// Why an exchange failed.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    /// The provider refused the code or returned no usable identity (client-visible 403).
    Rejected(&'static str),
    /// Network, timeout or malformed provider response (502).
    Backend(&'static str),
}

pub type ExchangeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Identity, LoginError>> + Send + 'a>>;

/// A sign-in method reachable at `/admin/auth/<name>/{start,callback}`.
pub trait WebLoginProvider: Send + Sync {
    fn name(&self) -> &'static str;
    /// Whether the flow carries an OIDC `nonce` (kept in the oauth cookie as a third field).
    fn uses_nonce(&self) -> bool {
        false
    }
    /// Where to send the browser; `state`, the S256 `challenge` and (OIDC) `nonce` come from
    /// the caller.
    fn authorize_url(&self, state: &str, challenge: &str, nonce: &str) -> String;
    /// Trades `code` (plus the PKCE `verifier`) for the signed-in identity. Any access token is
    /// used once inside this call and dropped. `nonce` is `""` unless [`Self::uses_nonce`].
    fn exchange<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a str,
        nonce: &'a str,
    ) -> ExchangeFuture<'a>;
}

/// A secret read from disk. Never printed.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Reads `path`: a regular file, 0600 or stricter on unix, non-empty. One trailing newline
    /// is ignored.
    pub fn load(path: &Path) -> Result<Self, String> {
        let err = |m: String| format!("{}: {m}", path.display());
        let meta = std::fs::metadata(path).map_err(|e| err(e.to_string()))?;
        if !meta.is_file() {
            return Err(err("not a regular file".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(err(format!(
                    "mode {mode:03o} is too open, require 0600 or stricter"
                )));
            }
        }
        let raw = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
        let s = raw.trim_end_matches(['\n', '\r']);
        if s.trim().is_empty() {
            return Err(err("secret file is empty".into()));
        }
        Ok(Self(s.to_owned()))
    }

    #[cfg(test)]
    pub fn for_test(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Everything the GitHub web flow needs.
#[derive(Debug, Clone)]
pub struct GithubWebOptions {
    pub client_id: String,
    pub client_secret: Secret,
    /// `admin.github_oauth_base`.
    pub oauth_base: String,
    /// `github.api_base`.
    pub api_base: String,
    /// `<scheme>://<console host>/admin/auth/github/callback`.
    pub redirect_uri: String,
}

pub struct GithubWeb {
    http: Client,
    o: GithubWebOptions,
}

impl GithubWeb {
    pub fn new(mut o: GithubWebOptions) -> Result<Self, reqwest::Error> {
        o.oauth_base = o.oauth_base.trim_end_matches('/').to_owned();
        o.api_base = o.api_base.trim_end_matches('/').to_owned();
        let http = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            // The code and token must only ever go to the configured hosts.
            .redirect(redirect::Policy::none())
            .user_agent(concat!("bridgex-server/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(reqwest::Error::without_url)?;
        Ok(Self { http, o })
    }
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct UserReply {
    id: u64,
    login: String,
}

pub(super) async fn body(mut resp: reqwest::Response) -> Result<Vec<u8>, LoginError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| LoginError::Backend("body read failed"))?
    {
        if buf.len() + chunk.len() > MAX_BODY {
            return Err(LoginError::Backend("response too large"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Percent-encodes everything outside the RFC 3986 unreserved set.
pub fn pct(s: &str) -> String {
    use std::fmt::Write;
    s.bytes().fold(String::with_capacity(s.len()), |mut o, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            o.push(char::from(b));
        } else {
            let _ = write!(o, "%{b:02X}");
        }
        o
    })
}

impl WebLoginProvider for GithubWeb {
    fn name(&self) -> &'static str {
        "github"
    }

    fn authorize_url(&self, state: &str, challenge: &str, _nonce: &str) -> String {
        format!(
            "{}/login/oauth/authorize?client_id={}&redirect_uri={}&scope=read%3Auser&state={}\
             &code_challenge={}&code_challenge_method=S256&allow_signup=false",
            self.o.oauth_base,
            pct(&self.o.client_id),
            pct(&self.o.redirect_uri),
            pct(state),
            pct(challenge),
        )
    }

    fn exchange<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a str,
        _nonce: &'a str,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            let form = format!(
                "client_id={}&client_secret={}&code={}&code_verifier={}&redirect_uri={}",
                pct(&self.o.client_id),
                pct(self.o.client_secret.expose()),
                pct(code),
                pct(verifier),
                pct(&self.o.redirect_uri),
            );
            let resp = self
                .http
                .post(format!("{}/login/oauth/access_token", self.o.oauth_base))
                .header(header::ACCEPT, "application/json")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form)
                .send()
                .await
                .map_err(|_| LoginError::Backend("token request failed"))?;
            if !resp.status().is_success() {
                return Err(LoginError::Backend("token endpoint error"));
            }
            let raw = body(resp).await?;
            let reply: TokenReply = serde_json::from_slice(&raw)
                .map_err(|_| LoginError::Backend("malformed token reply"))?;
            // GitHub answers 200 with {"error": ...} for a bad or reused code.
            let token = reply
                .access_token
                .filter(|t| !t.is_empty())
                .ok_or(LoginError::Rejected("code rejected"))?;
            let resp = self
                .http
                .get(format!("{}/user", self.o.api_base))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .send()
                .await
                .map_err(|_| LoginError::Backend("user request failed"))?;
            drop(token);
            if !resp.status().is_success() {
                return Err(LoginError::Rejected("user lookup refused"));
            }
            let raw = body(resp).await?;
            let user: UserReply = serde_json::from_slice(&raw)
                .map_err(|_| LoginError::Backend("malformed user reply"))?;
            let login = user.login.to_ascii_lowercase();
            if !crate::auth::github::valid_login(&login) {
                return Err(LoginError::Rejected("invalid login"));
            }
            Ok(Identity {
                provider: "github",
                subject: user.id.to_string(),
                display: login,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pct_encodes_reserved() {
        assert_eq!(pct("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(pct("Az09-._~"), "Az09-._~");
    }

    #[test]
    fn authorize_url_has_pkce_state_and_no_signup() {
        let g = GithubWeb::new(GithubWebOptions {
            client_id: "cid".into(),
            client_secret: Secret::for_test("shh"),
            oauth_base: "https://github.com/".into(),
            api_base: "https://api.github.com".into(),
            redirect_uri: "https://c.example/admin/auth/github/callback".into(),
        })
        .unwrap();
        let u = g.authorize_url("ST", "CH", "");
        assert!(u.starts_with("https://github.com/login/oauth/authorize?client_id=cid&"));
        for part in [
            "redirect_uri=https%3A%2F%2Fc.example%2Fadmin%2Fauth%2Fgithub%2Fcallback",
            "scope=read%3Auser",
            "state=ST",
            "code_challenge=CH",
            "code_challenge_method=S256",
            "allow_signup=false",
        ] {
            assert!(u.contains(part), "{part} in {u}");
        }
        assert!(!u.contains("shh"));
        assert_eq!(
            format!("{:?}", Secret::for_test("shh")),
            "Secret(<redacted>)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_permissions_are_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s");
        std::fs::write(&p, "value\n").unwrap();
        for (mode, ok) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o604, false),
            (0o644, false),
        ] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let r = Secret::load(&p);
            assert_eq!(r.is_ok(), ok, "{mode:o}");
            if ok {
                assert_eq!(r.unwrap().expose(), "value");
            }
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&p, "\n").unwrap();
        assert!(Secret::load(&p).is_err());
        assert!(Secret::load(&dir.path().join("missing")).is_err());
    }
}
