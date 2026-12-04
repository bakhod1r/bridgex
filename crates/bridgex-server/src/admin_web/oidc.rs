//! Google OpenID Connect sign-in (ADMIN_PLAN 7c): authorization code + PKCE (S256) + `state` +
//! `nonce`. The ID token is verified in full before any claim is trusted: RS256 signature
//! against Google's JWKS (cached, refetched on an unknown `kid` at most every 30 s), `iss`,
//! `aud`, `exp`/`iat`, `nonce` and `email_verified`. Endpoints come from the discovery
//! document of `admin.google_oauth_base`, whose `issuer` must equal that base.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::{header, redirect, Client};
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::Deserialize;
use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

use super::provider::{
    body, pct, ExchangeFuture, Identity, LoginError, Secret, WebLoginProvider, REQUEST_TIMEOUT,
};

const CACHE_TTL: Duration = Duration::from_secs(3600);
const MIN_REFETCH: Duration = Duration::from_secs(30);
const MAX_TOKEN: usize = 16 * 1024;
const SKEW_SECS: i64 = 60;
const GOOGLE_ISSUER: &str = "https://accounts.google.com";

#[derive(Debug, Clone)]
pub struct GoogleWebOptions {
    pub client_id: String,
    pub client_secret: Secret,
    /// `admin.google_oauth_base`.
    pub oauth_base: String,
    /// `<scheme>://<console host>/admin/auth/google/callback`.
    pub redirect_uri: String,
}

#[derive(Clone, Deserialize)]
struct Discovery {
    issuer: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Clone, Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
}

#[derive(Default)]
struct Cache {
    disc: Option<(Instant, Discovery)>,
    jwks: Option<(Instant, Vec<Jwk>)>,
    last_jwks_fetch: Option<Instant>,
}

pub struct GoogleWeb {
    http: Client,
    o: GoogleWebOptions,
    cache: Mutex<Cache>,
}

impl GoogleWeb {
    pub fn new(mut o: GoogleWebOptions) -> Result<Self, reqwest::Error> {
        o.oauth_base = o.oauth_base.trim_end_matches('/').to_owned();
        let http = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .redirect(redirect::Policy::none())
            .user_agent(concat!("bridgex-server/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(reqwest::Error::without_url)?;
        Ok(Self {
            http,
            o,
            cache: Mutex::new(Cache::default()),
        })
    }

    /// Scheme of discovered endpoints must match the configured base: https, or http only when
    /// the (loopback-only, validated) base itself is http.
    fn endpoint_ok(&self, url: &str) -> bool {
        url.starts_with("https://")
            || (self.o.oauth_base.starts_with("http://") && url.starts_with("http://"))
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T, LoginError> {
        let resp = self
            .http
            .get(url)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| LoginError::Backend("oidc fetch failed"))?;
        if !resp.status().is_success() {
            return Err(LoginError::Backend("oidc fetch status"));
        }
        let raw = body(resp).await?;
        serde_json::from_slice(&raw).map_err(|_| LoginError::Backend("oidc fetch malformed"))
    }

    async fn discovery(&self, c: &mut Cache) -> Result<Discovery, LoginError> {
        if let Some((t, d)) = &c.disc {
            if t.elapsed() < CACHE_TTL {
                return Ok(d.clone());
            }
        }
        let d: Discovery = self
            .get_json(&format!(
                "{}/.well-known/openid-configuration",
                self.o.oauth_base
            ))
            .await?;
        if d.issuer.trim_end_matches('/') != self.o.oauth_base
            || !self.endpoint_ok(&d.token_endpoint)
            || !self.endpoint_ok(&d.jwks_uri)
        {
            return Err(LoginError::Backend("oidc discovery mismatch"));
        }
        c.disc = Some((Instant::now(), d.clone()));
        Ok(d)
    }

    async fn key_for(&self, kid: &str) -> Result<Jwk, LoginError> {
        let mut c = self.cache.lock().await;
        let d = self.discovery(&mut c).await?;
        let find = |c: &Cache| {
            c.jwks.as_ref().and_then(|(t, ks)| {
                (t.elapsed() < CACHE_TTL)
                    .then(|| ks.iter().find(|k| k.kid.as_deref() == Some(kid)).cloned())
                    .flatten()
            })
        };
        if let Some(k) = find(&c) {
            return Ok(k);
        }
        let expired = c
            .jwks
            .as_ref()
            .map_or(true, |(t, _)| t.elapsed() >= CACHE_TTL);
        let throttled = c.last_jwks_fetch.is_some_and(|t| t.elapsed() < MIN_REFETCH);
        if throttled && !expired {
            return Err(LoginError::Rejected("unknown signing key"));
        }
        #[derive(Deserialize)]
        struct Set {
            keys: Vec<Jwk>,
        }
        c.last_jwks_fetch = Some(Instant::now());
        let set: Set = self.get_json(&d.jwks_uri).await?;
        c.jwks = Some((Instant::now(), set.keys));
        find(&c).ok_or(LoginError::Rejected("unknown signing key"))
    }
}

impl WebLoginProvider for GoogleWeb {
    fn name(&self) -> &'static str {
        "google"
    }

    fn uses_nonce(&self) -> bool {
        true
    }

    fn authorize_url(&self, state: &str, challenge: &str, nonce: &str) -> String {
        format!(
            "{}/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code\
             &scope=openid%20email&state={}&nonce={}&code_challenge={}\
             &code_challenge_method=S256&prompt=select_account",
            self.o.oauth_base,
            pct(&self.o.client_id),
            pct(&self.o.redirect_uri),
            pct(state),
            pct(nonce),
            pct(challenge),
        )
    }

    fn exchange<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a str,
        nonce: &'a str,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            if nonce.is_empty() {
                return Err(LoginError::Rejected("missing nonce"));
            }
            let d = {
                let mut c = self.cache.lock().await;
                self.discovery(&mut c).await?
            };
            let form = format!(
                "grant_type=authorization_code&client_id={}&client_secret={}&code={}\
                 &code_verifier={}&redirect_uri={}",
                pct(&self.o.client_id),
                pct(self.o.client_secret.expose()),
                pct(code),
                pct(verifier),
                pct(&self.o.redirect_uri),
            );
            let resp = self
                .http
                .post(&d.token_endpoint)
                .header(header::ACCEPT, "application/json")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form)
                .send()
                .await
                .map_err(|_| LoginError::Backend("token request failed"))?;
            let st = resp.status();
            if st.is_client_error() {
                return Err(LoginError::Rejected("code rejected"));
            }
            if !st.is_success() {
                return Err(LoginError::Backend("token endpoint error"));
            }
            #[derive(Deserialize)]
            struct Reply {
                id_token: Option<String>,
            }
            let raw = body(resp).await?;
            let reply: Reply = serde_json::from_slice(&raw)
                .map_err(|_| LoginError::Backend("malformed token reply"))?;
            let token = reply
                .id_token
                .filter(|t| !t.is_empty())
                .ok_or(LoginError::Rejected("no id_token"))?;
            if token.len() > MAX_TOKEN {
                return Err(LoginError::Rejected("id_token too large"));
            }
            let (signing_input, sig, hdr) = split_jwt(&token)?;
            if hdr.alg.as_deref() != Some("RS256") {
                return Err(LoginError::Rejected("unsupported alg"));
            }
            let kid = hdr.kid.ok_or(LoginError::Rejected("no kid"))?;
            let jwk = self.key_for(&kid).await?;
            verify_signature(&jwk, signing_input.as_bytes(), &sig)?;
            let claims = claims_of(&token)?;
            let single = [d.issuer.as_str()];
            let expect = Expect {
                issuers: if d.issuer == GOOGLE_ISSUER {
                    &[GOOGLE_ISSUER, "accounts.google.com"]
                } else {
                    &single
                },
                client_id: &self.o.client_id,
                nonce,
                now: unix_now(),
            };
            check_claims(&claims, &expect)
        })
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: Option<String>,
    kid: Option<String>,
}

/// Unpadded base64url decode; `None` on any invalid character, length or padding.
pub(crate) fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

fn split_jwt(token: &str) -> Result<(String, Vec<u8>, JwtHeader), LoginError> {
    let bad = LoginError::Rejected("malformed id_token");
    let mut it = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(bad);
    };
    let header: JwtHeader = b64url_decode(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(LoginError::Rejected("malformed id_token"))?;
    let sig = b64url_decode(s).ok_or(LoginError::Rejected("malformed id_token"))?;
    Ok((format!("{h}.{p}"), sig, header))
}

fn claims_of(token: &str) -> Result<Value, LoginError> {
    token
        .split('.')
        .nth(1)
        .and_then(b64url_decode)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(LoginError::Rejected("malformed id_token"))
}

fn verify_signature(jwk: &Jwk, input: &[u8], sig: &[u8]) -> Result<(), LoginError> {
    if jwk.kty != "RSA"
        || jwk.alg.as_deref().is_some_and(|a| a != "RS256")
        || jwk.use_.as_deref().is_some_and(|u| u != "sig")
    {
        return Err(LoginError::Rejected("unusable signing key"));
    }
    let n = jwk.n.as_deref().and_then(b64url_decode);
    let e = jwk.e.as_deref().and_then(b64url_decode);
    let (Some(n), Some(e)) = (n, e) else {
        return Err(LoginError::Backend("malformed jwk"));
    };
    RsaPublicKeyComponents {
        n: &n[..],
        e: &e[..],
    }
    .verify(&RSA_PKCS1_2048_8192_SHA256, input, sig)
    .map_err(|_| LoginError::Rejected("bad signature"))
}

pub(crate) struct Expect<'a> {
    pub issuers: &'a [&'a str],
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: i64,
}

/// Claim checks on an already signature-verified payload.
pub(crate) fn check_claims(c: &Value, x: &Expect<'_>) -> Result<Identity, LoginError> {
    let rej = LoginError::Rejected;
    if !c
        .get("iss")
        .and_then(Value::as_str)
        .is_some_and(|i| x.issuers.contains(&i))
    {
        return Err(rej("bad issuer"));
    }
    let aud_ok = match c.get("aud") {
        Some(Value::String(a)) => a == x.client_id,
        Some(Value::Array(v)) => v.iter().any(|a| a.as_str() == Some(x.client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err(rej("bad audience"));
    }
    let (Some(exp), Some(iat)) = (
        c.get("exp").and_then(Value::as_i64),
        c.get("iat").and_then(Value::as_i64),
    ) else {
        return Err(rej("missing exp/iat"));
    };
    if exp.saturating_add(SKEW_SECS) <= x.now {
        return Err(rej("token expired"));
    }
    if iat > x.now.saturating_add(SKEW_SECS) || iat >= exp {
        return Err(rej("bad iat"));
    }
    let nonce_ok = c
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|n| bool::from(n.as_bytes().ct_eq(x.nonce.as_bytes())));
    if !nonce_ok {
        return Err(rej("bad nonce"));
    }
    let verified = match c.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    };
    if !verified {
        return Err(rej("email not verified"));
    }
    let email = c
        .get("email")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|e| e.len() <= 254 && e.contains('@') && !e.chars().any(char::is_whitespace))
        .ok_or(rej("no email"))?;
    let sub = c
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 255 && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(rej("bad subject"))?;
    Ok(Identity {
        provider: "google",
        subject: sub.to_owned(),
        display: email,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn good() -> Value {
        json!({"iss":"https://accounts.google.com","aud":"cid","exp":2000,"iat":1000,
               "nonce":"N","email_verified":true,"email":"Bob@Example.com","sub":"123"})
    }

    fn x(now: i64) -> Expect<'static> {
        Expect {
            issuers: &[GOOGLE_ISSUER, "accounts.google.com"],
            client_id: "cid",
            nonce: "N",
            now,
        }
    }

    #[test]
    fn accepts_a_good_token_and_lowercases_email() {
        let i = check_claims(&good(), &x(1500)).unwrap();
        assert_eq!(i.key(), "google:123");
        assert_eq!(i.display, "bob@example.com");
        let mut c = good();
        c["aud"] = json!(["other", "cid"]);
        c["iss"] = json!("accounts.google.com");
        c["email_verified"] = json!("true");
        assert!(check_claims(&c, &x(1500)).is_ok());
    }

    #[test]
    fn rejects_each_bad_claim() {
        let cases: [(&str, Value); 9] = [
            ("iss", json!("https://evil.example")),
            ("aud", json!("other")),
            ("aud", json!(["a", "b"])),
            ("exp", json!(1000)),
            ("iat", json!(5000)),
            ("nonce", json!("X")),
            ("email_verified", json!(false)),
            ("email", json!("no-at")),
            ("sub", json!("")),
        ];
        for (k, v) in cases {
            let mut c = good();
            c[k] = v.clone();
            assert!(check_claims(&c, &x(1500)).is_err(), "{k}={v}");
        }
        let mut c = good();
        c.as_object_mut().unwrap().remove("nonce");
        assert!(check_claims(&c, &x(1500)).is_err());
        // Expired beyond skew; inside skew still passes.
        assert!(check_claims(&good(), &x(2059)).is_ok());
        assert!(check_claims(&good(), &x(2060)).is_err());
    }

    #[test]
    fn b64url_decode_roundtrips_and_rejects() {
        assert_eq!(b64url_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(b64url_decode("Zm8").unwrap(), b"fo");
        assert_eq!(b64url_decode("Zg").unwrap(), b"f");
        assert_eq!(b64url_decode("-__-").unwrap(), [0xfb, 0xff, 0xfe]);
        assert_eq!(b64url_decode("").unwrap(), b"");
        assert!(b64url_decode("Zm9v=").is_none());
        assert!(b64url_decode("Z").is_none());
        assert!(b64url_decode("a+b/").is_none());
    }
}
