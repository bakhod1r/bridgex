//! Authentication of tunnel owners.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub mod github;
pub mod token_file;

pub use github::{GithubAuth, GithubOptions};
pub use token_file::{ReloadableTokenAuth, TokenFileAuth};

/// Longest token any backend will look at; longer input is rejected before hashing or I/O.
pub const MAX_TOKEN_LEN: usize = 4096;

/// Stable identifier of an authenticated user.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UserId(Arc<str>);

impl UserId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for UserId {
    fn from(s: &str) -> Self {
        Self(Arc::from(s))
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserId({})", self.0)
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid token")]
    InvalidToken,
    #[error("auth backend failure: {0}")]
    Backend(String),
    /// The identity is valid but the registration gate refuses it; the message is shown to
    /// the client.
    #[error("{0}")]
    Denied(String),
}

pub type VerifyFuture<'a> = Pin<Box<dyn Future<Output = Result<UserId, AuthError>> + Send + 'a>>;

/// Verifies a client-supplied token.
pub trait Authenticator: Send + Sync {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a>;

    /// Whether the identity just returned by [`verify`](Self::verify) is on an auto-approve
    /// list (`None` when this backend has no such notion).
    fn auto_approve_hint(&self, _user: &str) -> Option<bool> {
        None
    }
}

/// Tries each backend in order. `InvalidToken` falls through to the next backend; a backend
/// failure is remembered but later backends still get a chance.
pub struct ChainAuth {
    backends: Vec<Arc<dyn Authenticator>>,
}

impl ChainAuth {
    pub fn new(backends: Vec<Arc<dyn Authenticator>>) -> Self {
        Self { backends }
    }
}

impl Authenticator for ChainAuth {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(async move {
            let mut failure = None;
            for backend in &self.backends {
                match backend.verify(token).await {
                    Ok(user) => return Ok(user),
                    Err(AuthError::InvalidToken) => {}
                    Err(e @ AuthError::Backend(_)) => failure = Some(e),
                    Err(e @ AuthError::Denied(_)) => return Err(e),
                }
            }
            Err(failure.unwrap_or(AuthError::InvalidToken))
        })
    }

    fn auto_approve_hint(&self, user: &str) -> Option<bool> {
        self.backends.iter().find_map(|b| b.auto_approve_hint(user))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Result<&'static str, fn() -> AuthError>);

    impl Authenticator for Fixed {
        fn verify<'a>(&'a self, _token: &'a str) -> VerifyFuture<'a> {
            Box::pin(async move {
                match &self.0 {
                    Ok(u) => Ok(UserId::from(*u)),
                    Err(e) => Err(e()),
                }
            })
        }
    }

    fn chain(parts: Vec<Fixed>) -> ChainAuth {
        ChainAuth::new(
            parts
                .into_iter()
                .map(|f| Arc::new(f) as Arc<dyn Authenticator>)
                .collect(),
        )
    }

    #[test]
    fn user_id_formats_never_hide_the_value() {
        let u = UserId::from("github:alice");
        assert_eq!(u.as_str(), "github:alice");
        assert_eq!(u.to_string(), "github:alice");
        assert_eq!(format!("{u:?}"), "UserId(github:alice)");
        assert_eq!(u, UserId::from("github:alice"));
    }

    #[tokio::test]
    async fn chain_with_no_backends_rejects() {
        assert!(matches!(
            chain(vec![]).verify("t").await,
            Err(AuthError::InvalidToken)
        ));
    }

    #[tokio::test]
    async fn chain_falls_through_invalid_and_returns_first_success() {
        let c = chain(vec![
            Fixed(Err(|| AuthError::InvalidToken)),
            Fixed(Ok("second")),
            Fixed(Ok("third")),
        ]);
        assert_eq!(c.verify("t").await.unwrap().as_str(), "second");
    }

    #[tokio::test]
    async fn chain_remembers_backend_failure_but_still_tries_later_backends() {
        let c = chain(vec![
            Fixed(Err(|| AuthError::Backend("down".into()))),
            Fixed(Ok("fallback")),
        ]);
        assert_eq!(c.verify("t").await.unwrap().as_str(), "fallback");
        let c = chain(vec![
            Fixed(Err(|| AuthError::Backend("down".into()))),
            Fixed(Err(|| AuthError::InvalidToken)),
        ]);
        assert!(matches!(c.verify("t").await, Err(AuthError::Backend(m)) if m == "down"));
    }
}
