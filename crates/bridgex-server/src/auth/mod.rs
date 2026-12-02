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
}

pub type VerifyFuture<'a> = Pin<Box<dyn Future<Output = Result<UserId, AuthError>> + Send + 'a>>;

/// Verifies a client-supplied token.
pub trait Authenticator: Send + Sync {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a>;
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
                }
            }
            Err(failure.unwrap_or(AuthError::InvalidToken))
        })
    }
}
