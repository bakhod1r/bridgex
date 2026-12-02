//! Typed client errors and their retry classification.

use std::io;

use bridgex_proto::{ErrorCode, ProtoError};

/// Anything that can end a tunnel session or the client as a whole.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot connect to {addr}: {source}")]
    Connect { addr: String, source: io::Error },
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    #[error("server rejected the tunnel ({code:?}): {message}")]
    Rejected { code: ErrorCode, message: String },
    #[error("server speaks protocol {server}, this client speaks {client}")]
    VersionMismatch { server: u16, client: u16 },
    #[error("unexpected message from server during {0}")]
    Unexpected(&'static str),
    #[error("no traffic from server within {0:?}")]
    HeartbeatTimeout(std::time::Duration),
    #[error("server closed the control connection")]
    ServerClosed,
    #[error("cannot read CA certificate {path}: {source}")]
    CaCert { path: String, source: io::Error },
    #[error("no certificates found in {0}")]
    NoCaCerts(String),
    #[error("{0:?} is not a valid TLS server name")]
    InvalidServerName(String),
    #[error("invalid TLS configuration: {0}")]
    Tls(#[from] rustls::Error),
}

impl ClientError {
    /// Errors that retrying cannot fix. The process exits with code 2.
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::VersionMismatch { .. }
                | Self::CaCert { .. }
                | Self::NoCaCerts(_)
                | Self::InvalidServerName(_)
                | Self::Tls(_)
                | Self::Rejected {
                    code: ErrorCode::Unauthorized
                        | ErrorCode::SubdomainInvalid
                        | ErrorCode::VersionMismatch,
                    ..
                }
        )
    }
}

/// Problems with CLI input or the config file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("no auth token: run `bridgex auth <TOKEN>`, pass --token or set BRIDGEX_TOKEN")]
    MissingToken,
    #[error("cannot determine the config directory; pass --config")]
    NoConfigDir,
    #[error("cannot read {path}: {source}")]
    Read { path: String, source: io::Error },
    #[error("cannot write {path}: {source}")]
    Write { path: String, source: io::Error },
    #[error("invalid config file {path}: {source}")]
    Parse {
        path: String,
        source: toml::de::Error,
    },
    #[error("cannot serialise config: {0}")]
    Serialize(#[from] toml::ser::Error),
}
