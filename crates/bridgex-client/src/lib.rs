//! bridgex tunnel client: CLI, config, control session, per-connection forwarding, reconnect.
//!
//! Tests (and embedders) can run a client in-process with [`spawn`]:
//!
//! ```no_run
//! # async fn demo(cfg: bridgex_client::ClientConfig) {
//! let shutdown = tokio_util::sync::CancellationToken::new();
//! let mut client = bridgex_client::spawn(cfg, shutdown.clone());
//! let info = client.opened().await.expect("tunnel opened");
//! println!("public host: {}", info.hostname);
//! shutdown.cancel();
//! client.wait().await.unwrap();
//! # }
//! ```
#![forbid(unsafe_code)]

pub mod cli;
pub mod config;
pub mod device_flow;
pub mod error;
mod forward;
mod reconnect;
mod session;
#[cfg(test)]
mod testutil;
mod transport;

use std::path::PathBuf;

use bridgex_proto::Protocol;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use error::{ClientError, ConfigError};
pub use transport::{BoxIo, Dialer, Io};

/// What to expose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSpec {
    pub protocol: Protocol,
    pub subdomain: Option<String>,
    pub cname: Option<String>,
    pub local_host: String,
    pub local_port: u16,
}

/// Fully resolved client settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Server control address, `host:port`.
    pub server: String,
    pub token: String,
    pub spec: TunnelSpec,
    /// Reconnect with backoff after a lost session.
    pub reconnect: bool,
    /// Speak plaintext to the server. Dev and tests only: without this the control and data
    /// connections use TLS, except to a loopback host.
    pub insecure_plaintext: bool,
    /// PEM file with extra trusted root certificates (added to the built-in web roots).
    /// Setting it also turns TLS on for loopback servers.
    pub ca_cert: Option<PathBuf>,
}

/// Tunnel details announced by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub tunnel_id: String,
    pub hostname: String,
    pub protocol: Protocol,
    pub public_port: Option<u16>,
    pub private_port: u16,
    /// The server also terminates TLS for this hostname.
    pub tls: bool,
}

impl TunnelInfo {
    /// Public address of the tunnel, e.g. `https://foo.example.com` (`http` without TLS).
    pub fn public_url(&self) -> String {
        match (self.protocol, self.public_port) {
            (Protocol::Tcp, Some(port)) => format!("tcp://{}:{port}", self.hostname),
            _ => format!(
                "{}://{}",
                if self.tls { "https" } else { "http" },
                self.hostname
            ),
        }
    }
}

/// Run the client until `shutdown` fires or a non-recoverable error occurs.
///
/// `info` mirrors the live tunnel: `Some` while a session is open, `None` otherwise.
pub async fn run(
    cfg: ClientConfig,
    shutdown: CancellationToken,
    info: watch::Sender<Option<TunnelInfo>>,
) -> Result<(), ClientError> {
    reconnect::supervise(&cfg, &shutdown, &info).await
}

/// A client running on its own task.
#[derive(Debug)]
pub struct RunningClient {
    info: watch::Receiver<Option<TunnelInfo>>,
    join: JoinHandle<Result<(), ClientError>>,
}

/// Start [`run`] on a new task.
pub fn spawn(cfg: ClientConfig, shutdown: CancellationToken) -> RunningClient {
    let (tx, rx) = watch::channel(None);
    RunningClient {
        info: rx,
        join: tokio::spawn(run(cfg, shutdown, tx)),
    }
}

impl RunningClient {
    /// Subscribe to tunnel state changes.
    pub fn info(&self) -> watch::Receiver<Option<TunnelInfo>> {
        self.info.clone()
    }

    /// Wait until a tunnel is open. `None` if the client stopped first.
    pub async fn opened(&mut self) -> Option<TunnelInfo> {
        self.info
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|i| i.clone())
    }

    /// Wait for the client task to finish.
    pub async fn wait(self) -> Result<(), ClientError> {
        match self.join.await {
            Ok(r) => r,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => Ok(()), // task cancelled by runtime shutdown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(protocol: Protocol, public_port: Option<u16>, tls: bool) -> TunnelInfo {
        TunnelInfo {
            tunnel_id: "id".into(),
            hostname: "foo.example.com".into(),
            protocol,
            public_port,
            private_port: 1,
            tls,
        }
    }

    #[test]
    fn public_url_follows_protocol_and_tls() {
        let url = |p, port, tls| info(p, port, tls).public_url();
        assert_eq!(url(Protocol::Http, None, false), "http://foo.example.com");
        assert_eq!(url(Protocol::Http, None, true), "https://foo.example.com");
        assert_eq!(
            url(Protocol::Tcp, Some(30001), false),
            "tcp://foo.example.com:30001"
        );
    }
}
