//! bridgex tunnel server: control channel, HTTP routing, pairing, limits, shutdown.
#![forbid(unsafe_code)]

mod admin;
pub mod auth;
pub mod cidr;
pub mod config;
mod control;
mod data;
pub mod metrics;
pub mod pending;
pub mod public_http;
mod public_tcp;
pub mod ratelimit;
pub mod registry;
mod splice;
pub mod store;
pub mod tls;
pub mod tunnel;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use metrics::Metrics;
use ratelimit::RateLimiter;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub use auth::{
    Authenticator, ChainAuth, GithubAuth, GithubOptions, ReloadableTokenAuth, TokenFileAuth,
};
pub use config::Config;
use registry::{PortAllocator, Registry, RegistryParams};

/// Fatal errors while starting the server.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    #[error(transparent)]
    Tokens(#[from] auth::token_file::TokenFileError),
    #[error(transparent)]
    Github(#[from] auth::github::GithubError),
    #[error("cannot install SIGHUP handler: {0}")]
    Signal(io::Error),
    #[error(transparent)]
    Tls(#[from] tls::TlsError),
    #[error("cannot bind {what} on {addr}: {source}")]
    Bind {
        what: &'static str,
        addr: SocketAddr,
        source: io::Error,
    },
}

/// State shared by every task.
pub(crate) struct Shared {
    pub cfg: Config,
    pub registry: Arc<Registry>,
    pub auth: Arc<dyn Authenticator>,
    pub shutdown: CancellationToken,
    pub tracker: TaskTracker,
    pub server_name: String,
    /// Bound HTTPS port, when TLS is enabled.
    pub https_port: Option<u16>,
    /// TLS for control and data connections; `None` means plaintext (dev and tests).
    pub internal_tls: Option<TlsAcceptor>,
    pub metrics: Arc<Metrics>,
    pub control_limiter: RateLimiter,
    /// Swaps the TLS certificate in place; `None` without `tls_cert`.
    pub tls_reloader: Option<tls::CertReloader>,
    /// Console event queue; `None` without `[state]` (wired in A2).
    #[allow(dead_code)]
    pub events: Option<store::writer::EventSink>,
}

/// A started server with its bound addresses.
pub struct RunningServer {
    pub control_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub https_addr: Option<SocketAddr>,
    pub admin_addr: Option<SocketAddr>,
    sh: Arc<Shared>,
    /// Admin endpoint tasks; stopped only after the drain so `/healthz` reports 503 meanwhile.
    admin_stop: CancellationToken,
    admin_tasks: TaskTracker,
}

async fn bind(what: &'static str, addr: SocketAddr) -> Result<TcpListener, ServerError> {
    TcpListener::bind(addr)
        .await
        .map_err(|source| ServerError::Bind { what, addr, source })
}

fn local_addr(
    what: &'static str,
    listener: &TcpListener,
    addr: SocketAddr,
) -> Result<SocketAddr, ServerError> {
    listener
        .local_addr()
        .map_err(|source| ServerError::Bind { what, addr, source })
}

/// Bind listeners and start serving until `shutdown` is cancelled.
pub async fn start(
    cfg: Config,
    auth: Arc<dyn Authenticator>,
    shutdown: CancellationToken,
) -> Result<RunningServer, ServerError> {
    cfg.validate()?;
    // Load certificates before binding anything so a bad cert leaves no half-started server.
    let acceptors = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert), Some(key)) => Some(tls::load_acceptors(cert, key).await?),
        _ => None,
    };
    let tls_reloader = acceptors.as_ref().map(|a| a.reloader.clone());
    let internal_tls = acceptors
        .as_ref()
        .filter(|_| cfg.control_tls_enabled())
        .map(|a| a.internal.clone());
    if internal_tls.is_none() && !cfg.control_addr.ip().is_loopback() {
        tracing::warn!(
            addr = %cfg.control_addr,
            "control TLS is off: tokens and tunneled traffic cross the network in plaintext"
        );
    }
    let control = bind("control", cfg.control_addr).await?;
    let http = bind("http", cfg.http_addr).await?;
    let https = match cfg.https_addr {
        Some(addr) => Some(bind("https", addr).await?),
        None => None,
    };
    let admin = match cfg.admin_addr {
        Some(addr) => Some(bind("admin", addr).await?),
        None => None,
    };
    let control_addr = local_addr("control", &control, cfg.control_addr)?;
    let http_addr = local_addr("http", &http, cfg.http_addr)?;
    let https_addr = match (&https, cfg.https_addr) {
        (Some(l), Some(addr)) => Some(local_addr("https", l, addr)?),
        _ => None,
    };

    let admin_addr = match (&admin, cfg.admin_addr) {
        (Some(l), Some(addr)) => Some(local_addr("admin", l, addr)?),
        _ => None,
    };

    let [lo, hi] = cfg.private_port_range;
    let [pub_lo, pub_hi] = cfg.public_tcp_port_range;
    let registry = Registry::new(RegistryParams {
        domain: &cfg.domain,
        private_bind_ip: cfg.private_bind_ip,
        private_ports: PortAllocator::new(lo, hi),
        public_bind_ip: cfg.public_bind_ip,
        public_ports: PortAllocator::new(pub_lo, pub_hi),
        tunnels_per_user: cfg.limits.tunnels_per_user,
        conns_per_tunnel: cfg.limits.conns_per_tunnel,
        unpaired_per_tunnel: cfg.limits.unpaired_cap(),
    });
    let control_per_min = cfg.limits.control_conns_per_min;
    let sh = Arc::new(Shared {
        cfg,
        registry,
        auth,
        shutdown,
        tracker: TaskTracker::new(),
        server_name: format!("bridgex-server/{}", env!("CARGO_PKG_VERSION")),
        https_port: https_addr.map(|a| a.port()),
        internal_tls,
        metrics: Arc::new(Metrics::new()),
        control_limiter: RateLimiter::new(control_per_min),
        tls_reloader,
        events: None,
    });
    if let (Some(reloader), secs @ 1..) = (&sh.tls_reloader, sh.cfg.tls_reload_secs) {
        let (reloader, stop) = (reloader.clone(), sh.shutdown.clone());
        sh.tracker
            .spawn(reloader.watch(Duration::from_secs(secs), stop));
    }
    let admin_stop = CancellationToken::new();
    let admin_tasks = TaskTracker::new();
    if let Some(listener) = admin {
        admin_tasks.spawn(admin::serve(
            listener,
            Arc::clone(&sh.metrics),
            sh.shutdown.clone(),
            admin_stop.clone(),
            admin_tasks.clone(),
        ));
    }
    sh.tracker.spawn(sweep_limiter(Arc::clone(&sh)));
    sh.tracker.spawn(control_accept(control, Arc::clone(&sh)));
    sh.tracker
        .spawn(public_http::accept_loop(http, Arc::clone(&sh), None));
    if let (Some(listener), Some(acceptors)) = (https, acceptors) {
        sh.tracker.spawn(public_http::accept_loop(
            listener,
            Arc::clone(&sh),
            Some(acceptors.public),
        ));
    }
    tracing::info!(%control_addr, %http_addr, ?https_addr, ?admin_addr, domain = %sh.cfg.domain, "bridgex-server started");
    Ok(RunningServer {
        control_addr,
        http_addr,
        https_addr,
        admin_addr,
        sh,
        admin_stop,
        admin_tasks,
    })
}

async fn control_accept(listener: TcpListener, sh: Arc<Shared>) {
    loop {
        tokio::select! {
            () = sh.shutdown.cancelled() => return,
            res = listener.accept() => match res {
                Ok((sock, peer)) => {
                    if sh.control_limiter.check(peer.ip()) {
                        sh.metrics.control_conn();
                        let sh2 = Arc::clone(&sh);
                        sh.tracker.spawn(control::serve(sock, peer, sh2));
                    } else if sh.internal_tls.is_none() {
                        tracing::debug!(%peer, "control connection rate limited");
                        sh.tracker.spawn(control::refuse_rate_limited(sock));
                    } else {
                        // Not worth a TLS handshake: just hang up.
                        tracing::debug!(%peer, "control connection rate limited (dropped)");
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "control accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

/// Periodically forget fully refilled rate-limit buckets.
async fn sweep_limiter(sh: Arc<Shared>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            () = sh.shutdown.cancelled() => return,
            _ = tick.tick() => sh.control_limiter.sweep(),
        }
    }
}

impl RunningServer {
    /// Re-read `tls_cert` / `tls_key` and serve the new certificate to every new TLS
    /// connection (control, data and HTTPS). Established connections are untouched. On failure
    /// the previous certificate stays active. A no-op without TLS configured.
    pub async fn reload_tls(&self) -> Result<(), tls::TlsError> {
        let Some(reloader) = &self.sh.tls_reloader else {
            return Ok(());
        };
        match reloader.reload().await {
            Ok(()) => {
                tracing::info!("tls certificate reloaded");
                Ok(())
            }
            Err(e) => {
                tracing::error!(error = %e, "tls certificate reload failed; keeping previous certificate");
                Err(e)
            }
        }
    }

    /// Reload the certificate on every `SIGHUP` until shutdown. The handler is registered
    /// before this returns, so a signal sent right afterwards is not lost.
    pub fn spawn_sighup_tls_reload(self: &Arc<Self>) -> io::Result<()> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            if self.sh.tls_reloader.is_none() {
                return Ok(());
            }
            let mut hup = signal(SignalKind::hangup())?;
            let this = Arc::clone(self);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = this.sh.shutdown.cancelled() => return,
                        got = hup.recv() => {
                            if got.is_none() {
                                return;
                            }
                            // Failure is already logged by `reload_tls`.
                            let _ = this.reload_tls().await;
                        }
                    }
                }
            });
        }
        #[cfg(not(unix))]
        let _ = self;
        Ok(())
    }

    /// Current Prometheus text exposition (same bytes `/metrics` serves).
    pub fn render_metrics(&self) -> Vec<u8> {
        self.sh.metrics.render()
    }

    pub fn active_tunnels(&self) -> usize {
        self.sh.registry.active_tunnels()
    }

    /// Free private ports (`None` when the OS assigns ephemeral ports).
    pub fn free_private_ports(&self) -> Option<usize> {
        self.sh.registry.free_ports()
    }

    /// Free public TCP ports (`None` when the OS assigns ephemeral ports).
    pub fn free_public_ports(&self) -> Option<usize> {
        self.sh.registry.free_public_ports()
    }

    /// Wait for shutdown, then drain tasks for at most the grace period.
    ///
    /// Takes `&self` so callers can keep probing the server from another handle meanwhile.
    pub async fn wait(&self) {
        self.sh.shutdown.cancelled().await;
        self.sh.tracker.close();
        let grace = self.sh.cfg.limits.shutdown_grace() + Duration::from_secs(5);
        if timeout(grace, self.sh.tracker.wait()).await.is_err() {
            tracing::warn!("shutdown grace expired with tasks still running");
        }
        // Keep `/healthz` (503) observable through the drain, then stop the admin endpoint.
        self.admin_stop.cancel();
        self.admin_tasks.close();
        let _ = timeout(Duration::from_secs(2), self.admin_tasks.wait()).await;
        tracing::info!("bridgex-server stopped");
    }
}

/// Build the authenticator chain (token file, then GitHub when enabled), wire `SIGHUP` reload,
/// and run until `shutdown` is cancelled and drained.
pub async fn run(cfg: Config, shutdown: CancellationToken) -> Result<(), ServerError> {
    let tokens = ReloadableTokenAuth::load(&cfg.tokens_file)?;
    tokens
        .spawn_sighup_reload(shutdown.clone())
        .map_err(ServerError::Signal)?;
    let mut backends: Vec<Arc<dyn Authenticator>> = vec![tokens];
    if cfg.github.enabled {
        backends.push(Arc::new(GithubAuth::from_config(&cfg.github)?));
        tracing::info!("github authentication enabled");
    }
    let auth = Arc::new(ChainAuth::new(backends));
    let server = Arc::new(start(cfg, auth, shutdown).await?);
    server
        .spawn_sighup_tls_reload()
        .map_err(ServerError::Signal)?;
    server.wait().await;
    Ok(())
}
