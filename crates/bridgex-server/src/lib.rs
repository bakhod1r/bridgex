//! bridgex tunnel server: control channel, HTTP routing, pairing, limits, shutdown.
#![forbid(unsafe_code)]

mod abuse;
mod admin;
mod admin_web;
pub mod auth;
pub mod cidr;
pub mod config;
mod console;
mod control;
mod data;
pub mod gate;
pub mod metrics;
pub mod pending;
pub mod public_http;
mod public_tcp;
pub mod ratelimit;
pub mod registry;
mod reqlog;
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

pub use admin_web::local::{hash_password, verify_phc, MAX_PASSWORD_BYTES};
pub use admin_web::perm::Role;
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
    #[error(transparent)]
    Store(#[from] store::StoreError),
    #[error("admin console: {0}")]
    Admin(String),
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
    /// Global cap on public connections (`limits.max_public_conns`); `None` = unlimited.
    pub public_limit: Option<Arc<tokio::sync::Semaphore>>,
    /// Swaps the TLS certificate in place; `None` without `tls_cert`.
    pub tls_reloader: Option<tls::CertReloader>,
    /// Console event queue; `None` without `[state]`.
    pub events: Option<store::writer::EventSink>,
    /// Console sign-in and sessions; `None` unless `admin.enabled`.
    pub admin_auth: Option<Arc<admin_web::auth::AdminAuth>>,
    /// Registration gate, quotas, IP blocks and admin mutations; `None` without `[state]`.
    pub access: Option<Arc<gate::Access>>,
    /// Live-stream fan-out and process start time.
    pub console: console::Console,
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
    /// Database and its writer thread; taken (and closed) by `wait()`.
    state: std::sync::Mutex<Option<StateRuntime>>,
}

/// Open database plus the thread writing to it.
struct StateRuntime {
    store: store::Store,
    writer: store::writer::WriterHandle,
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
    start_with_clock(cfg, auth, shutdown, store::writer::system_clock()).await
}

/// [`start`] with an injected millisecond clock for console sessions and audit timestamps
/// (tests drive session expiry with it).
#[doc(hidden)]
pub async fn start_with_clock(
    cfg: Config,
    auth: Arc<dyn Authenticator>,
    shutdown: CancellationToken,
    console_clock: store::writer::Clock,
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
        // `validate` already required an explicit `control_tls = false` for this.
        tracing::warn!(
            addr = %cfg.control_addr,
            "control TLS explicitly disabled: tokens and tunneled traffic cross the network in plaintext"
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

    let metrics = Arc::new(Metrics::new());
    // Last fallible step before the server goes live: a bad state dir or audit key leaves
    // nothing half-started (the listeners above are plain sockets dropped on error).
    let mut admin_auth = None;
    let mut access_parts = None;
    let mut live = None;
    let (state, events) = match &cfg.state {
        Some(st) => {
            let (dir, st2) = (st.dir.clone(), st.clone());
            let store = tokio::task::spawn_blocking(move || store::Store::open(&dir))
                .await
                .map_err(store::StoreError::from)??;
            let key = store::audit::AuditKey::from_config(&st2)?;
            if cfg.admin.enabled {
                let db = store::admin::AdminDb::new(&store, key.clone())?;
                let a = admin_web::auth::AdminAuth::new(&cfg, db, console_clock)
                    .map_err(ServerError::Admin)?;
                admin_auth = Some(Arc::new(a));
            }
            access_parts = Some((
                store.clone(),
                store::admin::AdminDb::new(&store, key.clone())?,
            ));
            let wcfg = store::writer::WriterConfig::new(st, &cfg.retention)
                .with_audit_key(key)
                .with_request_log(&cfg.request_log);
            let (sink, writer) = store::writer::spawn(
                &store,
                wcfg,
                metrics.events_dropped(),
                store::writer::system_clock(),
            )?;
            live = Some(writer.live_sender());
            (Some(StateRuntime { store, writer }), Some(sink))
        }
        None => (None, None),
    };

    let [lo, hi] = cfg.private_port_range;
    let [pub_lo, pub_hi] = cfg.public_tcp_port_range;
    let registry = Registry::new(RegistryParams {
        domain: &cfg.domain,
        admin_host: cfg.admin.effective_host(&cfg.domain),
        private_bind_ip: cfg.private_bind_ip,
        private_ports: PortAllocator::new(lo, hi),
        public_bind_ip: cfg.public_bind_ip,
        public_ports: PortAllocator::new(pub_lo, pub_hi),
        tunnels_per_user: cfg.limits.tunnels_per_user,
        conns_per_tunnel: cfg.limits.conns_per_tunnel,
        unpaired_per_tunnel: cfg.limits.unpaired_cap(),
        unpaired_per_ip: cfg.limits.unpaired_data_conns_per_ip,
        pair_control_only: cfg.limits.pair_from_control_ip_only,
        conns_per_ip_per_tunnel: cfg.limits.conns_per_ip_per_tunnel,
        name_hold_secs: cfg.limits.name_hold_secs,
    });
    let (access, auth) = match access_parts {
        Some((store, db)) => {
            let a = gate::Access::new(gate::AccessParams {
                store,
                db,
                registry: Arc::clone(&registry),
                mode: cfg.registration.mode,
                default_max_tunnels: cfg.registration.default_max_tunnels,
                clock: store::writer::system_clock(),
                events: events.clone(),
            })
            .await?;
            let chain =
                ChainAuth::new(vec![auth, Arc::new(gate::DbTokenAuth::new(Arc::clone(&a)))]);
            let gated = gate::GatedAuth::new(Arc::new(chain), Arc::clone(&a));
            (Some(a), Arc::new(gated) as Arc<dyn Authenticator>)
        }
        None => (None, auth),
    };
    let control_per_min = cfg.limits.control_conns_per_min;
    let public_limit = (cfg.limits.max_public_conns > 0)
        .then(|| Arc::new(tokio::sync::Semaphore::new(cfg.limits.max_public_conns)));
    let sh = Arc::new(Shared {
        cfg,
        registry,
        auth,
        shutdown,
        tracker: TaskTracker::new(),
        server_name: format!("bridgex-server/{}", env!("CARGO_PKG_VERSION")),
        https_port: https_addr.map(|a| a.port()),
        internal_tls,
        metrics,
        control_limiter: RateLimiter::new(control_per_min),
        public_limit,
        tls_reloader,
        events,
        admin_auth,
        access,
        console: console::Console::new(live),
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
    sh.tracker.spawn(sweep_pauses(Arc::clone(&sh)));
    if sh.access.is_some() {
        sh.tracker.spawn(abuse::run(Arc::clone(&sh)));
    }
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
        state: std::sync::Mutex::new(state),
    })
}

async fn control_accept(listener: TcpListener, sh: Arc<Shared>) {
    loop {
        tokio::select! {
            () = sh.shutdown.cancelled() => return,
            res = listener.accept() => match res {
                Ok((sock, peer)) => {
                    if sh.ip_blocked(peer.ip(), store::users::BlockScope::Control) {
                        tracing::debug!(%peer, "control connection from blocked address dropped");
                    } else if sh.control_limiter.check(peer.ip()) {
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
            _ = tick.tick() => {
                sh.control_limiter.sweep();
                if let Some(a) = &sh.admin_auth {
                    a.sweep();
                }
            }
        }
    }
}

/// Notices pauses that ran out (they lift lazily on the data path) and records each one
/// exactly once: the compare-exchange lets one sweep win per pause.
async fn sweep_pauses(sh: Arc<Shared>) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            () = sh.shutdown.cancelled() => return,
            _ = tick.tick() => {
                let now = tunnel::unix_ms();
                for t in sh.registry.list() {
                    let until = t.paused_until.load(std::sync::atomic::Ordering::SeqCst);
                    if until == 0 || until > now {
                        continue;
                    }
                    if t.paused_until
                        .compare_exchange(until, 0, std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst)
                        .is_err()
                    {
                        continue;
                    }
                    sh.console.tunnel("resumed", &t, "expired".to_owned());
                    if let Some(ev) = &sh.events {
                        ev.emit(store::writer::Event::Audit {
                            ts: now,
                            action: "tunnel.resume",
                            target: format!("tunnel:{}", t.hostname),
                            details: serde_json::json!({
                                "tunnel_id": t.id,
                                "owner": t.user.as_str(),
                                "reason": "pause_expired",
                                "until": until,
                            }),
                        });
                    }
                }
            }
        }
    }
}

impl Shared {
    /// Whether `ip` is under an admin IP block for `scope` traffic.
    pub(crate) fn ip_blocked(&self, ip: std::net::IpAddr, scope: store::users::BlockScope) -> bool {
        self.access
            .as_ref()
            .is_some_and(|a| a.ip_blocked(ip, scope))
    }
}

impl RunningServer {
    /// Registration gate and admin mutations; `None` without `[state]`.
    pub fn access(&self) -> Option<&Arc<gate::Access>> {
        self.sh.access.as_ref()
    }

    /// Runs the abuse rules once as of `now_ms` (the engine's own loop does this every 60 s)
    /// and returns the hits that acted. Test hook.
    #[doc(hidden)]
    pub async fn evaluate_abuse_rules(
        &self,
        now_ms: i64,
    ) -> Result<Vec<abuse::RuleHit>, store::StoreError> {
        abuse::evaluate(&self.sh, now_ms).await
    }

    /// Live tunnels (list, get, kick).
    pub fn registry(&self) -> &Arc<Registry> {
        &self.sh.registry
    }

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

    /// Re-read `admin.admin_users` from the config file; sessions of removed logins die on
    /// their next request. On any error the previous list stays active.
    pub async fn reload_admin_users(&self) -> Result<(), String> {
        let (Some(a), Some(path)) = (&self.sh.admin_auth, self.sh.cfg.source_path.clone()) else {
            return Ok(());
        };
        let cfg = tokio::task::spawn_blocking(move || Config::load(&path))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        a.set_admin_users(&cfg.admin.admin_users, &cfg.admin.admin_emails);
        Ok(())
    }

    /// Reload the console admin list on every `SIGHUP` until shutdown.
    pub fn spawn_sighup_admin_reload(self: &Arc<Self>) -> io::Result<()> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            if self.sh.admin_auth.is_none() {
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
                            match this.reload_admin_users().await {
                                Ok(()) => tracing::info!("console admin list reloaded"),
                                Err(e) => tracing::error!(
                                    error = %e,
                                    "console admin list reload failed; keeping previous list"
                                ),
                            }
                        }
                    }
                }
            });
        }
        #[cfg(not(unix))]
        let _ = self;
        Ok(())
    }

    /// Rebuild the access snapshots (users, tokens, IP blocks, reserved names) on every
    /// `SIGHUP`, picking up changes made to the database out of band.
    pub fn spawn_sighup_access_reload(self: &Arc<Self>) -> io::Result<()> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            if self.sh.access.is_none() {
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
                            if let Some(a) = &this.sh.access {
                                match a.reload().await {
                                    Ok(()) => tracing::info!("access snapshots reloaded"),
                                    Err(e) => tracing::error!(
                                        error = %e,
                                        "access reload failed; keeping previous snapshots"
                                    ),
                                }
                            }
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

    /// Whether the database and its writer thread are still open (`false` after `wait()`).
    pub fn state_open(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Stop the writer (drain, rollup flush, WAL checkpoint, join), then close the database.
    async fn close_state(&self) {
        let taken = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(StateRuntime { store, writer }) = taken {
            let joined = tokio::task::spawn_blocking(move || writer.shutdown()).await;
            if joined.is_err() {
                tracing::error!("store writer shutdown task failed");
            }
            drop(store);
        }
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
        self.close_state().await;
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
        let gh = Arc::new(
            GithubAuth::from_config(&cfg.github)?
                .with_identity_mode(cfg.registration.mode == config::RegistrationMode::Approval),
        );
        if let Some(path) = cfg.source_path.clone() {
            spawn_sighup_github_reload(Arc::clone(&gh), path, shutdown.clone())
                .map_err(ServerError::Signal)?;
        }
        backends.push(gh);
        tracing::info!("github authentication enabled");
    }
    let auth = Arc::new(ChainAuth::new(backends));
    let server = Arc::new(start(cfg, auth, shutdown).await?);
    server
        .spawn_sighup_tls_reload()
        .map_err(ServerError::Signal)?;
    server
        .spawn_sighup_admin_reload()
        .map_err(ServerError::Signal)?;
    server
        .spawn_sighup_access_reload()
        .map_err(ServerError::Signal)?;
    server.wait().await;
    Ok(())
}

/// Re-read `path` and swap its `[github]` allow-lists into `auth`. On any error the previous
/// lists stay active. A config with `[github]` disabled is refused (restart to change that).
pub async fn reload_github_lists(auth: &GithubAuth, path: &std::path::Path) -> Result<(), String> {
    let p = path.to_owned();
    let cfg = tokio::task::spawn_blocking(move || Config::load(&p))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    if !cfg.github.enabled {
        return Err("[github] is disabled in the new config; restart to change that".to_owned());
    }
    auth.reload_lists(&cfg.github);
    Ok(())
}

/// Reload the `[github]` allow-lists on every `SIGHUP` until shutdown.
fn spawn_sighup_github_reload(
    auth: Arc<GithubAuth>,
    path: std::path::PathBuf,
    shutdown: CancellationToken,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut hup = signal(SignalKind::hangup())?;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    got = hup.recv() => {
                        if got.is_none() {
                            return;
                        }
                        match reload_github_lists(&auth, &path).await {
                            Ok(()) => tracing::info!("github allow-lists reloaded"),
                            Err(e) => tracing::error!(
                                error = %e,
                                "github allow-list reload failed; keeping previous lists"
                            ),
                        }
                    }
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = (auth, path, shutdown);
    Ok(())
}
