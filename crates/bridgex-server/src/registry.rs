//! Tunnel registry, port allocator and RAII cleanup guard.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bridgex_proto::{
    random_subdomain, validate_cname, validate_subdomain, ErrorCode, Protocol, ServerMsg,
    SubdomainError,
};
use dashmap::{mapref::entry::Entry, DashMap};
use rand::{rngs::OsRng, RngCore};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::auth::UserId;
use crate::ratelimit::IpCounter;
use crate::tunnel::Tunnel;

const MAX_BIND_ATTEMPTS: usize = 16;
const MAX_RANDOM_HOST_ATTEMPTS: usize = 5;
/// Upper bound on remembered name holds; the oldest are evicted beyond it.
const MAX_HELD_NAMES: usize = 10_000;

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("tunnel limit reached for user")]
    TunnelLimit,
    #[error("hostname already in use")]
    HostTaken,
    #[error("name is reserved")]
    Reserved,
    #[error("invalid subdomain: {0}")]
    InvalidSubdomain(#[from] SubdomainError),
    #[error("custom hostname must not be inside {0}")]
    CnameInsideDomain(String),
    #[error("hostname {0} is reserved")]
    ReservedHost(String),
    #[error("tcp tunnels cannot request a hostname")]
    HostForTcp,
    #[error("no free ports")]
    NoPorts,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

impl RegistryError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::TunnelLimit => ErrorCode::TunnelLimit,
            Self::HostTaken | Self::Reserved => ErrorCode::SubdomainTaken,
            Self::InvalidSubdomain(_)
            | Self::CnameInsideDomain(_)
            | Self::ReservedHost(_)
            | Self::HostForTcp => ErrorCode::SubdomainInvalid,
            Self::NoPorts | Self::Io(_) => ErrorCode::Internal,
        }
    }
}

/// Free-list of private ports. `None` list means "let the OS choose".
#[derive(Debug)]
pub struct PortAllocator {
    free: Option<Mutex<BTreeSet<u16>>>,
}

impl PortAllocator {
    pub fn new(lo: u16, hi: u16) -> Arc<Self> {
        let free = (lo != 0).then(|| Mutex::new((lo..=hi).collect()));
        Arc::new(Self { free })
    }

    fn set(&self) -> Option<std::sync::MutexGuard<'_, BTreeSet<u16>>> {
        self.free
            .as_ref()
            .map(|m| m.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Take the lowest free port; the lease returns it on drop.
    pub fn lease(self: &Arc<Self>) -> Option<PortLease> {
        let port = match self.set() {
            Some(mut set) => set.pop_first()?,
            None => 0,
        };
        Some(PortLease {
            alloc: Arc::clone(self),
            port,
        })
    }

    /// Number of free ports, or `None` in ephemeral mode.
    pub fn available(&self) -> Option<usize> {
        self.set().map(|s| s.len())
    }
}

#[derive(Debug)]
pub struct PortLease {
    alloc: Arc<PortAllocator>,
    port: u16,
}

impl PortLease {
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        if let Some(mut set) = self.alloc.set() {
            set.insert(self.port);
        }
    }
}

/// Lease a port from `ports` and bind it on `ip`.
fn bind_leased(
    ports: &Arc<PortAllocator>,
    ip: IpAddr,
) -> Result<(PortLease, TcpListener), RegistryError> {
    // Leases of ports that failed to bind stay held so the next attempt gets a new one.
    let mut failed = Vec::new();
    for _ in 0..MAX_BIND_ATTEMPTS {
        let lease = ports.lease().ok_or(RegistryError::NoPorts)?;
        match std::net::TcpListener::bind((ip, lease.port())) {
            Ok(l) => {
                l.set_nonblocking(true)?;
                return Ok((lease, TcpListener::from_std(l)?));
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => failed.push(lease),
            Err(e) => return Err(e.into()),
        }
    }
    Err(RegistryError::NoPorts)
}

/// Per-user quotas the gate attaches to a registration. `None` = server default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserLimits {
    pub max_tunnels: Option<usize>,
    /// Effective cap is `min(limits.conns_per_tunnel, value)`.
    pub max_conns_per_tunnel: Option<usize>,
    /// Public HTTP requests per minute per tunnel; `None` or `0` = off.
    pub requests_per_min: Option<u32>,
    /// May claim only names reserved for them.
    pub reserved_only: bool,
}

/// Reserved subdomain label to owning `user_key`.
pub type ReservedMap = std::collections::HashMap<String, String>;

/// Which hostname a tunnel wants.
#[derive(Debug, Clone)]
pub enum HostRequest {
    Subdomain(String),
    Custom(String),
    Random,
}

pub struct Registration<'a> {
    pub user: UserId,
    pub protocol: Protocol,
    pub host: HostRequest,
    pub control_tx: mpsc::Sender<ServerMsg>,
    /// Peer IP of the control connection.
    pub control_ip: IpAddr,
    pub parent: &'a CancellationToken,
    pub limits: UserLimits,
}

/// Listeners bound for a new tunnel; the caller owns them and spawns the acceptors.
pub struct Listeners {
    /// Private (data) port.
    pub data: TcpListener,
    /// Public port, TCP tunnels only.
    pub public: Option<TcpListener>,
}

/// Static registry settings.
pub struct RegistryParams<'a> {
    pub domain: &'a str,
    /// Console host; never usable as a tunnel host (the apex is always reserved too).
    pub admin_host: &'a str,
    pub private_bind_ip: IpAddr,
    pub private_ports: Arc<PortAllocator>,
    pub public_bind_ip: IpAddr,
    pub public_ports: Arc<PortAllocator>,
    pub tunnels_per_user: usize,
    pub conns_per_tunnel: usize,
    pub unpaired_per_tunnel: usize,
    pub unpaired_per_ip: usize,
    pub pair_control_only: bool,
    pub conns_per_ip_per_tunnel: usize,
    /// Seconds a released hostname stays reserved for its previous owner; `0` disables.
    pub name_hold_secs: u64,
}

pub struct Registry {
    by_host: DashMap<String, Arc<Tunnel>>,
    by_id: DashMap<String, Arc<Tunnel>>,
    per_user: DashMap<UserId, usize>,
    private_ports: Arc<PortAllocator>,
    public_ports: Arc<PortAllocator>,
    domain: String,
    admin_host: String,
    private_bind_ip: IpAddr,
    public_bind_ip: IpAddr,
    tunnels_per_user: usize,
    conns_per_tunnel: usize,
    unpaired_per_tunnel: usize,
    unpaired_per_ip: usize,
    pair_control_only: bool,
    conns_per_ip_per_tunnel: usize,
    name_hold: Duration,
    /// Released hostname -> (previous owner, hold expiry).
    held: Mutex<HashMap<String, (UserId, Instant)>>,
    /// Admin-reserved subdomain labels (`reserved_subdomains`), swapped whole on refresh.
    reserved: std::sync::RwLock<Arc<ReservedMap>>,
}

enum Resolved {
    Fixed(String),
    Random,
}

impl Registry {
    pub fn new(p: RegistryParams<'_>) -> Arc<Self> {
        Arc::new(Self {
            by_host: DashMap::new(),
            by_id: DashMap::new(),
            per_user: DashMap::new(),
            private_ports: p.private_ports,
            public_ports: p.public_ports,
            domain: p.domain.to_owned(),
            admin_host: p.admin_host.to_owned(),
            private_bind_ip: p.private_bind_ip,
            public_bind_ip: p.public_bind_ip,
            tunnels_per_user: p.tunnels_per_user,
            conns_per_tunnel: p.conns_per_tunnel,
            unpaired_per_tunnel: p.unpaired_per_tunnel,
            unpaired_per_ip: p.unpaired_per_ip,
            pair_control_only: p.pair_control_only,
            conns_per_ip_per_tunnel: p.conns_per_ip_per_tunnel,
            name_hold: Duration::from_secs(p.name_hold_secs),
            held: Mutex::new(HashMap::new()),
            reserved: std::sync::RwLock::new(Arc::new(ReservedMap::new())),
        })
    }

    /// Replaces the reserved-name table (after an admin change or `SIGHUP`).
    pub fn set_reserved(&self, map: ReservedMap) {
        *self
            .reserved
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(map);
    }

    fn reserved(&self) -> Arc<ReservedMap> {
        Arc::clone(&self.reserved.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Every live tunnel.
    pub fn list(&self) -> Vec<Arc<Tunnel>> {
        self.by_id.iter().map(|e| Arc::clone(e.value())).collect()
    }

    pub fn get(&self, id: &str) -> Option<Arc<Tunnel>> {
        self.by_id.get(id).map(|t| Arc::clone(&t))
    }

    /// Closes tunnel `id` and tells its client why. `false` when unknown or already kicked.
    pub fn kick(&self, id: &str, reason: &str) -> bool {
        self.get(id).is_some_and(|t| t.kick(reason))
    }

    /// Kicks every live tunnel of `user`; returns how many.
    pub fn kick_user(&self, user: &str, reason: &str) -> usize {
        self.list()
            .into_iter()
            .filter(|t| t.user.as_str() == user)
            .filter(|t| t.kick(reason))
            .count()
    }

    /// Tunnel serving `host` (already normalised), if any. Never holds a map lock on return.
    pub fn lookup_host(&self, host: &str) -> Option<Arc<Tunnel>> {
        self.by_host.get(host).map(|t| Arc::clone(&t))
    }

    pub fn active_tunnels(&self) -> usize {
        self.by_id.len()
    }

    pub fn free_ports(&self) -> Option<usize> {
        self.private_ports.available()
    }

    pub fn free_public_ports(&self) -> Option<usize> {
        self.public_ports.available()
    }

    fn resolve(&self, req: &HostRequest) -> Result<Resolved, RegistryError> {
        let fixed = match req {
            HostRequest::Random => return Ok(Resolved::Random),
            HostRequest::Subdomain(s) => {
                validate_subdomain(s)?;
                format!("{s}.{}", self.domain)
            }
            HostRequest::Custom(h) => {
                validate_cname(h)?;
                if h == &self.domain || h.ends_with(&format!(".{}", self.domain)) {
                    return Err(RegistryError::CnameInsideDomain(self.domain.clone()));
                }
                h.clone()
            }
        };
        // The apex and the console host belong to the console, whatever the request looked like.
        if fixed == self.domain || fixed == self.admin_host {
            return Err(RegistryError::ReservedHost(fixed));
        }
        Ok(Resolved::Fixed(fixed))
    }

    fn held_map(&self) -> std::sync::MutexGuard<'_, HashMap<String, (UserId, Instant)>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True if `host` is held for someone other than `user`. An expired hold is dropped.
    fn held_for_other(&self, host: &str, user: &UserId) -> bool {
        let mut held = self.held_map();
        match held.get(host) {
            Some((_, until)) if *until <= Instant::now() => {
                held.remove(host);
                false
            }
            Some((owner, _)) => owner != user,
            None => false,
        }
    }

    /// Reserve a just-released `host` for `user`, keeping the map bounded.
    fn hold_name(&self, host: &str, user: &UserId) {
        if self.name_hold.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut held = self.held_map();
        if held.len() >= MAX_HELD_NAMES && !held.contains_key(host) {
            held.retain(|_, (_, until)| *until > now);
            if held.len() >= MAX_HELD_NAMES {
                let oldest = held
                    .iter()
                    .min_by_key(|(_, (_, until))| *until)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    held.remove(&k);
                }
            }
        }
        held.insert(host.to_owned(), (user.clone(), now + self.name_hold));
    }

    fn acquire_slot(
        self: &Arc<Self>,
        user: &UserId,
        max: usize,
    ) -> Result<UserSlot, RegistryError> {
        let mut count = self.per_user.entry(user.clone()).or_insert(0);
        if *count >= max {
            return Err(RegistryError::TunnelLimit);
        }
        *count += 1;
        Ok(UserSlot {
            registry: Arc::clone(self),
            user: user.clone(),
        })
    }

    /// Reserved names: another user's name is refused; `reserved_only` users may claim only
    /// their own. Only labels directly under the domain can be reserved.
    fn check_reserved(
        &self,
        reserved: &ReservedMap,
        host: &str,
        req: &Registration<'_>,
    ) -> Result<(), RegistryError> {
        let label = host
            .strip_suffix(&format!(".{}", self.domain))
            .filter(|l| !l.contains('.'));
        let owner = label.and_then(|l| reserved.get(l));
        match owner {
            Some(o) if o != req.user.as_str() => Err(RegistryError::Reserved),
            Some(_) => Ok(()),
            None if req.limits.reserved_only => Err(RegistryError::Reserved),
            None => Ok(()),
        }
    }

    /// Atomically claim a hostname (HTTP only), a user slot and the ports.
    ///
    /// Everything claimed so far is released by RAII on any error path. Synchronous on purpose:
    /// no lock is ever held across an `.await`. TCP tunnels get a public port instead of a
    /// routable hostname; their `hostname` is the bare base domain.
    pub fn register(
        self: &Arc<Self>,
        req: Registration<'_>,
    ) -> Result<(TunnelGuard, Listeners), RegistryError> {
        let is_tcp = req.protocol == Protocol::Tcp;
        let resolved = if is_tcp {
            if !matches!(req.host, HostRequest::Random) {
                return Err(RegistryError::HostForTcp);
            }
            Resolved::Fixed(self.domain.clone())
        } else {
            self.resolve(&req.host)?
        };
        let reserved = self.reserved();
        if !is_tcp {
            match &resolved {
                Resolved::Fixed(h) => self.check_reserved(&reserved, h, &req)?,
                Resolved::Random if req.limits.reserved_only => {
                    return Err(RegistryError::Reserved)
                }
                Resolved::Random => {}
            }
        }
        let max = req.limits.max_tunnels.unwrap_or(self.tunnels_per_user);
        let slot = self.acquire_slot(&req.user, max)?;
        let (lease, data) = bind_leased(&self.private_ports, self.private_bind_ip)?;
        let private_port = data.local_addr()?.port();
        let public = is_tcp
            .then(|| bind_leased(&self.public_ports, self.public_bind_ip))
            .transpose()?;
        let (public_lease, public_listener) = match public {
            Some((l, s)) => (Some(l), Some(s)),
            None => (None, None),
        };
        let public_port = public_listener
            .as_ref()
            .map(|l| l.local_addr().map(|a| a.port()))
            .transpose()?;
        let attempts = match resolved {
            Resolved::Fixed(_) => 1,
            Resolved::Random => MAX_RANDOM_HOST_ATTEMPTS,
        };
        for _ in 0..attempts {
            let hostname = match &resolved {
                Resolved::Fixed(h) => h.clone(),
                Resolved::Random => {
                    let label = random_subdomain();
                    if reserved.contains_key(&label) {
                        continue;
                    }
                    format!("{label}.{}", self.domain)
                }
            };
            let tunnel = Arc::new(Tunnel {
                id: format!("{:016x}", OsRng.next_u64()),
                user: req.user.clone(),
                hostname: hostname.clone(),
                protocol: req.protocol,
                private_port,
                public_port,
                control_tx: req.control_tx.clone(),
                pending: DashMap::new(),
                conn_limit: Arc::new(Semaphore::new(
                    req.limits
                        .max_conns_per_tunnel
                        .map_or(self.conns_per_tunnel, |n| n.min(self.conns_per_tunnel)),
                )),
                control_ip: req.control_ip,
                unpaired_limit: Arc::new(Semaphore::new(self.unpaired_per_tunnel)),
                control_unpaired_limit: Arc::new(Semaphore::new(self.unpaired_per_tunnel)),
                unpaired_per_ip: IpCounter::new(self.unpaired_per_ip),
                pair_control_only: self.pair_control_only,
                public_per_ip: IpCounter::new(self.conns_per_ip_per_tunnel),
                cancel: req.parent.child_token(),
                closed: CancellationToken::new(),
                opened_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
                stats: crate::tunnel::TunnelStats::default(),
                request_limit: req
                    .limits
                    .requests_per_min
                    .filter(|n| *n > 0)
                    .map(crate::ratelimit::RequestBucket::new),
                kick_reason: std::sync::OnceLock::new(),
                paused_until: std::sync::atomic::AtomicI64::new(0),
            });
            if !is_tcp {
                if self.held_for_other(&hostname, &req.user) {
                    continue;
                }
                match self.by_host.entry(hostname) {
                    Entry::Vacant(v) => {
                        v.insert(Arc::clone(&tunnel));
                    }
                    Entry::Occupied(_) => continue,
                }
            }
            self.by_id.insert(tunnel.id.clone(), Arc::clone(&tunnel));
            let guard = TunnelGuard {
                registry: Arc::clone(self),
                tunnel,
                _slot: slot,
                _lease: lease,
                _public_lease: public_lease,
                hold: !is_tcp && !matches!(resolved, Resolved::Random),
            };
            let listeners = Listeners {
                data,
                public: public_listener,
            };
            return Ok((guard, listeners));
        }
        Err(RegistryError::HostTaken)
    }
}

struct UserSlot {
    registry: Arc<Registry>,
    user: UserId,
}

impl Drop for UserSlot {
    fn drop(&mut self) {
        let map = &self.registry.per_user;
        if let Some(mut n) = map.get_mut(&self.user) {
            *n = n.saturating_sub(1);
        }
        map.remove_if(&self.user, |_, n| *n == 0);
    }
}

/// Owns a registered tunnel; dropping it removes every trace on any exit path.
pub struct TunnelGuard {
    registry: Arc<Registry>,
    tunnel: Arc<Tunnel>,
    _slot: UserSlot,
    _lease: PortLease,
    _public_lease: Option<PortLease>,
    /// Reserve the hostname for its owner on release (requested names only).
    hold: bool,
}

impl TunnelGuard {
    pub fn tunnel(&self) -> &Arc<Tunnel> {
        &self.tunnel
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        let t = &self.tunnel;
        if t.protocol == Protocol::Http {
            // Hold first so there is no window where the name is free and unheld.
            if self.hold {
                self.registry.hold_name(&t.hostname, &t.user);
            }
            self.registry
                .by_host
                .remove_if(&t.hostname, |_, cur| Arc::ptr_eq(cur, t));
        }
        self.registry.by_id.remove(&t.id);
        t.close();
        t.pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(limit: usize, range: (u16, u16)) -> Arc<Registry> {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        Registry::new(RegistryParams {
            domain: "t.dev",
            admin_host: "console.example.net",
            private_bind_ip: ip,
            private_ports: PortAllocator::new(range.0, range.1),
            public_bind_ip: ip,
            public_ports: PortAllocator::new(0, 0),
            tunnels_per_user: limit,
            conns_per_tunnel: 4,
            unpaired_per_tunnel: 8,
            unpaired_per_ip: 8,
            pair_control_only: false,
            conns_per_ip_per_tunnel: 0,
            name_hold_secs: 600,
        })
    }

    fn req<'a>(user: &str, host: HostRequest, parent: &'a CancellationToken) -> Registration<'a> {
        Registration {
            user: UserId::from(user),
            protocol: Protocol::Http,
            host,
            control_tx: mpsc::channel(4).0,
            control_ip: "127.0.0.1".parse().unwrap(),
            parent,
            limits: UserLimits::default(),
        }
    }

    #[test]
    fn port_allocator_exhaustion_and_return() {
        let a = PortAllocator::new(100, 101);
        let p1 = a.lease().unwrap();
        let p2 = a.lease().unwrap();
        assert_eq!((p1.port(), p2.port()), (100, 101));
        assert!(a.lease().is_none());
        drop(p1);
        assert_eq!(a.available(), Some(1));
        assert_eq!(a.lease().unwrap().port(), 100);
    }

    #[tokio::test]
    async fn claim_release_and_user_limit() {
        let r = reg(2, (0, 0));
        let root = CancellationToken::new();
        let (g1, _l1) = r
            .register(req("a", HostRequest::Subdomain("foo".into()), &root))
            .unwrap();
        assert!(r.lookup_host("foo.t.dev").is_some());
        let dup = r.register(req("b", HostRequest::Subdomain("foo".into()), &root));
        assert!(matches!(dup, Err(RegistryError::HostTaken)));
        let (_g2, _l2) = r.register(req("a", HostRequest::Random, &root)).unwrap();
        let over = r.register(req("a", HostRequest::Random, &root));
        assert!(matches!(over, Err(RegistryError::TunnelLimit)));
        assert_eq!(r.active_tunnels(), 2);
        let t = Arc::clone(g1.tunnel());
        drop(g1);
        assert!(r.lookup_host("foo.t.dev").is_none());
        assert!(t.closed.is_cancelled() && t.cancel.is_cancelled());
        // Slot freed again.
        r.register(req("a", HostRequest::Subdomain("bar".into()), &root))
            .unwrap();
    }

    #[tokio::test]
    async fn guard_returns_port_and_failures_do_not_leak() {
        let r = reg(5, (45000, 45001));
        let root = CancellationToken::new();
        let (g, l) = r
            .register(req("a", HostRequest::Subdomain("foo".into()), &root))
            .unwrap();
        assert_eq!(r.free_ports(), Some(1));
        // Same host again: port lease and slot taken during the attempt must be released.
        let err = r.register(req("a", HostRequest::Subdomain("foo".into()), &root));
        assert!(matches!(err, Err(RegistryError::HostTaken)));
        assert_eq!(r.free_ports(), Some(1));
        drop(l);
        drop(g);
        assert_eq!(r.free_ports(), Some(2));
        assert_eq!(r.per_user.len(), 0);
    }

    #[tokio::test]
    async fn tcp_tunnel_gets_public_port_no_hostname_and_releases_everything() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let r = Registry::new(RegistryParams {
            domain: "t.dev",
            admin_host: "console.example.net",
            private_bind_ip: ip,
            private_ports: PortAllocator::new(0, 0),
            public_bind_ip: ip,
            public_ports: PortAllocator::new(46100, 46101),
            tunnels_per_user: 2,
            conns_per_tunnel: 4,
            unpaired_per_tunnel: 8,
            unpaired_per_ip: 8,
            pair_control_only: false,
            conns_per_ip_per_tunnel: 0,
            name_hold_secs: 600,
        });
        let root = CancellationToken::new();
        let mut tcp = req("a", HostRequest::Random, &root);
        tcp.protocol = Protocol::Tcp;
        let (g, l) = r.register(tcp).unwrap();
        let t = Arc::clone(g.tunnel());
        let port = t.public_port.unwrap();
        assert!((46100..=46101).contains(&port));
        assert_eq!(
            l.public.as_ref().unwrap().local_addr().unwrap().port(),
            port
        );
        assert_eq!(t.hostname, "t.dev");
        assert!(r.lookup_host("t.dev").is_none());
        assert_eq!(r.free_public_ports(), Some(1));

        let mut named = req("a", HostRequest::Subdomain("foo".into()), &root);
        named.protocol = Protocol::Tcp;
        let e = r.register(named).err().unwrap();
        assert_eq!(e.code(), ErrorCode::SubdomainInvalid);
        assert_eq!(r.free_public_ports(), Some(1));

        drop(l);
        drop(g);
        assert_eq!(r.free_public_ports(), Some(2));
        assert_eq!(r.active_tunnels(), 0);
        assert_eq!(r.per_user.len(), 0);
    }

    #[tokio::test]
    async fn invalid_and_foreign_names_rejected() {
        let r = reg(5, (0, 0));
        let root = CancellationToken::new();
        for host in [
            HostRequest::Subdomain("www".into()),
            HostRequest::Subdomain("UP".into()),
            HostRequest::Custom("evil.t.dev".into()),
            HostRequest::Custom("t.dev".into()),
            // The apex can never be registered, however it is spelled.
            HostRequest::Subdomain(String::new()),
            HostRequest::Subdomain("@".into()),
            HostRequest::Subdomain(".".into()),
            HostRequest::Subdomain("t".into()),
            HostRequest::Custom("t.dev.".into()),
            HostRequest::Custom("T.DEV".into()),
            // The console host is reserved for the console.
            HostRequest::Custom("console.example.net".into()),
        ] {
            let e = r.register(req("a", host, &root)).err().unwrap();
            assert_eq!(e.code(), ErrorCode::SubdomainInvalid);
        }
        assert_eq!(r.per_user.len(), 0);
    }

    #[tokio::test]
    async fn apex_and_console_host_resolve_to_reserved_error() {
        let r = reg(5, (0, 0));
        let e = r
            .resolve(&HostRequest::Custom("console.example.net".into()))
            .err()
            .unwrap();
        assert!(matches!(e, RegistryError::ReservedHost(h) if h == "console.example.net"));
        assert!(r.lookup_host("t.dev").is_none());
        assert!(r.lookup_host("console.example.net").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn held_name_refused_for_others_allowed_for_owner_and_expires() {
        let r = reg(5, (0, 0));
        let root = CancellationToken::new();
        let sub = || HostRequest::Subdomain("pay".into());
        let (g, l) = r.register(req("a", sub(), &root)).unwrap();
        drop((g, l));
        let e = r.register(req("b", sub(), &root)).err().unwrap();
        assert!(matches!(e, RegistryError::HostTaken));
        tokio::time::advance(Duration::from_secs(599)).await;
        assert!(r.register(req("b", sub(), &root)).is_err());
        // Owner reconnects immediately.
        let (g, l) = r.register(req("a", sub(), &root)).unwrap();
        drop((g, l));
        tokio::time::advance(Duration::from_secs(601)).await;
        r.register(req("b", sub(), &root)).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn random_names_skip_held_names() {
        let r = reg(5, (0, 0));
        let root = CancellationToken::new();
        let me = UserId::from("a");
        // Hold every possible candidate the random generator could pick is infeasible;
        // instead check the hold check itself and that a held random candidate is skipped.
        r.hold_name("x.t.dev", &me);
        assert!(r.held_for_other("x.t.dev", &UserId::from("b")));
        assert!(!r.held_for_other("x.t.dev", &me));
        let (g, _l) = r.register(req("b", HostRequest::Random, &root)).unwrap();
        assert!(!g.tunnel().hostname.starts_with("x."));
        // Random tunnels leave no hold behind.
        let before = r.held_map().len();
        drop(g);
        assert_eq!(r.held_map().len(), before);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_hold_disables_and_cap_evicts_oldest() {
        let r = reg(5, (0, 0));
        let a = UserId::from("a");
        for i in 0..MAX_HELD_NAMES + 5 {
            r.hold_name(&format!("n{i}.t.dev"), &a);
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        let held = r.held_map();
        assert_eq!(held.len(), MAX_HELD_NAMES);
        assert!(!held.contains_key("n0.t.dev"));
        assert!(held.contains_key(&format!("n{}.t.dev", MAX_HELD_NAMES + 4)));
        drop(held);
        let mut p = reg(5, (0, 0));
        Arc::get_mut(&mut p).unwrap().name_hold = Duration::ZERO;
        p.hold_name("z.t.dev", &a);
        assert!(p.held_map().is_empty());
    }

    #[tokio::test]
    async fn reserved_names_and_reserved_only() {
        let r = reg(5, (0, 0));
        let root = CancellationToken::new();
        r.set_reserved(ReservedMap::from([(
            "pay".to_owned(),
            "github:bob".to_owned(),
        )]));
        let e = r
            .register(req(
                "github:eve",
                HostRequest::Subdomain("pay".into()),
                &root,
            ))
            .err()
            .unwrap();
        assert!(matches!(e, RegistryError::Reserved));
        assert_eq!(e.code(), ErrorCode::SubdomainTaken);
        let (_g, _l) = r
            .register(req(
                "github:bob",
                HostRequest::Subdomain("pay".into()),
                &root,
            ))
            .unwrap();
        let mut only = req(
            "github:amy",
            HostRequest::Subdomain("free-name".into()),
            &root,
        );
        only.limits.reserved_only = true;
        assert!(matches!(r.register(only), Err(RegistryError::Reserved)));
        let mut rnd = req("github:amy", HostRequest::Random, &root);
        rnd.limits.reserved_only = true;
        assert!(matches!(r.register(rnd), Err(RegistryError::Reserved)));
        r.set_reserved(ReservedMap::from([(
            "mine-x".to_owned(),
            "github:amy".to_owned(),
        )]));
        let mut own = req("github:amy", HostRequest::Subdomain("mine-x".into()), &root);
        own.limits.reserved_only = true;
        r.register(own).unwrap();
        assert_eq!(r.per_user.len(), 1, "failed attempts leaked no slot");
    }

    #[tokio::test]
    async fn per_user_limits_and_kick_api() {
        let r = reg(5, (0, 0));
        let root = CancellationToken::new();
        let mut a = req("a", HostRequest::Random, &root);
        a.limits = UserLimits {
            max_tunnels: Some(1),
            max_conns_per_tunnel: Some(2),
            requests_per_min: Some(10),
            reserved_only: false,
        };
        let (g, _l) = r.register(a).unwrap();
        let t = Arc::clone(g.tunnel());
        assert_eq!(t.conn_limit.available_permits(), 2);
        assert!(t.request_limit.is_some());
        let mut b = req("a", HostRequest::Random, &root);
        b.limits.max_tunnels = Some(1);
        assert!(matches!(r.register(b), Err(RegistryError::TunnelLimit)));
        // A user cap above the default does not exceed conns_per_tunnel.
        let mut c = req("c", HostRequest::Random, &root);
        c.limits.max_conns_per_tunnel = Some(1000);
        let (g2, _l2) = r.register(c).unwrap();
        assert_eq!(g2.tunnel().conn_limit.available_permits(), 4);
        assert_eq!(r.list().len(), 2);
        assert!(r.get(&t.id).is_some() && r.get("nope").is_none());
        assert!(!r.kick("nope", "x"));
        assert!(r.kick(&t.id, "blocked"));
        assert!(!r.kick(&t.id, "again"));
        assert!(t.closed.is_cancelled());
        assert_eq!(t.kick_reason.get().map(String::as_str), Some("blocked"));
        assert_eq!(r.kick_user("c", "bye"), 1);
    }
}
