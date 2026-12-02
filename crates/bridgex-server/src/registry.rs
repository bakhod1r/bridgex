//! Tunnel registry, port allocator and RAII cleanup guard.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use bridgex_proto::{
    random_subdomain, validate_cname, validate_subdomain, ErrorCode, Protocol, ServerMsg,
    SubdomainError,
};
use dashmap::{mapref::entry::Entry, DashMap};
use rand::{rngs::OsRng, RngCore};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::auth::UserId;
use crate::tunnel::Tunnel;

const MAX_BIND_ATTEMPTS: usize = 16;
const MAX_RANDOM_HOST_ATTEMPTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("tunnel limit reached for user")]
    TunnelLimit,
    #[error("hostname already in use")]
    HostTaken,
    #[error("invalid subdomain: {0}")]
    InvalidSubdomain(#[from] SubdomainError),
    #[error("custom hostname must not be inside {0}")]
    CnameInsideDomain(String),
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
            Self::HostTaken => ErrorCode::SubdomainTaken,
            Self::InvalidSubdomain(_) | Self::CnameInsideDomain(_) | Self::HostForTcp => {
                ErrorCode::SubdomainInvalid
            }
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
    pub parent: &'a CancellationToken,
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
    pub private_bind_ip: IpAddr,
    pub private_ports: Arc<PortAllocator>,
    pub public_bind_ip: IpAddr,
    pub public_ports: Arc<PortAllocator>,
    pub tunnels_per_user: usize,
    pub conns_per_tunnel: usize,
    pub unpaired_per_tunnel: usize,
}

pub struct Registry {
    by_host: DashMap<String, Arc<Tunnel>>,
    by_id: DashMap<String, Arc<Tunnel>>,
    per_user: DashMap<UserId, usize>,
    private_ports: Arc<PortAllocator>,
    public_ports: Arc<PortAllocator>,
    domain: String,
    private_bind_ip: IpAddr,
    public_bind_ip: IpAddr,
    tunnels_per_user: usize,
    conns_per_tunnel: usize,
    unpaired_per_tunnel: usize,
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
            private_bind_ip: p.private_bind_ip,
            public_bind_ip: p.public_bind_ip,
            tunnels_per_user: p.tunnels_per_user,
            conns_per_tunnel: p.conns_per_tunnel,
            unpaired_per_tunnel: p.unpaired_per_tunnel,
        })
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
        Ok(match req {
            HostRequest::Random => Resolved::Random,
            HostRequest::Subdomain(s) => {
                validate_subdomain(s)?;
                Resolved::Fixed(format!("{s}.{}", self.domain))
            }
            HostRequest::Custom(h) => {
                validate_cname(h)?;
                if h == &self.domain || h.ends_with(&format!(".{}", self.domain)) {
                    return Err(RegistryError::CnameInsideDomain(self.domain.clone()));
                }
                Resolved::Fixed(h.clone())
            }
        })
    }

    fn acquire_slot(self: &Arc<Self>, user: &UserId) -> Result<UserSlot, RegistryError> {
        let mut count = self.per_user.entry(user.clone()).or_insert(0);
        if *count >= self.tunnels_per_user {
            return Err(RegistryError::TunnelLimit);
        }
        *count += 1;
        Ok(UserSlot {
            registry: Arc::clone(self),
            user: user.clone(),
        })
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
        let slot = self.acquire_slot(&req.user)?;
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
                Resolved::Random => format!("{}.{}", random_subdomain(), self.domain),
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
                conn_limit: Arc::new(Semaphore::new(self.conns_per_tunnel)),
                unpaired_limit: Arc::new(Semaphore::new(self.unpaired_per_tunnel)),
                cancel: req.parent.child_token(),
                closed: CancellationToken::new(),
            });
            if !is_tcp {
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
            private_bind_ip: ip,
            private_ports: PortAllocator::new(range.0, range.1),
            public_bind_ip: ip,
            public_ports: PortAllocator::new(0, 0),
            tunnels_per_user: limit,
            conns_per_tunnel: 4,
            unpaired_per_tunnel: 8,
        })
    }

    fn req<'a>(user: &str, host: HostRequest, parent: &'a CancellationToken) -> Registration<'a> {
        Registration {
            user: UserId::from(user),
            protocol: Protocol::Http,
            host,
            control_tx: mpsc::channel(4).0,
            parent,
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
            private_bind_ip: ip,
            private_ports: PortAllocator::new(0, 0),
            public_bind_ip: ip,
            public_ports: PortAllocator::new(46100, 46101),
            tunnels_per_user: 2,
            conns_per_tunnel: 4,
            unpaired_per_tunnel: 8,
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
        ] {
            let e = r.register(req("a", host, &root)).err().unwrap();
            assert_eq!(e.code(), ErrorCode::SubdomainInvalid);
        }
        assert_eq!(r.per_user.len(), 0);
    }
}
