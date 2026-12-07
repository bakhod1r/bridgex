//! A live tunnel and its pending-connection table.

use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use bridgex_proto::{Protocol, ServerMsg};
use dashmap::{mapref::entry::Entry, DashMap};
use rand::{rngs::OsRng, RngCore};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::auth::UserId;
use crate::pending::PendingConn;
use crate::ratelimit::{IpCounter, IpGuard};

/// Live counters of a tunnel; `bytes_*` are fed only when `[state]` is configured.
#[derive(Debug, Default)]
pub struct TunnelStats {
    pub conns: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

pub struct Tunnel {
    pub id: String,
    pub user: UserId,
    pub hostname: String,
    pub protocol: Protocol,
    pub private_port: u16,
    /// Public listener port; `Some` only for TCP tunnels.
    pub public_port: Option<u16>,
    /// Feeds the single writer task that owns the control socket's write half.
    pub control_tx: mpsc::Sender<ServerMsg>,
    pub pending: DashMap<u64, PendingConn>,
    pub conn_limit: Arc<Semaphore>,
    /// Peer IP of the control connection; its data sockets get their own reserved cap.
    pub control_ip: IpAddr,
    /// Bounds data-port sockets from other IPs that have not completed pairing yet.
    pub unpaired_limit: Arc<Semaphore>,
    /// Same bound for sockets from `control_ip`, so strangers cannot starve the real client.
    pub control_unpaired_limit: Arc<Semaphore>,
    /// Per-source-IP (IPv6: /64) sub-cap on unpaired sockets from other IPs.
    pub unpaired_per_ip: Arc<IpCounter>,
    /// Drop data sockets from any IP but `control_ip` before the handshake.
    pub pair_control_only: bool,
    /// Per-visitor-IP (IPv6: /64) cap on public connections to this tunnel.
    pub public_per_ip: Arc<IpCounter>,
    /// Stops acceptors; child of the global shutdown token.
    pub cancel: CancellationToken,
    /// Kills spliced connections; cancelled only when the tunnel is gone.
    pub closed: CancellationToken,
    /// Unix milliseconds when the tunnel was registered.
    pub opened_at: i64,
    pub stats: TunnelStats,
    /// Per-user public request rate limit (`users.requests_per_min`); `None` = off.
    pub request_limit: Option<crate::ratelimit::RequestBucket>,
    /// Set (once) when an admin or a block ended the tunnel; drives `close_reason = 'kicked'`.
    pub kick_reason: std::sync::OnceLock<String>,
    /// Unix milliseconds until which new public connections are refused (admin pause);
    /// `0` = not paused. Expiry is checked lazily, so a pause lifts itself.
    pub paused_until: AtomicI64,
}

/// Current unix time in milliseconds.
pub(crate) fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Slot held by a data socket until it pairs or dies.
pub struct DataSlot {
    _permit: OwnedSemaphorePermit,
    _ip: Option<IpGuard>,
    /// Socket is not from the control IP (gets the short deadline).
    pub foreign: bool,
}

impl Tunnel {
    /// Admission for a data socket from `ip`: control-IP sockets use a reserved semaphore,
    /// others a separate one plus a per-IP sub-cap. `None` means close at once.
    pub fn admit_data(&self, ip: IpAddr) -> Option<DataSlot> {
        if ip.to_canonical() == self.control_ip.to_canonical() {
            let permit = Arc::clone(&self.control_unpaired_limit)
                .try_acquire_owned()
                .ok()?;
            return Some(DataSlot {
                _permit: permit,
                _ip: None,
                foreign: false,
            });
        }
        if self.pair_control_only {
            return None;
        }
        let guard = self.unpaired_per_ip.try_acquire(ip)?;
        let permit = Arc::clone(&self.unpaired_limit).try_acquire_owned().ok()?;
        Some(DataSlot {
            _permit: permit,
            _ip: guard,
            foreign: true,
        })
    }

    /// Ends the tunnel on behalf of an admin: tells the client why, then closes. `false` when it
    /// was already kicked.
    pub fn kick(&self, reason: &str) -> bool {
        if self.kick_reason.set(reason.to_owned()).is_err() {
            return false;
        }
        let _ = self.control_tx.try_send(ServerMsg::Shutdown {
            reason: reason.to_owned(),
            retry_after_secs: 5,
        });
        self.close();
        true
    }

    /// Refuses new public connections until `until_ms` (unix ms).
    pub fn pause_until(&self, until_ms: i64) {
        self.paused_until.store(until_ms.max(1), Ordering::SeqCst);
    }

    /// Lifts a pause; `true` when the tunnel was paused.
    pub fn resume(&self) -> bool {
        self.paused_until.swap(0, Ordering::SeqCst) > unix_ms()
    }

    /// End of the active pause (unix ms), or `None` when not paused (or the pause ran out).
    pub fn paused(&self) -> Option<i64> {
        let until = self.paused_until.load(Ordering::SeqCst);
        (until > unix_ms()).then_some(until)
    }

    /// Whole seconds (at least 1) until an active pause ends.
    pub fn pause_retry_secs(&self) -> Option<u64> {
        let left = self.paused()? - unix_ms();
        Some(u64::try_from(left).unwrap_or(0).div_ceil(1000).max(1))
    }

    pub(crate) fn close(&self) {
        self.cancel.cancel();
        self.closed.cancel();
    }

    /// Store a pending connection under a fresh random single-use id.
    pub fn add_pending(&self, conn: PendingConn) -> u64 {
        loop {
            let id = OsRng.next_u64();
            match self.pending.entry(id) {
                Entry::Vacant(v) => {
                    v.insert(conn);
                    return id;
                }
                Entry::Occupied(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel(cap: usize, per_ip: usize, control_only: bool) -> Tunnel {
        Tunnel {
            id: "t".into(),
            user: UserId::from("u"),
            hostname: "h".into(),
            protocol: Protocol::Http,
            private_port: 0,
            public_port: None,
            control_tx: mpsc::channel(1).0,
            pending: DashMap::new(),
            conn_limit: Arc::new(Semaphore::new(1)),
            control_ip: "10.0.0.1".parse().unwrap(),
            unpaired_limit: Arc::new(Semaphore::new(cap)),
            control_unpaired_limit: Arc::new(Semaphore::new(cap)),
            unpaired_per_ip: IpCounter::new(per_ip),
            pair_control_only: control_only,
            public_per_ip: IpCounter::new(0),
            cancel: CancellationToken::new(),
            closed: CancellationToken::new(),
            opened_at: 0,
            stats: TunnelStats::default(),
            request_limit: None,
            kick_reason: std::sync::OnceLock::new(),
            paused_until: AtomicI64::new(0),
        }
    }

    #[test]
    fn pause_lifts_itself_and_by_resume() {
        let t = tunnel(1, 0, false);
        assert!(t.paused().is_none() && !t.resume());
        t.pause_until(unix_ms() + 60_000);
        assert!(t.paused().is_some());
        assert!((1..=60).contains(&t.pause_retry_secs().unwrap()));
        assert!(t.resume());
        assert!(t.paused().is_none() && t.pause_retry_secs().is_none());
        t.pause_until(unix_ms() - 1);
        assert!(t.paused().is_none(), "an elapsed pause is no pause");
    }

    #[test]
    fn idle_foreign_sockets_do_not_block_the_control_ip() {
        let cap = 8;
        let t = tunnel(cap, 0, false);
        let foreign: IpAddr = "203.0.113.7".parse().unwrap();
        let control: IpAddr = "10.0.0.1".parse().unwrap();
        // 2x cap foreign sockets: only `cap` are admitted, the rest are refused.
        let held: Vec<_> = (0..cap * 2).filter_map(|_| t.admit_data(foreign)).collect();
        assert_eq!(held.len(), cap);
        assert!(t.admit_data(foreign).is_none());
        let slot = t.admit_data(control).expect("control IP keeps its reserve");
        assert!(!slot.foreign);
    }

    #[test]
    fn foreign_ips_are_capped_individually_and_can_be_refused_outright() {
        let t = tunnel(100, 2, false);
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let b: IpAddr = "203.0.113.8".parse().unwrap();
        let _a: Vec<_> = (0..5).filter_map(|_| t.admit_data(a)).collect();
        assert_eq!(_a.len(), 2);
        assert!(t.admit_data(b).is_some(), "other IP still admitted");
        let t = tunnel(100, 2, true);
        assert!(t.admit_data(a).is_none());
        assert!(t.admit_data("10.0.0.1".parse().unwrap()).is_some());
    }
}
