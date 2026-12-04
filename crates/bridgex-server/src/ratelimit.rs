//! Per-IP token bucket for control connections (slows token brute forcing).

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Buckets idle this long are full again, so they can be forgotten.
const FULL_AFTER: Duration = Duration::from_secs(60);

/// Most buckets tracked at once; a new key is refused (fail closed) while the map is full.
const MAX_BUCKETS: usize = 100_000;

/// Map key for a client: IPv4 as is, IPv6 (IPv4-mapped unwrapped) truncated to its /64, so one
/// subnet cannot mint 2^64 fresh buckets.
#[must_use]
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(o))
        }
        v4 => v4,
    }
}

/// Counts live holders per client key (IPv6 on its /64); `cap == 0` means unlimited.
pub struct IpCounter {
    cap: usize,
    held: DashMap<IpAddr, usize>,
}

/// Releases one slot of an [`IpCounter`] on drop.
pub struct IpGuard {
    counter: Arc<IpCounter>,
    key: IpAddr,
}

impl IpCounter {
    #[must_use]
    pub fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cap,
            held: DashMap::new(),
        })
    }

    /// `None` when `ip` already holds `cap` slots.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<Option<IpGuard>> {
        if self.cap == 0 {
            return Some(None);
        }
        let key = ip_key(ip);
        let mut n = self.held.entry(key).or_insert(0);
        if *n >= self.cap {
            return None;
        }
        *n += 1;
        drop(n);
        Some(Some(IpGuard {
            counter: Arc::clone(self),
            key,
        }))
    }
}

impl Drop for IpGuard {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut e) = self.counter.held.entry(self.key) {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
            }
        }
    }
}

/// Token bucket for one tunnel's public HTTP requests (`users.requests_per_min`).
pub struct RequestBucket {
    per_minute: u32,
    state: std::sync::Mutex<(f64, Instant)>,
}

impl RequestBucket {
    #[must_use]
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            state: std::sync::Mutex::new((f64::from(per_minute), Instant::now())),
        }
    }

    /// `Ok` and one token spent, or `Err(retry_after_secs)` (at least 1).
    pub fn check(&self) -> Result<(), u64> {
        self.check_at(Instant::now())
    }

    pub(crate) fn check_at(&self, now: Instant) -> Result<(), u64> {
        let cap = f64::from(self.per_minute);
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elapsed = now.saturating_duration_since(st.1).as_secs_f64();
        st.0 = (st.0 + elapsed * cap / 60.0).min(cap);
        st.1 = now;
        if st.0 >= 1.0 {
            st.0 -= 1.0;
            Ok(())
        } else {
            let wait = (1.0 - st.0) * 60.0 / cap;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Err((wait.ceil() as u64).max(1))
        }
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Allows `per_minute` events per IP, with bursts up to `per_minute`.
pub struct RateLimiter {
    per_minute: u32,
    buckets: DashMap<IpAddr, Bucket>,
}

impl RateLimiter {
    /// `per_minute == 0` disables limiting.
    #[must_use]
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            buckets: DashMap::new(),
        }
    }

    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_at(ip, Instant::now())
    }

    pub(crate) fn check_at(&self, ip: IpAddr, now: Instant) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let ip = ip_key(ip);
        if self.buckets.len() >= MAX_BUCKETS && !self.buckets.contains_key(&ip) {
            return false;
        }
        let cap = f64::from(self.per_minute);
        let mut b = self.buckets.entry(ip).or_insert_with(|| Bucket {
            tokens: cap,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * cap / 60.0).min(cap);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Drop buckets that have fully refilled; keeps memory bounded by recent distinct IPs.
    pub fn sweep(&self) {
        self.sweep_at(Instant::now());
    }

    pub(crate) fn sweep_at(&self, now: Instant) {
        self.buckets
            .retain(|_, b| now.saturating_duration_since(b.last) < FULL_AFTER);
    }

    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn request_bucket_allows_burst_then_refuses_with_retry_after_and_refills() {
        let b = RequestBucket::new(60);
        let t0 = Instant::now();
        for _ in 0..60 {
            assert!(b.check_at(t0).is_ok());
        }
        assert_eq!(b.check_at(t0), Err(1));
        assert!(b.check_at(t0 + Duration::from_secs(2)).is_ok());
        let slow = RequestBucket::new(2);
        assert!(slow.check_at(t0).is_ok() && slow.check_at(t0).is_ok());
        assert_eq!(slow.check_at(t0), Err(30));
    }

    use super::*;

    #[test]
    fn burst_then_refill_and_isolation() {
        let rl = RateLimiter::new(3);
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let t0 = Instant::now();
        assert!((0..3).all(|_| rl.check_at(a, t0)));
        assert!(!rl.check_at(a, t0));
        assert!(rl.check_at(b, t0), "other IP unaffected");
        // 3/min = one token per 20 s.
        assert!(!rl.check_at(a, t0 + Duration::from_secs(10)));
        assert!(rl.check_at(a, t0 + Duration::from_secs(21)));
    }

    #[test]
    fn ipv6_in_one_slash_64_share_a_bucket() {
        let rl = RateLimiter::new(2);
        let t0 = Instant::now();
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(rl.check_at(a, t0));
        assert!(rl.check_at(b, t0));
        assert!(!rl.check_at(a, t0), "same /64 shares the bucket");
        assert!(rl.check_at(other, t0), "different /64 is independent");
        assert_eq!(rl.tracked(), 2);
        let m: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(ip_key(m), "10.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn ip_counter_caps_per_key_and_releases() {
        let c = IpCounter::new(2);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let g1 = c.try_acquire(a).unwrap();
        let _g2 = c.try_acquire(a).unwrap();
        assert!(c.try_acquire(a).is_none());
        assert!(c.try_acquire(b).is_some(), "other IP unaffected");
        drop(g1);
        assert!(c.try_acquire(a).is_some());
        assert!(IpCounter::new(0).try_acquire(a).is_some());
    }

    #[test]
    fn disabled_and_sweep() {
        let off = RateLimiter::new(0);
        let ip: IpAddr = "::1".parse().unwrap();
        assert!((0..100).all(|_| off.check(ip)));
        assert_eq!(off.tracked(), 0);
        let rl = RateLimiter::new(5);
        let t0 = Instant::now();
        rl.check_at(ip, t0);
        rl.sweep_at(t0 + Duration::from_secs(30));
        assert_eq!(rl.tracked(), 1);
        rl.sweep_at(t0 + Duration::from_secs(61));
        assert_eq!(rl.tracked(), 0);
    }
}
