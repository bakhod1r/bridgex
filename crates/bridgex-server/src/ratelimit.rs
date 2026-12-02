//! Per-IP token bucket for control connections (slows token brute forcing).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Buckets idle this long are full again, so they can be forgotten.
const FULL_AFTER: Duration = Duration::from_secs(60);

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
