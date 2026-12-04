//! Local username/password sign-in primitives (ADMIN_PLAN 7b): Argon2id hashing and verifying,
//! the bootstrap hash file, and the per-username failure lockout. HTTP handling is in `auth`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;

use super::provider::Secret;

/// OWASP minimum for Argon2id: 19 MiB, 2 passes, 1 lane.
const MEM_KIB: u32 = 19_456;
const ITERATIONS: u32 = 2;
const PARALLELISM: u32 = 1;
/// A stored hash asking for more memory than this is refused (a hostile file could stall login).
const MAX_MEM_KIB: u32 = 1 << 20;

pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_FAILS: u32 = 5;
pub const LOCK_MS: i64 = 15 * 60 * 1000;
const MAX_TRACKED: usize = 10_000;

fn hasher() -> Result<Argon2<'static>, String> {
    let p = Params::new(MEM_KIB, ITERATIONS, PARALLELISM, None).map_err(|e| e.to_string())?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, p))
}

/// Argon2id PHC string of `password` with a fresh random salt.
pub fn hash_password(password: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let salt = SaltString::encode_b64(&salt).map_err(|e| e.to_string())?;
    hasher()?
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// Constant-time verify against a PHC string (parameters come from the string).
pub fn verify_phc(phc: &str, password: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// Checks that `phc` is Argon2id with sane parameters.
pub fn check_phc(phc: &str) -> Result<(), String> {
    let h = PasswordHash::new(phc).map_err(|e| format!("not a PHC hash: {e}"))?;
    if h.algorithm.as_str() != "argon2id" {
        return Err("hash must be argon2id".into());
    }
    let p = Params::try_from(&h).map_err(|e| format!("bad argon2 parameters: {e}"))?;
    if p.m_cost() > MAX_MEM_KIB {
        return Err("argon2 memory cost is unreasonably high".into());
    }
    Ok(())
}

/// Reads the bootstrap hash file (0600 or stricter, one PHC argon2id string).
pub fn load_hash_file(path: &Path) -> Result<String, String> {
    let s = Secret::load(path)?;
    let phc = s.expose().trim().to_owned();
    check_phc(&phc).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(phc)
}

struct Fail {
    count: u32,
    last: i64,
    locked_until: i64,
}

/// Local login state: the bootstrap hash, a dummy hash for unknown users, and lockouts.
pub(crate) struct LocalAuth {
    file_phc: Option<String>,
    dummy: String,
    verifies: AtomicU64,
    fails: Mutex<HashMap<String, Fail>>,
}

impl LocalAuth {
    pub(crate) fn new(file_phc: Option<String>) -> Result<Self, String> {
        let mut junk = [0u8; 18];
        rand::rngs::OsRng.fill_bytes(&mut junk);
        Ok(Self {
            file_phc,
            dummy: hash_password(&super::auth::b64url(&junk))?,
            verifies: AtomicU64::new(0),
            fails: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn file_phc(&self) -> Option<&str> {
        self.file_phc.as_deref()
    }

    /// Argon2 verifications run so far (a test hook: unknown users must cost one too).
    #[cfg(test)]
    pub(crate) fn verify_count(&self) -> u64 {
        self.verifies.load(Ordering::SeqCst)
    }

    /// Verifies `password` against `phc`; with `None` it burns the same work on a dummy hash
    /// and returns `false`, so an unknown user is not distinguishable by timing.
    pub(crate) async fn verify(&self, phc: Option<String>, password: String) -> bool {
        self.verifies.fetch_add(1, Ordering::SeqCst);
        let real = phc.is_some();
        let hash = phc.unwrap_or_else(|| self.dummy.clone());
        let ok = tokio::task::spawn_blocking(move || verify_phc(&hash, &password))
            .await
            .unwrap_or(false);
        ok && real
    }

    pub(crate) fn is_locked(&self, user: &str, now: i64) -> bool {
        self.fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(user)
            .is_some_and(|f| f.locked_until > now)
    }

    /// Counts a failure; returns `true` when this one tripped the lock. Old failures
    /// (idle for a whole lock period) are forgotten.
    pub(crate) fn record_failure(&self, user: &str, now: i64) -> bool {
        let mut m = self.fails.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_TRACKED && !m.contains_key(user) {
            m.retain(|_, f| f.locked_until > now || now - f.last < LOCK_MS);
            if m.len() >= MAX_TRACKED {
                let victim = m
                    .iter()
                    .find(|(_, f)| f.locked_until <= now)
                    .map(|(k, _)| k.clone());
                if let Some(k) = victim {
                    m.remove(&k);
                }
            }
        }
        let f = m.entry(user.to_owned()).or_insert(Fail {
            count: 0,
            last: now,
            locked_until: 0,
        });
        if now - f.last >= LOCK_MS || f.locked_until != 0 && f.locked_until <= now {
            f.count = 0;
            f.locked_until = 0;
        }
        f.last = now;
        f.count += 1;
        if f.count >= MAX_FAILS && f.locked_until <= now {
            f.locked_until = now + LOCK_MS;
            return true;
        }
        false
    }

    pub(crate) fn clear(&self, user: &str) {
        self.fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(user);
    }

    pub(crate) fn sweep(&self, now: i64) {
        self.fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, f| f.locked_until > now || now - f.last < LOCK_MS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verify_roundtrip_and_format() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{h}");
        assert!(verify_phc(&h, "correct horse battery"));
        assert!(!verify_phc(&h, "correct horse batterY"));
        assert!(!verify_phc("garbage", "x"));
        assert!(check_phc(&h).is_ok());
        assert!(check_phc(
            "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        )
        .is_err());
        assert!(check_phc(
            "$argon2id$v=19$m=4194304,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        )
        .is_err());
    }

    #[tokio::test]
    async fn unknown_user_still_costs_one_verify() {
        let l = LocalAuth::new(None).unwrap();
        assert!(!l.verify(None, "anything".into()).await);
        assert_eq!(l.verify_count(), 1);
        let h = hash_password("a-long-enough-pw").unwrap();
        assert!(l.verify(Some(h.clone()), "a-long-enough-pw".into()).await);
        assert!(!l.verify(Some(h), "nope".into()).await);
        assert_eq!(l.verify_count(), 3);
    }

    #[test]
    fn lockout_after_five_failures_expires_and_clears() {
        let l = LocalAuth::new(None).unwrap();
        for i in 0..4 {
            assert!(!l.record_failure("bob", i));
            assert!(!l.is_locked("bob", i));
        }
        assert!(l.record_failure("bob", 5), "fifth failure locks");
        assert!(l.is_locked("bob", 6));
        assert!(!l.is_locked("alice", 6));
        assert!(l.is_locked("bob", LOCK_MS));
        assert!(!l.is_locked("bob", 5 + LOCK_MS));
        // After the lock lapses the count starts over.
        assert!(!l.record_failure("bob", 5 + LOCK_MS));
        l.clear("bob");
        assert!(!l.is_locked("bob", 6));
        // Stale failures are forgotten.
        for i in 0..4 {
            l.record_failure("eve", i);
        }
        assert!(!l.record_failure("eve", 2 * LOCK_MS));
    }
}
