//! Token-file authenticator: stores SHA-256 hashes, compares in constant time, and can be
//! reloaded at runtime (`SIGHUP`) without dropping the previous set on error.

use std::collections::HashSet;
use std::fs::File as FsFile;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use tokio_util::sync::CancellationToken;

use super::{AuthError, Authenticator, UserId, VerifyFuture, MAX_TOKEN_LEN};

/// Refuse token files larger than this; a legitimate file is a few lines per user.
pub const MAX_FILE_BYTES: u64 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum TokenFileError {
    #[error("cannot read tokens file {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("tokens file {path} is larger than {MAX_FILE_BYTES} bytes")]
    TooLarge { path: PathBuf },
    #[error("tokens file {path} is writable by group/others (mode {mode:o}); chmod go-w it")]
    Permissions { path: PathBuf, mode: u32 },
    #[error("cannot parse tokens file: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("user {user:?}: token_sha256 must be 64 hex characters")]
    BadHash { user: String },
    #[error("user {user:?}: token_sha256 is the hash of the well-known example token \"secret\"; generate a new token (openssl rand -hex 24) and hash it with shasum -a 256")]
    ExampleToken { user: String },
    #[error("a user entry has an empty id")]
    EmptyUser,
    #[error("user id {user:?} must not contain ':' (reserved for provider:subject identities)")]
    ColonInUser { user: String },
    #[error("duplicate user id {user:?}")]
    DuplicateUser { user: String },
    #[error("users {first:?} and {second:?} share the same token_sha256")]
    DuplicateToken { first: String, second: String },
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    user: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    token_sha256: String,
    /// May use the loopback admin API (consumed from phase A6 on). Old binaries reject this key.
    #[serde(default)]
    admin: bool,
}

/// True when group or others have any access (`mode & 0o077 != 0`).
#[cfg(unix)]
fn mode_is_loose(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// `[[user]] id = "alice" token_sha256 = "<hex>"` file backed authenticator (immutable set).
#[derive(Debug)]
pub struct TokenFileAuth {
    users: Vec<(UserId, [u8; 32])>,
    admins: Vec<UserId>,
}

impl TokenFileAuth {
    pub fn from_toml_str(text: &str) -> Result<Self, TokenFileError> {
        let file: File = toml::from_str(text)?;
        let mut ids = HashSet::new();
        let mut users: Vec<(UserId, [u8; 32])> = Vec::with_capacity(file.user.len());
        let mut admins = Vec::new();
        for e in file.user {
            let id = e.id.trim();
            if id.is_empty() {
                return Err(TokenFileError::EmptyUser);
            }
            if id.contains(':') {
                return Err(TokenFileError::ColonInUser {
                    user: id.to_owned(),
                });
            }
            if !ids.insert(id.to_owned()) {
                return Err(TokenFileError::DuplicateUser {
                    user: id.to_owned(),
                });
            }
            let mut hash = [0u8; 32];
            if hex::decode_to_slice(e.token_sha256.trim(), &mut hash).is_err() {
                return Err(TokenFileError::BadHash {
                    user: id.to_owned(),
                });
            }
            if hash == Sha256::digest(b"secret").as_slice() {
                return Err(TokenFileError::ExampleToken {
                    user: id.to_owned(),
                });
            }
            if let Some((other, _)) = users.iter().find(|(_, h)| *h == hash) {
                return Err(TokenFileError::DuplicateToken {
                    first: other.to_string(),
                    second: id.to_owned(),
                });
            }
            if e.admin {
                admins.push(UserId::from(id));
            }
            users.push((UserId::from(id), hash));
        }
        Ok(Self { users, admins })
    }

    /// Read a token file. Rejects oversized files and (on unix) files that group/others can
    /// modify, since whoever can edit it can mint access.
    pub fn from_file(path: &Path) -> Result<Self, TokenFileError> {
        let read_err = |source| TokenFileError::Read {
            path: path.to_owned(),
            source,
        };
        let file = FsFile::open(path).map_err(read_err)?;
        let meta = file.metadata().map_err(read_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o022 != 0 {
                return Err(TokenFileError::Permissions {
                    path: path.to_owned(),
                    mode,
                });
            }
            if mode_is_loose(mode) {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{mode:o}"),
                    "token file is group/world readable; chmod 600 it"
                );
            }
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(TokenFileError::TooLarge {
                path: path.to_owned(),
            });
        }
        let mut text = String::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(read_err)?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err(TokenFileError::TooLarge {
                path: path.to_owned(),
            });
        }
        Self::from_toml_str(&text)
    }

    /// Users flagged `admin = true` in the file.
    pub fn admin_ids(&self) -> &[UserId] {
        &self.admins
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    fn lookup(&self, token: &str) -> Option<UserId> {
        if token.is_empty() || token.len() > MAX_TOKEN_LEN {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // Visit every entry so timing does not reveal which (if any) matched.
        let mut found: Option<&UserId> = None;
        let mut hit = Choice::from(0);
        for (id, hash) in &self.users {
            let eq = hash.ct_eq(&digest);
            if bool::from(eq) {
                found = Some(id);
            }
            hit |= eq;
        }
        if bool::from(hit) {
            found.cloned()
        } else {
            None
        }
    }
}

impl Authenticator for TokenFileAuth {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(async move { self.lookup(token).ok_or(AuthError::InvalidToken) })
    }
}

/// Token file that can be swapped atomically. A failed reload keeps the previous set.
#[derive(Debug)]
pub struct ReloadableTokenAuth {
    path: PathBuf,
    current: RwLock<Arc<TokenFileAuth>>,
}

impl ReloadableTokenAuth {
    /// Load the file once; startup fails if it is invalid.
    pub fn load(path: impl Into<PathBuf>) -> Result<Arc<Self>, TokenFileError> {
        let path = path.into();
        let initial = TokenFileAuth::from_file(&path)?;
        Ok(Arc::new(Self {
            path,
            current: RwLock::new(Arc::new(initial)),
        }))
    }

    /// Current immutable snapshot (the lock is held only for the clone).
    pub fn snapshot(&self) -> Arc<TokenFileAuth> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Re-read the file; on success swap it in and return the new user count.
    pub async fn reload(&self) -> Result<usize, TokenFileError> {
        let path = self.path.clone();
        let fresh = tokio::task::spawn_blocking(move || TokenFileAuth::from_file(&path))
            .await
            .map_err(|e| TokenFileError::Read {
                path: self.path.clone(),
                source: io::Error::other(e),
            })??;
        let n = fresh.len();
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(fresh);
        Ok(n)
    }

    /// Reload on every `SIGHUP` until `shutdown`. No-op task on non-unix targets.
    pub fn spawn_sighup_reload(
        self: &Arc<Self>,
        shutdown: CancellationToken,
    ) -> io::Result<tokio::task::JoinHandle<()>> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            // Register synchronously so a signal sent right after return is not lost.
            let mut hup = signal(SignalKind::hangup())?;
            let this = Arc::clone(self);
            Ok(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = shutdown.cancelled() => return,
                        got = hup.recv() => {
                            if got.is_none() {
                                return;
                            }
                            match this.reload().await {
                                Ok(n) => tracing::info!(users = n, "token file reloaded"),
                                Err(e) => tracing::error!(
                                    error = %e,
                                    "token file reload failed; keeping previous tokens"
                                ),
                            }
                        }
                    }
                }
            }))
        }
        #[cfg(not(unix))]
        {
            let _ = (self, shutdown);
            Ok(tokio::spawn(async {}))
        }
    }
}

impl Authenticator for ReloadableTokenAuth {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        let snap = self.snapshot();
        Box::pin(async move { snap.lookup(token).ok_or(AuthError::InvalidToken) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, token: &str) -> String {
        let h = hex::encode(Sha256::digest(token.as_bytes()));
        format!("[[user]]\nid = \"{id}\"\ntoken_sha256 = \"{h}\"\n")
    }

    fn auth() -> TokenFileAuth {
        TokenFileAuth::from_toml_str(&entry("alice", "test-token")).unwrap()
    }

    #[tokio::test]
    async fn verifies_known_and_rejects_unknown() {
        let a = auth();
        assert_eq!(a.verify("test-token").await.unwrap().as_str(), "alice");
        assert!(matches!(
            a.verify("nope").await,
            Err(AuthError::InvalidToken)
        ));
        assert!(a.verify("").await.is_err());
        assert!(a.verify(&"x".repeat(MAX_TOKEN_LEN + 1)).await.is_err());
    }

    #[test]
    fn bad_hash_rejected() {
        let err =
            TokenFileAuth::from_toml_str("[[user]]\nid=\"a\"\ntoken_sha256=\"zz\"").unwrap_err();
        assert!(matches!(err, TokenFileError::BadHash { .. }));
    }

    #[test]
    fn duplicates_and_empty_ids_rejected() {
        let dup_user = format!("{}{}", entry("a", "x"), entry("a", "y"));
        assert!(matches!(
            TokenFileAuth::from_toml_str(&dup_user),
            Err(TokenFileError::DuplicateUser { .. })
        ));
        let dup_tok = format!("{}{}", entry("a", "x"), entry("b", "x"));
        assert!(matches!(
            TokenFileAuth::from_toml_str(&dup_tok),
            Err(TokenFileError::DuplicateToken { .. })
        ));
        assert!(matches!(
            TokenFileAuth::from_toml_str(&entry("github:alice", "x")),
            Err(TokenFileError::ColonInUser { .. })
        ));
        assert!(matches!(
            TokenFileAuth::from_toml_str(&entry("  ", "x")),
            Err(TokenFileError::EmptyUser)
        ));
        assert!(
            TokenFileAuth::from_toml_str("[[user]]\nid=\"a\"\ntoken_sha256=\"\"\nextra=1").is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_file_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        std::fs::write(&path, entry("a", "x")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            TokenFileAuth::from_file(&path),
            Err(TokenFileError::Permissions { .. })
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(TokenFileAuth::from_file(&path).unwrap().len(), 1);
    }

    #[test]
    fn placeholder_hash_is_bad_hash() {
        let err = TokenFileAuth::from_toml_str(
            "[[user]]\nid=\"a\"\ntoken_sha256=\"REPLACE_WITH_SHA256_OF_YOUR_TOKEN\"",
        )
        .unwrap_err();
        assert!(matches!(err, TokenFileError::BadHash { .. }));
    }

    #[test]
    fn example_secret_hash_refused() {
        let err = TokenFileAuth::from_toml_str(&entry("alice", "secret")).unwrap_err();
        assert!(matches!(err, TokenFileError::ExampleToken { .. }));
        let msg = err.to_string();
        assert!(
            msg.contains("alice") && msg.contains("generate a new token"),
            "{msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn group_readable_file_loads_but_is_loose() {
        use std::os::unix::fs::PermissionsExt;
        assert!(mode_is_loose(0o644));
        assert!(!mode_is_loose(0o600));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        std::fs::write(&path, entry("a", "x")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(TokenFileAuth::from_file(&path).unwrap().len(), 1);
    }

    #[test]
    fn oversized_file_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        std::fs::write(&path, "#".repeat(MAX_FILE_BYTES as usize + 1)).unwrap();
        assert!(matches!(
            TokenFileAuth::from_file(&path),
            Err(TokenFileError::TooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn reload_swaps_and_failure_keeps_old() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        std::fs::write(&path, entry("alice", "one")).unwrap();
        let a = ReloadableTokenAuth::load(&path).unwrap();
        assert!(a.verify("one").await.is_ok());

        std::fs::write(&path, entry("bob", "two")).unwrap();
        assert_eq!(a.reload().await.unwrap(), 1);
        assert!(a.verify("one").await.is_err());
        assert_eq!(a.verify("two").await.unwrap().as_str(), "bob");

        std::fs::write(&path, "not toml [[").unwrap();
        assert!(a.reload().await.is_err());
        assert_eq!(a.verify("two").await.unwrap().as_str(), "bob");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sighup_triggers_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        std::fs::write(&path, entry("alice", "one")).unwrap();
        let a = ReloadableTokenAuth::load(&path).unwrap();
        let stop = CancellationToken::new();
        let task = a.spawn_sighup_reload(stop.clone()).unwrap();

        std::fs::write(&path, entry("bob", "two")).unwrap();
        let status = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while a.verify("two").await.is_err() {
            assert!(tokio::time::Instant::now() < deadline, "reload not seen");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        stop.cancel();
        task.await.unwrap();
    }

    #[test]
    fn empty_file_has_no_users() {
        let a = TokenFileAuth::from_toml_str("").unwrap();
        assert!(a.admin_ids().is_empty());
        assert!(a.is_empty());
        assert_eq!(a.len(), 0);
        assert!(!auth().is_empty());
    }

    /// A file whose reported size is small but whose content is huge (here a FIFO) must still
    /// be refused after reading.
    #[cfg(unix)]
    #[test]
    fn content_larger_than_reported_size_is_rejected() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo.toml");
        let ok = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return; // no mkfifo on this host
        }
        let wpath = path.clone();
        let writer = std::thread::spawn(move || {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(wpath) {
                let chunk = vec![b'#'; 64 * 1024];
                // The reader stops after MAX_FILE_BYTES + 1, so a broken pipe ends this.
                for _ in 0..(MAX_FILE_BYTES as usize / chunk.len() + 4) {
                    if f.write_all(&chunk).is_err() {
                        break;
                    }
                }
            }
        });
        let res = TokenFileAuth::from_file(&path);
        assert!(
            matches!(res, Err(TokenFileError::TooLarge { .. })),
            "{res:?}"
        );
        writer.join().unwrap();
    }

    #[test]
    fn missing_file_is_read_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = TokenFileAuth::from_file(&dir.path().join("nope")).unwrap_err();
        assert!(matches!(err, TokenFileError::Read { .. }), "{err:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sighup_with_broken_file_keeps_old_tokens_then_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        std::fs::write(&path, entry("alice", "one")).unwrap();
        let a = ReloadableTokenAuth::load(&path).unwrap();
        let stop = CancellationToken::new();
        let task = a.spawn_sighup_reload(stop.clone()).unwrap();
        let hup = || {
            let status = std::process::Command::new("kill")
                .args(["-HUP", &std::process::id().to_string()])
                .status()
                .unwrap();
            assert!(status.success());
        };

        std::fs::write(&path, "broken [[").unwrap();
        hup();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(a.verify("one").await.unwrap().as_str(), "alice");

        std::fs::write(&path, entry("bob", "two")).unwrap();
        hup();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while a.verify("two").await.is_err() {
            assert!(tokio::time::Instant::now() < deadline, "reload not seen");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(a.verify("one").await.is_err());
        stop.cancel();
        task.await.unwrap();
    }

    #[test]
    fn admin_flag_defaults_off_and_is_collected() {
        let text = format!(
            "{}{}admin = true\n{}admin = false\n",
            entry("alice", "a"),
            entry("root", "r"),
            entry("bob", "b")
        );
        let a = TokenFileAuth::from_toml_str(&text).unwrap();
        assert_eq!(a.len(), 3);
        assert_eq!(a.admin_ids(), [UserId::from("root")]);
        assert!(TokenFileAuth::from_toml_str(&entry("x", "y"))
            .unwrap()
            .admin_ids()
            .is_empty());
        let bad = format!("{}admin = \"yes\"\n", entry("x", "y"));
        assert!(TokenFileAuth::from_toml_str(&bad).is_err());
    }
}
