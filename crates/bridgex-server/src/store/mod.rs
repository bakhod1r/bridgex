//! Optional SQLite state: schema migrations, a read pool and (in [`writer`]) the batched event
//! writer. Nothing here is on the tunnel hot path; request handling only ever calls
//! [`writer::EventSink::emit`], which never blocks.

pub mod admin;
pub mod audit;
pub mod backup;
pub mod local;
pub mod retention;
pub mod rollup;
pub mod rules;
pub mod stats;
pub mod users;
pub mod writer;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, OpenFlags};

/// The one place a client address becomes a persisted string. IPv4 keeps /24, IPv6 /48
/// (IPv4-mapped IPv6 is treated as IPv4); `Full` keeps it whole; `None` stores nothing.
pub fn truncate_ip(ip: std::net::IpAddr, mode: crate::config::IpMode) -> Option<String> {
    use crate::config::IpMode;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let ip = ip.to_canonical();
    match (mode, ip) {
        (IpMode::None, _) => None,
        (IpMode::Full, ip) => Some(ip.to_string()),
        (IpMode::Truncated, IpAddr::V4(v4)) => {
            let [a, b, c, _] = v4.octets();
            Some(Ipv4Addr::new(a, b, c, 0).to_string())
        }
        (IpMode::Truncated, IpAddr::V6(v6)) => {
            let s = v6.segments();
            Some(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0).to_string())
        }
    }
}

/// Database file name inside the state directory.
pub const DB_FILE: &str = "bridgex.db";
/// Read-only connections kept for the admin API.
pub const READ_POOL_SIZE: usize = 4;

/// Migration scripts; entry `i` upgrades the schema to `user_version = i + 1`.
const MIGRATIONS: &[&str] = &[
    include_str!("migrations/0001_init.sql"),
    include_str!("migrations/0002_audit_anchor.sql"),
    include_str!("migrations/0003_admin_auth.sql"),
    include_str!("migrations/0004_users_role.sql"),
    include_str!("migrations/0005_local_credentials.sql"),
    include_str!("migrations/0006_abuse_defaults.sql"),
];

/// Newest schema version this binary knows (`PRAGMA user_version` after all migrations).
pub fn schema_version() -> u32 {
    u32::try_from(MIGRATIONS.len()).unwrap_or(u32::MAX)
}

/// Store failures.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("state directory {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(
        "database schema version {found} is newer than this binary supports ({supported}); \
         upgrade bridgex-server or restore a backup (bridgex.db.pre-v<N>.bak)"
    )]
    NewerSchema { found: u32, supported: u32 },
    #[error("audit key: {0}")]
    AuditKey(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("blocking store task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

struct Inner {
    path: PathBuf,
    readers: Vec<Mutex<Connection>>,
    next: AtomicUsize,
}

/// Handle to the database. Cheap to clone.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

fn apply_pragmas(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; \
         PRAGMA busy_timeout=5000; PRAGMA temp_store=MEMORY;",
    )
}

fn user_version(conn: &Connection) -> rusqlite::Result<u32> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
}

/// Brings `conn` to the newest of `migrations`. Existing databases are copied to
/// `<db>.pre-v<N>.bak` first. Refuses databases newer than `migrations`.
fn migrate(conn: &mut Connection, db: &Path, migrations: &[&str]) -> Result<(), StoreError> {
    let current = user_version(conn)?;
    let latest = u32::try_from(migrations.len()).unwrap_or(u32::MAX);
    if current > latest {
        return Err(StoreError::NewerSchema {
            found: current,
            supported: latest,
        });
    }
    if current == latest {
        return Ok(());
    }
    if current > 0 {
        let mut name = db.as_os_str().to_owned();
        name.push(format!(".pre-v{current}.bak"));
        let backup = PathBuf::from(name);
        match std::fs::remove_file(&backup) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&backup)(e)),
        }
        conn.execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])?;
        restrict_file(&backup)?;
    }
    for (i, sql) in migrations.iter().enumerate().skip(current as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.execute_batch(&format!("PRAGMA user_version = {}", i + 1))?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(io_err(path))
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(unix)]
fn prepare_dir(dir: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io_err(dir))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io_err(dir))
}

#[cfg(not(unix))]
fn prepare_dir(dir: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(dir).map_err(io_err(dir))
}

impl Store {
    /// Opens (creating if needed) `<dir>/bridgex.db`, applies migrations and opens the read
    /// pool. Directory mode 0700, file mode 0600.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        Self::open_with(dir, MIGRATIONS)
    }

    fn open_with(dir: &Path, migrations: &[&str]) -> Result<Self, StoreError> {
        prepare_dir(dir)?;
        let path = dir.join(DB_FILE);
        let fresh = !path.exists();
        let mut conn = Connection::open(&path)?;
        restrict_file(&path)?;
        if fresh {
            // Only effective before the first table exists.
            conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL")?;
        }
        apply_pragmas(&conn)?;
        migrate(&mut conn, &path, migrations)?;
        drop(conn);

        let readers = (0..READ_POOL_SIZE)
            .map(|_| {
                let c = Connection::open_with_flags(
                    &path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                c.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
                Ok(Mutex::new(c))
            })
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Self {
            inner: Arc::new(Inner {
                path,
                readers,
                next: AtomicUsize::new(0),
            }),
        })
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// A fresh read-write connection (used by the writer thread and tests).
    pub fn writer_connection(&self) -> Result<Connection, StoreError> {
        let conn = Connection::open(&self.inner.path)?;
        apply_pragmas(&conn)?;
        Ok(conn)
    }

    /// Runs `f` on a pooled read-only connection on the blocking thread pool.
    pub async fn read<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, StoreError> + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let i = inner.next.fetch_add(1, Ordering::Relaxed) % inner.readers.len();
            let conn = inner.readers[i]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            f(&conn)
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(conn: &Connection, kind: &str) -> Vec<String> {
        let mut s = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%'")
            .unwrap();
        let rows = s.query_map([kind], |r| r.get::<_, String>(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    #[test]
    fn fresh_db_has_full_schema() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let conn = store.writer_connection().unwrap();
        assert_eq!(user_version(&conn).unwrap(), 6);
        let tables = names(&conn, "table");
        for t in [
            "users",
            "api_tokens",
            "reserved_subdomains",
            "ip_blocks",
            "abuse_rules",
            "tunnel_sessions",
            "request_log",
            "usage_minute",
            "usage_hour",
            "audit_log",
            "admin_sessions",
            "admin_identities",
            "meta",
        ] {
            assert!(tables.iter().any(|n| n == t), "missing table {t}");
        }
        let indexes = names(&conn, "index");
        for i in [
            "users_status",
            "request_log_ts",
            "usage_minute_user",
            "usage_hour_user",
            "audit_ts",
        ] {
            assert!(indexes.iter().any(|n| n == i), "missing index {i}");
        }
        let triggers = names(&conn, "trigger");
        assert!(triggers.contains(&"audit_no_update".to_owned()));
        assert!(triggers.contains(&"audit_no_delete".to_owned()));
        let av: i64 = conn
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .unwrap();
        assert_eq!(av, 2, "incremental");
        let jm: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(jm, "wal");
        // No backup for a fresh DB.
        assert!(!dir.path().join("bridgex.db.pre-v0.bak").exists());
    }

    #[cfg(unix)]
    #[test]
    fn permissions_are_restrictive() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("state");
        let store = Store::open(&sub).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&sub), 0o700);
        assert_eq!(mode(store.path()), 0o600);
    }

    #[test]
    fn reopen_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        Store::open(dir.path()).unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(
            user_version(&store.writer_connection().unwrap()).unwrap(),
            6
        );
        assert!(!dir.path().join("bridgex.db.pre-v1.bak").exists());
    }

    #[test]
    fn newer_db_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store
            .writer_connection()
            .unwrap()
            .execute_batch("PRAGMA user_version = 99")
            .unwrap();
        drop(store);
        let err = Store::open(dir.path()).err().expect("must refuse");
        assert!(matches!(
            err,
            StoreError::NewerSchema {
                found: 99,
                supported: 6
            }
        ));
        assert!(err.to_string().contains("newer"));
    }

    #[test]
    fn upgrade_backs_up_and_applies_new_migration() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store
            .writer_connection()
            .unwrap()
            .execute("INSERT INTO meta VALUES ('k','v')", [])
            .unwrap();
        drop(store);
        let v7 = [
            MIGRATIONS[0],
            MIGRATIONS[1],
            MIGRATIONS[2],
            MIGRATIONS[3],
            MIGRATIONS[4],
            MIGRATIONS[5],
            "CREATE TABLE extra (x INTEGER);",
        ];
        let store = Store::open_with(dir.path(), &v7).unwrap();
        let conn = store.writer_connection().unwrap();
        assert_eq!(user_version(&conn).unwrap(), 7);
        assert!(names(&conn, "table").contains(&"extra".to_owned()));
        let bak = Connection::open(dir.path().join("bridgex.db.pre-v6.bak")).unwrap();
        assert_eq!(user_version(&bak).unwrap(), 6);
        let v: String = bak
            .query_row("SELECT v FROM meta WHERE k='k'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, "v", "backup holds pre-migration data");
        assert!(names(&bak, "table").iter().all(|n| n != "extra"));
    }

    #[test]
    fn stale_backup_is_replaced_and_failed_migration_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        Store::open(dir.path()).unwrap();
        std::fs::write(dir.path().join("bridgex.db.pre-v6.bak"), b"stale").unwrap();
        let bad = [
            MIGRATIONS[0],
            MIGRATIONS[1],
            MIGRATIONS[2],
            MIGRATIONS[3],
            MIGRATIONS[4],
            MIGRATIONS[5],
            "CREATE TABLE ok (x); THIS IS NOT SQL;",
        ];
        assert!(Store::open_with(dir.path(), &bad).is_err());
        let conn = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        assert_eq!(user_version(&conn).unwrap(), 6);
        assert!(!names(&conn, "table").contains(&"ok".to_owned()));
        let bak = Connection::open(dir.path().join("bridgex.db.pre-v6.bak")).unwrap();
        assert_eq!(
            user_version(&bak).unwrap(),
            6,
            "stale file replaced by real backup"
        );
    }

    #[test]
    fn io_error_when_dir_is_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let err = Store::open(&file.join("sub")).err().unwrap();
        assert!(matches!(err, StoreError::Io { .. }));
        assert!(err.to_string().contains("state directory"));
    }

    #[tokio::test]
    async fn read_pool_round_robins_and_sees_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store
            .writer_connection()
            .unwrap()
            .execute("INSERT INTO meta VALUES ('a','1')", [])
            .unwrap();
        for _ in 0..(READ_POOL_SIZE * 2) {
            let n = store
                .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM meta", [], |r| r.get::<_, i64>(0))?))
                .await
                .unwrap();
            assert_eq!(n, 3, "2 anchor rows + inserted");
        }
        let err = store
            .read(|c| Ok(c.execute("INSERT INTO meta VALUES ('b','2')", [])?))
            .await;
        assert!(err.is_err(), "pool connections are read-only");
    }

    #[test]
    fn v1_database_upgrades_and_old_chain_still_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_with(dir.path(), &MIGRATIONS[..1]).unwrap();
        let conn = store.writer_connection().unwrap();
        assert_eq!(user_version(&conn).unwrap(), 1);
        // Pre-upgrade rows, written without any anchor, exactly as the old code did.
        let d = serde_json::json!({});
        let e = audit::AuditEntry {
            actor: "a",
            action: "b",
            target: None,
            details: &d,
            ip: None,
        };
        audit::append(&conn, None, 1, &e).unwrap();
        audit::append(&conn, None, 2, &e).unwrap();
        conn.execute("DELETE FROM meta WHERE k LIKE 'audit_anchor%'", [])
            .unwrap();
        drop((conn, store));
        let store = Store::open(dir.path()).unwrap();
        let conn = store.writer_connection().unwrap();
        assert_eq!(user_version(&conn).unwrap(), 6);
        assert!(dir.path().join("bridgex.db.pre-v1.bak").exists());
        let rep = audit::verify_chain(&conn, None).unwrap();
        assert!(rep.ok() && rep.rows == 2);
        // Re-running the migration changes nothing.
        conn.execute_batch(MIGRATIONS[1]).unwrap();
        assert!(audit::verify_chain(&conn, None).unwrap().ok());
    }
}

#[cfg(test)]
mod truncate_tests {
    use super::truncate_ip;
    use crate::config::IpMode;

    #[test]
    fn truncates_per_mode() {
        let t = |ip: &str, m| truncate_ip(ip.parse().unwrap(), m);
        assert_eq!(
            t("203.0.113.77", IpMode::Truncated).as_deref(),
            Some("203.0.113.0")
        );
        assert_eq!(
            t("2001:db8:abcd:1234:5678::1", IpMode::Truncated).as_deref(),
            Some("2001:db8:abcd::")
        );
        assert_eq!(
            t("::ffff:198.51.100.9", IpMode::Truncated).as_deref(),
            Some("198.51.100.0")
        );
        assert_eq!(t("::1", IpMode::Truncated).as_deref(), Some("::"));
        assert_eq!(
            t("203.0.113.77", IpMode::Full).as_deref(),
            Some("203.0.113.77")
        );
        assert_eq!(
            t("2001:db8::5", IpMode::Full).as_deref(),
            Some("2001:db8::5")
        );
        assert_eq!(t("203.0.113.77", IpMode::None), None);
    }

    #[test]
    fn none_parses_from_toml() {
        let c: crate::config::RequestLogConfig = toml::from_str("ip_mode = \"none\"").unwrap();
        assert_eq!(c.ip_mode, IpMode::None);
        assert!(
            toml::from_str::<crate::config::RequestLogConfig>("ip_mode = \"truncate\"").is_err()
        );
    }
}
