//! Online backup and restore verification of the SQLite state database.
//!
//! `backup` uses `VACUUM INTO`, which runs inside one read transaction: the copy is a
//! consistent snapshot (the audit rows and the `meta` anchor always match) and it is safe
//! while the server writes. `restore_check` never modifies the file.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use super::audit::{self, AuditKey};
use super::{schema_version, StoreError};

/// What a backup or a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbReport {
    pub schema_version: u32,
    pub audit_rows: u64,
}

fn open_ro(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    Ok(conn)
}

fn version(conn: &Connection) -> Result<u32, StoreError> {
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

#[cfg(unix)]
fn create_private(dest: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest)
        .map(drop)
}

#[cfg(not(unix))]
fn create_private(dest: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map(drop)
}

/// Copies the database `src` to a new file `dest` (mode 0600, never overwritten) and verifies
/// the copy. The copy is removed again if anything fails.
pub fn backup(src: &Path, dest: &Path, key: Option<&AuditKey>) -> Result<DbReport, StoreError> {
    if !src.is_file() {
        return Err(StoreError::Invalid(format!(
            "database {} does not exist",
            src.display()
        )));
    }
    create_private(dest).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            StoreError::Conflict(format!(
                "{} already exists; refusing to overwrite",
                dest.display()
            ))
        } else {
            StoreError::Io {
                path: dest.to_owned(),
                source: e,
            }
        }
    })?;
    let result = (|| {
        let conn = open_ro(src)?;
        conn.execute("VACUUM INTO ?1", [dest.to_string_lossy().as_ref()])?;
        drop(conn);
        restore_check(dest, key)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    result
}

/// Opens `file` read-only and checks it: `PRAGMA integrity_check`, schema version not newer
/// than this binary, and the audit chain (including the anchor).
pub fn restore_check(file: &Path, key: Option<&AuditKey>) -> Result<DbReport, StoreError> {
    if !file.is_file() {
        return Err(StoreError::Invalid(format!(
            "{} is not a file",
            file.display()
        )));
    }
    let conn = open_ro(file)?;
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let lines = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    if lines != ["ok"] {
        return Err(StoreError::Invalid(format!(
            "integrity_check failed: {}",
            lines.join("; ")
        )));
    }
    let found = version(&conn)?;
    let supported = schema_version();
    if found > supported {
        return Err(StoreError::NewerSchema { found, supported });
    }
    if found == 0 {
        return Err(StoreError::Invalid(
            "empty database (schema version 0)".into(),
        ));
    }
    let report = audit::verify_chain(&conn, key)?;
    if let Some(id) = report.first_bad {
        return Err(StoreError::Invalid(format!(
            "audit chain does not verify (first bad id {id})"
        )));
    }
    Ok(DbReport {
        schema_version: found,
        audit_rows: report.rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn add(conn: &Connection, n: i64) {
        let d = serde_json::json!({});
        audit::append(
            conn,
            None,
            n,
            &audit::AuditEntry {
                actor: "tester",
                action: "x.y",
                target: None,
                details: &d,
                ip: None,
            },
        )
        .unwrap();
    }

    fn seeded(dir: &Path) -> Store {
        let store = Store::open(dir).unwrap();
        let conn = store.writer_connection().unwrap();
        add(&conn, 1);
        store
    }

    #[test]
    fn backup_is_valid_private_and_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let store = seeded(dir.path());
        let dest = dir.path().join("b.db");
        let r = backup(store.path(), &dest, None).unwrap();
        assert_eq!(r.schema_version, schema_version());
        assert!(r.audit_rows >= 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(restore_check(&dest, None).unwrap(), r);
        let again = backup(store.path(), &dest, None).unwrap_err();
        assert!(matches!(again, StoreError::Conflict(_)), "{again}");
        assert!(dest.exists(), "existing file untouched");
    }

    #[test]
    fn backup_while_writing_keeps_chain_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let store = seeded(dir.path());
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = stop.clone();
        let mut conn = store.writer_connection().unwrap();
        let t = std::thread::spawn(move || {
            let mut n = 2;
            while !s2.load(std::sync::atomic::Ordering::Relaxed) {
                let tx = conn.transaction().unwrap();
                add(&tx, n);
                tx.commit().unwrap();
                n += 1;
            }
        });
        for i in 0..5 {
            let dest = dir.path().join(format!("b{i}.db"));
            backup(store.path(), &dest, None).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        t.join().unwrap();
    }

    #[test]
    fn missing_source_and_failed_copy_leave_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("b.db");
        assert!(backup(&dir.path().join("nope.db"), &dest, None).is_err());
        assert!(!dest.exists());
        // A source that is not a database fails verification and the copy is removed.
        let junk = dir.path().join("junk.db");
        std::fs::write(&junk, b"not sqlite at all, just text padding").unwrap();
        assert!(backup(&junk, &dest, None).is_err());
        assert!(!dest.exists());
    }

    #[test]
    fn restore_check_rejects_newer_corrupt_and_tampered() {
        let dir = tempfile::tempdir().unwrap();
        let store = seeded(dir.path());
        let good = dir.path().join("good.db");
        backup(store.path(), &good, None).unwrap();

        let newer = dir.path().join("newer.db");
        std::fs::copy(&good, &newer).unwrap();
        Connection::open(&newer)
            .unwrap()
            .execute_batch("PRAGMA user_version = 999")
            .unwrap();
        assert!(matches!(
            restore_check(&newer, None).unwrap_err(),
            StoreError::NewerSchema { found: 999, .. }
        ));

        let corrupt = dir.path().join("corrupt.db");
        let mut bytes = std::fs::read(&good).unwrap();
        for b in bytes.iter_mut().skip(4096).take(8192) {
            *b = 0xA5;
        }
        std::fs::write(&corrupt, bytes).unwrap();
        assert!(restore_check(&corrupt, None).is_err());

        let tampered = dir.path().join("tampered.db");
        std::fs::copy(&good, &tampered).unwrap();
        let c = Connection::open(&tampered).unwrap();
        c.execute_batch(
            "DROP TRIGGER audit_no_update; UPDATE audit_log SET actor='evil' WHERE id=1",
        )
        .unwrap();
        drop(c);
        let e = restore_check(&tampered, None).unwrap_err();
        assert!(e.to_string().contains("audit chain"), "{e}");

        assert!(restore_check(&dir.path().join("absent.db"), None).is_err());
    }
}
