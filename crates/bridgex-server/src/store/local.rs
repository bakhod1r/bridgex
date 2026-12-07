//! Local console credentials (ADMIN_PLAN 7b): Argon2id PHC hashes in `admin_credentials`.
//!
//! The super admin `local:super` has no row until its first password change; until then the
//! bootstrap hash file is used. Hashing and verifying live in [`crate::admin_web::local`];
//! this module only stores what it is given.

use rusqlite::{params, Connection, OptionalExtension};

use super::admin::{append, tx, AuditRow};
use super::audit::AuditKey;
use super::StoreError;
use crate::admin_web::perm::Role;

/// Username of the bootstrap super admin; reserved, cannot be created as a plain local user.
pub const SUPER_USER: &str = "super";
pub const SUPER_IDENTITY: &str = "local:super";

/// `local:<username>`.
pub fn identity_of(username: &str) -> String {
    format!("local:{username}")
}

/// 1-32 chars of `[a-z0-9._-]`, starting with a letter or digit.
pub fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 32
        && u.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && u.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

#[derive(Debug, Clone)]
pub struct Credential {
    pub identity: String,
    pub username: String,
    pub phc: String,
    pub must_change: bool,
    pub disabled: bool,
}

pub fn get(conn: &Connection, username: &str) -> Result<Option<Credential>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT identity, username, phc, must_change, disabled FROM admin_credentials \
             WHERE username = ?1",
            [username],
            |r| {
                Ok(Credential {
                    identity: r.get(0)?,
                    username: r.get(1)?,
                    phc: r.get(2)?,
                    must_change: r.get::<_, i64>(3)? != 0,
                    disabled: r.get::<_, i64>(4)? != 0,
                })
            },
        )
        .optional()?)
}

fn audit(
    t: &rusqlite::Transaction<'_>,
    key: Option<&AuditKey>,
    actor: &str,
    action: &'static str,
    target: &str,
    ip: Option<&str>,
    now: i64,
) -> Result<(), StoreError> {
    append(
        t,
        key,
        &AuditRow {
            ts: now,
            actor: actor.to_owned(),
            action,
            target: Some(target.to_owned()),
            details: serde_json::json!({}),
            ip: ip.map(str::to_owned),
        },
    )
}

/// Creates a local user (needs `admin.local_users`, checked by the caller). The temporary
/// password must be changed on first sign-in. Fails with `Conflict` on a taken name.
#[allow(clippy::too_many_arguments)]
pub fn create_user(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    username: &str,
    phc: &str,
    role: &str,
    now: i64,
    ip: Option<&str>,
) -> Result<(), StoreError> {
    if !valid_username(username) || username == SUPER_USER {
        return Err(StoreError::Invalid("invalid local username".into()));
    }
    let t = tx(conn)?;
    insert_credential(&t, key, actor, username, phc, role, now, ip)?;
    t.commit()?;
    Ok(())
}

/// Creates the local credential **and** its `users` row (active, same role) in one
/// transaction, so a failure leaves neither behind. A `users` row that already exists is kept.
#[allow(clippy::too_many_arguments)]
pub fn create_user_with_row(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    username: &str,
    phc: &str,
    role: Role,
    now: i64,
    ip: Option<&str>,
) -> Result<(), StoreError> {
    if !valid_username(username) || username == SUPER_USER {
        return Err(StoreError::Invalid("invalid local username".into()));
    }
    let t = tx(conn)?;
    insert_credential(&t, key, actor, username, phc, role.as_str(), now, ip)?;
    match super::users::create_user_in(
        &t,
        key,
        actor,
        now,
        &identity_of(username),
        super::users::UserStatus::Active,
        role,
    ) {
        Ok(_) | Err(StoreError::Conflict(_)) => {}
        Err(e) => return Err(e),
    }
    t.commit()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_credential(
    t: &rusqlite::Transaction<'_>,
    key: Option<&AuditKey>,
    actor: &str,
    username: &str,
    phc: &str,
    role: &str,
    now: i64,
    ip: Option<&str>,
) -> Result<(), StoreError> {
    let identity = identity_of(username);
    let taken: bool = t.query_row(
        "SELECT EXISTS(SELECT 1 FROM admin_credentials WHERE username = ?1)",
        [username],
        |r| r.get(0),
    )?;
    if taken {
        return Err(StoreError::Conflict("local user exists".into()));
    }
    t.execute(
        "INSERT INTO admin_identities (identity, provider, display, role, created_at, updated_at) \
         VALUES (?1,'local',?2,?3,?4,?4)",
        params![identity, username, role, now],
    )?;
    t.execute(
        "INSERT INTO admin_credentials (identity, username, phc, must_change, created_at) \
         VALUES (?1,?2,?3,1,?4)",
        params![identity, username, phc, now],
    )?;
    audit(t, key, actor, "local_user.create", &identity, ip, now)?;
    Ok(())
}

/// Disables or re-enables a local user; disabling ends all their sessions.
pub fn set_disabled(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    username: &str,
    disabled: bool,
    now: i64,
    ip: Option<&str>,
) -> Result<(), StoreError> {
    let identity = identity_of(username);
    let t = tx(conn)?;
    let n = t.execute(
        "UPDATE admin_credentials SET disabled = ?2 WHERE username = ?1",
        params![username, i64::from(disabled)],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound("local user".into()));
    }
    if disabled {
        t.execute(
            "DELETE FROM admin_sessions WHERE identity = ?1",
            [&identity],
        )?;
    }
    let action = if disabled {
        "local_user.disable"
    } else {
        "local_user.enable"
    };
    audit(&t, key, actor, action, &identity, ip, now)?;
    t.commit()?;
    Ok(())
}

/// Stores a new hash for `username` (inserting the super admin's row on first change), clears
/// `must_change`, ends every session of the identity except `keep`, clears the kept session's
/// flag and audits `password.change`, atomically.
pub fn change_password(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    username: &str,
    phc: &str,
    keep: &[u8; 32],
    now: i64,
    ip: Option<&str>,
) -> Result<u64, StoreError> {
    let identity = identity_of(username);
    let t = tx(conn)?;
    t.execute(
        "INSERT INTO admin_credentials (identity, username, phc, must_change, created_at, password_changed_at) \
         VALUES (?1,?2,?3,0,?4,?4) \
         ON CONFLICT(identity) DO UPDATE SET phc = excluded.phc, must_change = 0, \
         password_changed_at = excluded.password_changed_at",
        params![identity, username, phc, now],
    )?;
    let ended = t.execute(
        "DELETE FROM admin_sessions WHERE identity = ?1 AND id_sha256 <> ?2",
        params![identity, keep.to_vec()],
    )?;
    t.execute(
        "UPDATE admin_sessions SET must_change = 0 WHERE id_sha256 = ?1",
        [keep.to_vec()],
    )?;
    append(
        &t,
        key,
        &AuditRow {
            ts: now,
            actor: format!("admin:{identity}"),
            action: "password.change",
            target: None,
            details: serde_json::json!({ "sessions_ended": ended }),
            ip: ip.map(str::to_owned),
        },
    )?;
    t.commit()?;
    Ok(ended as u64)
}

/// An admin sets a temporary password for `username`: the new hash must be changed at the next
/// sign-in (`must_change`), every session of the identity ends, and `password.reset` is audited
/// with the acting admin, atomically. `NotFound` when the user has no credential row.
pub fn reset_password(
    conn: &mut Connection,
    key: Option<&AuditKey>,
    actor: &str,
    username: &str,
    phc: &str,
    now: i64,
    ip: Option<&str>,
) -> Result<u64, StoreError> {
    let identity = identity_of(username);
    let t = tx(conn)?;
    let n = t.execute(
        "UPDATE admin_credentials SET phc = ?2, must_change = 1, password_changed_at = ?3 \
         WHERE username = ?1",
        params![username, phc, now],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound("local user".into()));
    }
    let ended = t.execute(
        "DELETE FROM admin_sessions WHERE identity = ?1",
        [&identity],
    )?;
    append(
        &t,
        key,
        &AuditRow {
            ts: now,
            actor: actor.to_owned(),
            action: "password.reset",
            target: Some(identity),
            details: serde_json::json!({ "sessions_ended": ended }),
            ip: ip.map(str::to_owned),
        },
    )?;
    t.commit()?;
    Ok(ended as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn conn() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let c = Store::open(dir.path())
            .unwrap()
            .writer_connection()
            .unwrap();
        (dir, c)
    }

    fn session(c: &mut Connection, ident: &str, n: u8, must: bool) -> [u8; 32] {
        let id = [n; 32];
        crate::store::admin::insert_session(c, ident, &id, &[0; 32], 1, 10).unwrap();
        c.execute(
            "UPDATE admin_sessions SET must_change = ?2 WHERE id_sha256 = ?1",
            params![id.to_vec(), i64::from(must)],
        )
        .unwrap();
        id
    }

    fn actions(c: &Connection) -> Vec<String> {
        let mut s = c
            .prepare("SELECT action FROM audit_log ORDER BY id")
            .unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn create_with_row_is_all_or_nothing() {
        let (_d, mut c) = conn();
        c.execute_batch(
            "CREATE TRIGGER boom BEFORE INSERT ON users BEGIN SELECT RAISE(ABORT,'injected'); END;",
        )
        .unwrap();
        let r = create_user_with_row(
            &mut c,
            None,
            "a",
            "bob",
            "phc",
            crate::admin_web::perm::Role::Viewer,
            1,
            None,
        );
        assert!(r.is_err());
        fn n(c: &Connection, t: &str) -> i64 {
            c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
                .unwrap()
        }
        assert_eq!(
            (
                n(&c, "admin_credentials"),
                n(&c, "admin_identities"),
                n(&c, "users"),
                n(&c, "audit_log")
            ),
            (0, 0, 0, 0)
        );
        c.execute_batch("DROP TRIGGER boom").unwrap();
        create_user_with_row(
            &mut c,
            None,
            "a",
            "bob",
            "phc",
            crate::admin_web::perm::Role::Viewer,
            1,
            None,
        )
        .unwrap();
        assert_eq!((n(&c, "admin_credentials"), n(&c, "users")), (1, 1));
    }

    #[test]
    fn username_rules() {
        for ok in ["a", "bob", "a.b_c-d", "0x", &"a".repeat(32)] {
            assert!(valid_username(ok), "{ok}");
        }
        for bad in ["", "Bob", "-a", ".a", "a b", "a:b", "é", &"a".repeat(33)] {
            assert!(!valid_username(bad), "{bad}");
        }
    }

    #[test]
    fn create_disable_enable_are_audited_and_super_is_reserved() {
        let (_d, mut c) = conn();
        create_user(
            &mut c,
            None,
            "admin:local:super",
            "bob",
            "$argon2id$x",
            "member",
            5,
            None,
        )
        .unwrap();
        let cr = get(&c, "bob").unwrap().unwrap();
        assert_eq!(cr.identity, "local:bob");
        assert!(cr.must_change && !cr.disabled);
        let role: String = c
            .query_row(
                "SELECT role FROM admin_identities WHERE identity='local:bob'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(role, "member");
        assert!(matches!(
            create_user(&mut c, None, "a", "bob", "p", "member", 5, None),
            Err(StoreError::Conflict(_))
        ));
        for bad in ["super", "Bad Name", ""] {
            assert!(matches!(
                create_user(&mut c, None, "a", bad, "p", "member", 5, None),
                Err(StoreError::Invalid(_))
            ));
        }
        let sid = session(&mut c, "local:bob", 1, false);
        set_disabled(&mut c, None, "a", "bob", true, 6, None).unwrap();
        assert!(get(&c, "bob").unwrap().unwrap().disabled);
        let n: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM admin_sessions WHERE id_sha256=?1",
                [sid.to_vec()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0, "disable ends sessions");
        set_disabled(&mut c, None, "a", "bob", false, 7, None).unwrap();
        assert!(!get(&c, "bob").unwrap().unwrap().disabled);
        assert!(matches!(
            set_disabled(&mut c, None, "a", "nobody", true, 7, None),
            Err(StoreError::NotFound(_))
        ));
        assert_eq!(
            actions(&c),
            [
                "local_user.create",
                "local_user.disable",
                "local_user.enable"
            ]
        );
    }

    #[test]
    fn change_password_upserts_super_and_ends_other_sessions() {
        let (_d, mut c) = conn();
        assert!(get(&c, SUPER_USER).unwrap().is_none());
        let keep = session(&mut c, SUPER_IDENTITY, 1, true);
        let other = session(&mut c, SUPER_IDENTITY, 2, false);
        let foreign = session(&mut c, "local:bob", 3, false);
        let ended =
            change_password(&mut c, None, SUPER_USER, "$argon2id$new", &keep, 9, None).unwrap();
        assert_eq!(ended, 1);
        let cr = get(&c, SUPER_USER).unwrap().unwrap();
        assert_eq!(cr.phc, "$argon2id$new");
        assert!(!cr.must_change);
        let alive = |id: &[u8; 32]| -> i64 {
            c.query_row(
                "SELECT COUNT(*) FROM admin_sessions WHERE id_sha256=?1",
                [id.to_vec()],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!((alive(&keep), alive(&other), alive(&foreign)), (1, 0, 1));
        let m: i64 = c
            .query_row(
                "SELECT must_change FROM admin_sessions WHERE id_sha256=?1",
                [keep.to_vec()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(m, 0);
        assert_eq!(actions(&c), ["password.change"]);
        change_password(&mut c, None, SUPER_USER, "$argon2id$newer", &keep, 10, None).unwrap();
        assert_eq!(get(&c, SUPER_USER).unwrap().unwrap().phc, "$argon2id$newer");
    }
}
