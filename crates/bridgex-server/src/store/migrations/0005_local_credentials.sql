-- Local username/password sign-in (A4b, ADMIN_PLAN 7b). One row per local console user; the
-- super admin (`local:super`) has no row until the first password change, so the bootstrap
-- hash file is used until then and the database hash overrides it afterwards.
CREATE TABLE admin_credentials (
  identity            TEXT PRIMARY KEY,
  username            TEXT NOT NULL UNIQUE,
  phc                 TEXT NOT NULL,
  must_change         INTEGER NOT NULL DEFAULT 0,
  disabled            INTEGER NOT NULL DEFAULT 0,
  created_at          INTEGER NOT NULL,
  password_changed_at INTEGER
) WITHOUT ROWID;

-- A session of a user who must rotate the password first: only the change endpoint works.
ALTER TABLE admin_sessions ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0;
