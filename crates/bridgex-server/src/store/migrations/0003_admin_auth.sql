-- Console identities (A4). One row per '<provider>:<subject>' that may hold a session.
-- `display` is the provider-side login (GitHub) used to re-check the allow-list on every
-- request; it is never a key. `role` drives the server-side permission map (ADMIN_PLAN 7a).
CREATE TABLE admin_identities (
  identity   TEXT PRIMARY KEY,
  provider   TEXT NOT NULL,
  display    TEXT,
  role       TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','member','viewer')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) WITHOUT ROWID;

-- admin_sessions (0001) keyed sessions by a bare `login`. The plan (7d) keys them by
-- '<provider>:<subject>' and adds `bound_ip`. No console could create sessions before A4, so
-- any rows are dropped rather than guessed at.
DELETE FROM admin_sessions;
ALTER TABLE admin_sessions RENAME COLUMN login TO identity;
ALTER TABLE admin_sessions ADD COLUMN bound_ip TEXT;
