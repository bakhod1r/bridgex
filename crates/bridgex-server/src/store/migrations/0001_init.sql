-- bridgex store schema v1 (see ADMIN_PLAN.md section 4).

CREATE TABLE users (
  id            INTEGER PRIMARY KEY,
  user_key      TEXT NOT NULL UNIQUE,
  provider      TEXT NOT NULL,
  subject       TEXT NOT NULL,
  display_name  TEXT,
  source        TEXT NOT NULL DEFAULT 'db' CHECK (source IN ('db','file')),
  status        TEXT NOT NULL CHECK (status IN ('pending','active','blocked','suspended','rejected')),
  status_reason TEXT,
  suspended_until INTEGER,
  max_tunnels   INTEGER,
  max_conns_per_tunnel INTEGER,
  requests_per_min INTEGER,
  bytes_per_day INTEGER,
  reserved_only INTEGER NOT NULL DEFAULT 0,
  note          TEXT,
  created_at    INTEGER NOT NULL,
  approved_at   INTEGER,
  approved_by   TEXT,
  last_seen_at  INTEGER,
  UNIQUE (provider, subject)
);
CREATE INDEX users_status ON users(status, created_at);

CREATE TABLE api_tokens (
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label       TEXT NOT NULL,
  token_sha256 BLOB NOT NULL UNIQUE,
  prefix      TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  created_by  TEXT NOT NULL,
  last_used_at INTEGER,
  revoked_at  INTEGER
);
CREATE INDEX api_tokens_user ON api_tokens(user_id);

CREATE TABLE reserved_subdomains (
  name       TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL
);
CREATE INDEX reserved_user ON reserved_subdomains(user_id);

CREATE TABLE ip_blocks (
  id         INTEGER PRIMARY KEY,
  cidr       TEXT NOT NULL UNIQUE,
  scope      TEXT NOT NULL CHECK (scope IN ('public','control','all')),
  reason     TEXT,
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL
);

CREATE TABLE abuse_rules (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  enabled     INTEGER NOT NULL DEFAULT 0,
  metric      TEXT NOT NULL CHECK (metric IN ('requests_per_min','error_5xx_ratio','bytes_per_hour','auth_failures_per_ip_10m','distinct_ips_per_min')),
  threshold   REAL NOT NULL,
  window_secs INTEGER NOT NULL,
  min_volume  INTEGER NOT NULL DEFAULT 0,
  action      TEXT NOT NULL CHECK (action IN ('flag','suspend_user','block_ip')),
  action_secs INTEGER,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

CREATE TABLE tunnel_sessions (
  tunnel_id  TEXT PRIMARY KEY,
  user_key   TEXT NOT NULL,
  hostname   TEXT NOT NULL,
  protocol   TEXT NOT NULL,
  client_ip  TEXT,
  opened_at  INTEGER NOT NULL,
  closed_at  INTEGER,
  close_reason TEXT,
  conns      INTEGER NOT NULL DEFAULT 0,
  bytes_in   INTEGER NOT NULL DEFAULT 0,
  bytes_out  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX tunnel_sessions_user ON tunnel_sessions(user_key, opened_at);
CREATE INDEX tunnel_sessions_opened ON tunnel_sessions(opened_at);

CREATE TABLE request_log (
  id          INTEGER PRIMARY KEY,
  ts          INTEGER NOT NULL,
  kind        TEXT NOT NULL CHECK (kind IN ('http','ws','tcp')),
  user_key    TEXT,
  tunnel_id   TEXT,
  host        TEXT NOT NULL,
  client_ip   TEXT NOT NULL,
  method      TEXT,
  path        TEXT,
  status      INTEGER,
  outcome     TEXT NOT NULL,
  bytes_in    INTEGER NOT NULL,
  bytes_out   INTEGER NOT NULL,
  ttfb_ms     INTEGER,
  duration_ms INTEGER NOT NULL,
  user_agent  TEXT
);
CREATE INDEX request_log_ts ON request_log(ts);
CREATE INDEX request_log_user_ts ON request_log(user_key, ts);
CREATE INDEX request_log_tunnel_ts ON request_log(tunnel_id, ts);
CREATE INDEX request_log_ip_ts ON request_log(client_ip, ts);

-- lat_hist: 24 little-endian u32 buckets, bucket i upper bound = 2^(i/2) ms, last = +inf.
CREATE TABLE usage_minute (
  minute    INTEGER NOT NULL,
  user_key  TEXT NOT NULL,
  host      TEXT NOT NULL,
  requests  INTEGER NOT NULL, s2xx INTEGER NOT NULL, s3xx INTEGER NOT NULL,
  s4xx      INTEGER NOT NULL, s5xx INTEGER NOT NULL, s_none INTEGER NOT NULL,
  bytes_in  INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
  lat_hist  BLOB NOT NULL,
  PRIMARY KEY (minute, user_key, host)
) WITHOUT ROWID;
CREATE INDEX usage_minute_user ON usage_minute(user_key, minute);

CREATE TABLE usage_hour (
  hour      INTEGER NOT NULL,
  user_key  TEXT NOT NULL,
  host      TEXT NOT NULL,
  requests  INTEGER NOT NULL, s2xx INTEGER NOT NULL, s3xx INTEGER NOT NULL,
  s4xx      INTEGER NOT NULL, s5xx INTEGER NOT NULL, s_none INTEGER NOT NULL,
  bytes_in  INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
  lat_hist  BLOB NOT NULL,
  PRIMARY KEY (hour, user_key, host)
) WITHOUT ROWID;
CREATE INDEX usage_hour_user ON usage_hour(user_key, hour);

CREATE TABLE audit_log (
  id        INTEGER PRIMARY KEY,
  ts        INTEGER NOT NULL,
  actor     TEXT NOT NULL,
  action    TEXT NOT NULL,
  target    TEXT,
  details   TEXT NOT NULL DEFAULT '{}',
  ip        TEXT,
  prev_hash BLOB NOT NULL,
  hash      BLOB NOT NULL
);
CREATE INDEX audit_ts ON audit_log(ts);
CREATE INDEX audit_actor ON audit_log(actor, ts);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;

CREATE TABLE admin_sessions (
  id_sha256   BLOB PRIMARY KEY,
  login       TEXT NOT NULL,
  csrf_sha256 BLOB NOT NULL,
  created_at  INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  ip          TEXT,
  user_agent  TEXT
) WITHOUT ROWID;

CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
