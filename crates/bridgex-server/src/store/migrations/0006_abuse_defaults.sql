-- Abuse rules engine (ADMIN_PLAN section 10). The `abuse_rules` table exists since 0001; this
-- only ships the default rules, all DISABLED (an operator reviews and enables them). Additive
-- and safe to re-run: `name` is unique, existing rows are never touched.
INSERT OR IGNORE INTO abuse_rules
  (name, enabled, metric, threshold, window_secs, min_volume, action, action_secs, created_at, updated_at)
VALUES
  ('high-request-rate', 0, 'requests_per_min', 600, 300, 0, 'flag', NULL,
   CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('error-storm', 0, 'error_5xx_ratio', 0.5, 300, 100, 'flag', NULL,
   CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('bandwidth-hog', 0, 'bytes_per_hour', 10737418240, 3600, 0, 'flag', NULL,
   CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('many-source-ips', 0, 'distinct_ips_per_min', 30, 300, 0, 'flag', NULL,
   CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('signin-bruteforce', 0, 'auth_failures_per_ip_10m', 20, 600, 0, 'block_ip', 3600,
   CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000);
