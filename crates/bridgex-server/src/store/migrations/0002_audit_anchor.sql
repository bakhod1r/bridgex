-- Audit chain anchor (M11). `meta` already exists; this only seeds the anchor keys, so it is
-- additive and safe to re-run. The anchor is the id and hash of the last audit row, updated in
-- the same transaction as every append. Existing (unkeyed) rows are anchored at their tail; an
-- empty log gets id 0 / zero hash.
INSERT OR IGNORE INTO meta (k, v)
  SELECT 'audit_anchor_id', CAST(id AS TEXT) FROM audit_log ORDER BY id DESC LIMIT 1;
INSERT OR IGNORE INTO meta (k, v)
  SELECT 'audit_anchor_hash', lower(hex(hash)) FROM audit_log ORDER BY id DESC LIMIT 1;
INSERT OR IGNORE INTO meta (k, v) VALUES ('audit_anchor_id', '0');
INSERT OR IGNORE INTO meta (k, v)
  VALUES ('audit_anchor_hash', '0000000000000000000000000000000000000000000000000000000000000000');
