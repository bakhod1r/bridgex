-- Registration gate (A5): console role and provider email on registered users (ADMIN_PLAN 4).
-- Both are attributes; `user_key` stays the identity. Existing rows get the least role.
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','member','viewer'));
ALTER TABLE users ADD COLUMN email TEXT;
