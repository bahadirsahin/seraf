-- Seraf database schema, version 5: the viewer and editor roles become one read-only role,
-- user. See ADR 0025. The role is part of the context of password_blob and totp_blob, and
-- re-encrypting needs the master key: this records each viewer and editor in
-- operator_role_merge, and the first unseal re-encrypts, raises the epoch, audits and deletes
-- the row. SQLite cannot change a CHECK in place, so operator_users is rebuilt (create, copy,
-- drop, rename; migrations run with foreign keys off). Ids, rows and the AUTOINCREMENT
-- high-water mark are kept.

CREATE TABLE operator_role_merge (
    user_id INTEGER PRIMARY KEY REFERENCES operator_users (id) ON DELETE CASCADE,
    old_role TEXT NOT NULL CHECK (old_role IN ('viewer', 'editor'))
) STRICT;

INSERT INTO operator_role_merge (user_id, old_role)
    SELECT id, role FROM operator_users WHERE role IN ('viewer', 'editor');

CREATE TABLE operator_users_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 32),
    role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
    state TEXT NOT NULL CHECK (state IN ('pending_setup', 'recovery_codes_pending', 'active')),
    disabled INTEGER NOT NULL CHECK (disabled IN (0, 1)),
    auth_epoch INTEGER NOT NULL CHECK (auth_epoch BETWEEN 0 AND 4294967295),
    temp_expires_at INTEGER,                               -- set while pending_setup
    temp_used_at INTEGER,
    created_at INTEGER NOT NULL,
    last_login_at INTEGER,
    password_blob BLOB NOT NULL,                           -- the temporary password's hash while pending_setup
    totp_blob BLOB,
    totp_last_step INTEGER CHECK (totp_last_step IS NULL OR totp_last_step >= 0),
    CHECK ((state = 'pending_setup') = (temp_expires_at IS NOT NULL)),
    CHECK (state = 'pending_setup' OR temp_used_at IS NULL),
    CHECK ((state = 'pending_setup') = (totp_blob IS NULL))
) STRICT;

INSERT INTO operator_users_new (id, username, role, state, disabled, auth_epoch,
        temp_expires_at, temp_used_at, created_at, last_login_at, password_blob, totp_blob,
        totp_last_step)
    SELECT id, username, CASE role WHEN 'admin' THEN 'admin' ELSE 'user' END, state,
        disabled, auth_epoch, temp_expires_at, temp_used_at, created_at, last_login_at,
        password_blob, totp_blob, totp_last_step
    FROM operator_users;

-- Ids are never reused: keep the old high-water mark, also when the top ids were removed.
INSERT INTO sqlite_sequence (name, seq)
    SELECT 'operator_users_new', 0
    WHERE EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'operator_users')
      AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'operator_users_new');
UPDATE sqlite_sequence
    SET seq = max(seq, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'operator_users'), 0))
    WHERE name = 'operator_users_new';

DROP TABLE operator_users;
ALTER TABLE operator_users_new RENAME TO operator_users;
