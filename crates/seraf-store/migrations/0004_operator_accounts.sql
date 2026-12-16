-- Seraf database schema, version 4: operator accounts for the admin UI. See ADR 0020.
-- Timestamps are Unix seconds, UTC. password_blob and totp_blob are ADR 0015 values whose
-- context binds the user id, username, role and field, so editing any of those columns
-- makes decryption (and so sign-in) fail. Recovery codes are stored as 32-byte hashes.
-- Ids are never reused (AUTOINCREMENT keeps the high-water mark in sqlite_sequence).

CREATE TABLE operator_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 32),
    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'admin')),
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

CREATE TABLE operator_recovery_codes (
    user_id INTEGER NOT NULL REFERENCES operator_users (id) ON DELETE CASCADE,
    code_hash BLOB NOT NULL CHECK (length(code_hash) = 32),
    PRIMARY KEY (user_id, code_hash)
) STRICT, WITHOUT ROWID;
