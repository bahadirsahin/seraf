-- Seraf database schema, version 2: the recovery key and the audit log. See ADR 0016.
-- Timestamps are Unix seconds, UTC.

CREATE TABLE recovery_key (
    id                 INTEGER PRIMARY KEY CHECK (id = 1) REFERENCES keystore (id),
    master_key_id      INTEGER NOT NULL CHECK (master_key_id BETWEEN 1 AND 4294967295),
    wrapped_master_key BLOB    NOT NULL,
    check_value        BLOB    NOT NULL,
    created_at         INTEGER NOT NULL
) STRICT;

CREATE TABLE audit_log (
    id         INTEGER PRIMARY KEY,
    created_at INTEGER NOT NULL,
    actor      TEXT    NOT NULL,
    action     TEXT    NOT NULL,
    outcome    TEXT    NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    detail     TEXT    NOT NULL
) STRICT;
