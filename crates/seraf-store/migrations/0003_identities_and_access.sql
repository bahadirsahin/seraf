-- Seraf database schema, version 3: the CA, identities, access rules, certificate and token
-- records, and the integrity of the access data. See ADRs 0018 and 0019.
-- Timestamps are Unix seconds, UTC. Every table here except access_integrity carries a row MAC
-- (ADR 0019); last_seen_at is the only column it does not cover. Rules and protections name
-- repositories and environments by text: they may name what does not exist yet.

CREATE TABLE certificate_authorities (
    ca_id INTEGER PRIMARY KEY CHECK (ca_id BETWEEN 1 AND 4294967295),
    state INTEGER NOT NULL CHECK (state IN (1, 2, 3)),     -- 1 active, 2 next, 3 retired
    cert_der BLOB NOT NULL CHECK (length(cert_der) BETWEEN 1 AND 16384),
    key_blob BLOB NOT NULL,                                -- ADR 0015 value v1, context lp8("ca-key") | ca_id (u32)
    created_at INTEGER NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32)
) STRICT;

CREATE UNIQUE INDEX certificate_authorities_one_active ON certificate_authorities (state) WHERE state = 1;

CREATE TABLE identities (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    kind INTEGER NOT NULL CHECK (kind IN (1, 2)),          -- 1 runner, 2 personal
    name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    status INTEGER NOT NULL CHECK (status IN (1, 2, 3)),   -- 1 pending, 2 active, 3 revoked
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    enrolled_at INTEGER,
    last_seen_at INTEGER,                                  -- not covered by mac
    mac BLOB NOT NULL CHECK (length(mac) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE access_rules (
    identity_id BLOB NOT NULL REFERENCES identities (id),
    kind INTEGER NOT NULL CHECK (kind IN (1, 2, 3)),       -- 1 global, 2 repository, 3 environment
    repository TEXT NOT NULL,                              -- '' for global, '*' for any
    environment TEXT NOT NULL,                             -- '' for none, '*' for any
    allow_protected INTEGER NOT NULL CHECK (allow_protected IN (0, 1)),
    created_at INTEGER NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (identity_id, kind, repository, environment),
    CHECK ((kind = 1 AND repository = '' AND environment = '' AND allow_protected = 0)
        OR (kind = 2 AND repository <> '' AND environment = '' AND allow_protected = 0)
        OR (kind = 3 AND repository <> '' AND environment <> ''))
) STRICT, WITHOUT ROWID;

CREATE TABLE protected_environments (
    repository TEXT NOT NULL,
    environment TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (repository, environment)
) STRICT, WITHOUT ROWID;

CREATE TABLE certificates (
    serial BLOB PRIMARY KEY CHECK (length(serial) = 16),
    identity_id BLOB NOT NULL REFERENCES identities (id),
    ca_id INTEGER NOT NULL REFERENCES certificate_authorities (ca_id),
    state INTEGER NOT NULL CHECK (state IN (1, 2, 3, 4)),  -- 1 current, 2 previous, 3 replaced, 4 revoked
    issued_at INTEGER NOT NULL,
    not_after INTEGER NOT NULL,
    first_used_at INTEGER,
    revoked_at INTEGER,
    mac BLOB NOT NULL CHECK (length(mac) = 32)
) STRICT, WITHOUT ROWID;

CREATE INDEX certificates_identity ON certificates (identity_id);
CREATE UNIQUE INDEX certificates_one_current ON certificates (identity_id) WHERE state = 1;
CREATE UNIQUE INDEX certificates_one_previous ON certificates (identity_id) WHERE state = 2;

CREATE TABLE enrollment_tokens (
    id BLOB PRIMARY KEY CHECK (length(id) = 10),
    identity_id BLOB NOT NULL REFERENCES identities (id),
    kind INTEGER NOT NULL CHECK (kind IN (1, 2)),
    verifier BLOB NOT NULL CHECK (length(verifier) = 32),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    created_by TEXT NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32)
) STRICT, WITHOUT ROWID;

CREATE INDEX enrollment_tokens_identity ON enrollment_tokens (identity_id);

CREATE TABLE access_integrity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    set_mac BLOB NOT NULL CHECK (length(set_mac) = 32),
    updated_at INTEGER NOT NULL
) STRICT;
