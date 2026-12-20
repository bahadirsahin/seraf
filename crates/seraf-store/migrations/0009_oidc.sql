-- Seraf database schema, migration 0009: identities of CI jobs, and the issuers, repository
-- mappings and trust policies of OIDC job tokens. See ADR 0027. Timestamps are Unix seconds, UTC.
-- identities gets the kind 3 (job). SQLite cannot change a CHECK in place, so the table is rebuilt
-- (create, copy, drop, rename; migrations run with foreign keys off). Every column is copied as it
-- is, so the row MACs and the set MAC stay valid. enrollment_tokens keeps CHECK (kind IN (1, 2)) on
-- purpose: a job identity never has an enrollment token.
-- The three new tables are access data (ADR 0019, tables 8 to 10 of the row and set MACs). Empty
-- tables add nothing to the set MAC, so existing databases need no conversion.
-- access_integrity gets restored_set_mac: `serafd restore` moves the set MAC of the backup there
-- before it clears the set MAC. It is evidence for the review that follows, never a live set MAC.

CREATE TABLE identities_new (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    kind INTEGER NOT NULL CHECK (kind IN (1, 2, 3)),       -- 1 runner, 2 personal, 3 job
    name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    status INTEGER NOT NULL CHECK (status IN (1, 2, 3)),   -- 1 pending, 2 active, 3 revoked
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    enrolled_at INTEGER,
    last_seen_at INTEGER,                                  -- not covered by mac
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    CHECK (kind <> 3 OR (status <> 1 AND enrolled_at IS NULL)) -- a job never enrolls
) STRICT, WITHOUT ROWID;

INSERT INTO identities_new (id, kind, name, status, expires_at, created_at, enrolled_at,
        last_seen_at, mac)
    SELECT id, kind, name, status, expires_at, created_at, enrolled_at, last_seen_at, mac
    FROM identities;

DROP TABLE identities;
ALTER TABLE identities_new RENAME TO identities;

CREATE TABLE oidc_issuers (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    url TEXT NOT NULL UNIQUE CHECK (length(CAST(url AS BLOB)) BETWEEN 1 AND 2048), -- the exact `iss`
    preset TEXT NOT NULL CHECK (length(preset) <= 64),     -- '' for a custom issuer
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    audience TEXT NOT NULL CHECK (length(CAST(audience AS BLOB)) BETWEEN 1 AND 2048),
    algorithms INTEGER NOT NULL CHECK (algorithms BETWEEN 1 AND 7), -- bits: 1 RS256, 2 ES256, 4 PS256
    skew INTEGER NOT NULL CHECK (skew BETWEEN 0 AND 300),
    max_token_age INTEGER NOT NULL CHECK (max_token_age BETWEEN 1 AND 604800),
    max_lifetime INTEGER NOT NULL CHECK (max_lifetime BETWEEN 1 AND 604800),
    allow_private INTEGER NOT NULL CHECK (allow_private IN (0, 1)),
    pinned_keys BLOB CHECK (pinned_keys IS NULL OR length(pinned_keys) BETWEEN 1 AND 262144), -- NULL: fetched
    claim_repository TEXT NOT NULL,                        -- token claim names; NULL: not mapped
    claim_owner TEXT,
    claim_ref TEXT,
    claim_environment TEXT,
    claim_pipeline TEXT,
    claim_step TEXT,
    claim_trigger TEXT,
    claim_display_name TEXT,                               -- shown to people, never matched
    claims_required INTEGER NOT NULL CHECK (claims_required BETWEEN 1 AND 255), -- bit n-1: field n
    triggers TEXT NOT NULL CHECK (length(CAST(triggers AS BLOB)) <= 2080), -- sorted, comma separated
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    CHECK (pinned_keys IS NULL OR allow_private = 0),
    CHECK ((claims_required & 1) = 1),
    CHECK ((claim_trigger IS NULL) = (triggers = ''))
) STRICT;

CREATE TABLE oidc_repositories (
    issuer_id BLOB NOT NULL REFERENCES oidc_issuers (id),
    external_id TEXT NOT NULL CHECK (length(CAST(external_id AS BLOB)) BETWEEN 1 AND 255),
    owner_id TEXT NOT NULL CHECK (length(CAST(owner_id AS BLOB)) <= 255), -- '' if the issuer maps no owner
    repository TEXT NOT NULL CHECK (length(repository) BETWEEN 1 AND 128), -- the seraf slug; need not exist
    created_at INTEGER NOT NULL,
    seen_name TEXT CHECK (length(CAST(seen_name AS BLOB)) <= 1024), -- last name in a token; not covered by mac
    seen_at INTEGER,                                       -- not covered by mac
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (issuer_id, external_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE oidc_trust (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    issuer_id BLOB NOT NULL,
    external_id TEXT NOT NULL,
    identity_id BLOB NOT NULL REFERENCES identities (id),
    ref_kind INTEGER NOT NULL CHECK (ref_kind IN (0, 1, 2, 3)), -- 0 not named, 1 exact, 2 prefix, 3 any
    ref_value TEXT NOT NULL CHECK (length(CAST(ref_value AS BLOB)) <= 512),
    environment_kind INTEGER NOT NULL CHECK (environment_kind IN (0, 1, 3)), -- 0 token has none, 1 exact, 3 any
    environment_claim TEXT NOT NULL CHECK (length(CAST(environment_claim AS BLOB)) <= 255), -- as in the token
    environment TEXT NOT NULL CHECK (length(environment) <= 64), -- the seraf environment it means
    step_kind INTEGER NOT NULL CHECK (step_kind IN (0, 1, 2)), -- 0 not checked, 1 exact, 2 prefix
    step_value TEXT NOT NULL CHECK (length(CAST(step_value AS BLOB)) <= 512),
    triggers TEXT NOT NULL CHECK (length(CAST(triggers AS BLOB)) <= 2080), -- allowed besides the issuer's
    created_at INTEGER NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    FOREIGN KEY (issuer_id, external_id) REFERENCES oidc_repositories (issuer_id, external_id),
    CHECK ((ref_kind IN (1, 2)) = (ref_value <> '')),
    CHECK ((environment_kind = 1) = (environment_claim <> '')),
    CHECK ((environment_kind = 1) = (environment <> '')),
    CHECK ((step_kind <> 0) = (step_value <> '')),
    CHECK (ref_kind <> 0 OR environment_kind = 1)          -- names a ref or an environment, or says any ref
) STRICT, WITHOUT ROWID;

ALTER TABLE access_integrity ADD COLUMN restored_set_mac BLOB
    CHECK (restored_set_mac IS NULL OR length(restored_set_mac) = 32);
