-- Seraf database schema, migration 0006: variable expiry, enable/disable, expiry reminders and the
-- expiry webhook. See ADR 0024. Timestamps are Unix seconds, UTC.
-- variable_lifecycle is access data (ADR 0019, table 7 of the row and set MACs). A variable
-- without a row is enabled and never expires, so existing databases need no conversion. Rows
-- name the variable like access_rules do and may outlive it: a row still withholds its name.

CREATE TABLE variable_lifecycle (
    scope INTEGER NOT NULL CHECK (scope IN (1, 2, 3)),
    repository TEXT NOT NULL,                              -- '' for global
    environment TEXT NOT NULL,                             -- '' unless scope 3
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    expires_at INTEGER,                                    -- NULL: never
    remind_mask INTEGER NOT NULL CHECK (remind_mask BETWEEN 0 AND 31), -- bits: 1, 3, 7, 14, 30 days
    updated_at INTEGER NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    PRIMARY KEY (scope, repository, environment, name),
    CHECK ((scope = 1 AND repository = '' AND environment = '')
        OR (scope = 2 AND repository <> '' AND environment = '')
        OR (scope = 3 AND repository <> '' AND environment <> '')),
    CHECK (enabled = 0 OR expires_at IS NOT NULL),         -- the default state has no row
    CHECK (expires_at IS NOT NULL OR remind_mask = 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE variable_notices (
    scope INTEGER NOT NULL CHECK (scope IN (1, 2, 3)),
    repository TEXT NOT NULL,
    environment TEXT NOT NULL,
    name TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    days INTEGER NOT NULL CHECK (days IN (0, 1, 3, 7, 14, 30)), -- 0: the expiry itself
    state TEXT NOT NULL CHECK (state IN ('sent', 'skipped')),
    reason TEXT CHECK (reason IS NULL OR reason IN ('past', 'missed', 'disabled')),
    delivery TEXT NOT NULL CHECK (delivery IN ('none', 'pending', 'delivered', 'failed', 'superseded')),
    attempts INTEGER NOT NULL CHECK (attempts BETWEEN 0 AND 16),
    next_attempt_at INTEGER,
    last_attempt_at INTEGER,
    last_http_status INTEGER CHECK (last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599),
    last_error TEXT,                                       -- a fixed reason code
    created_at INTEGER NOT NULL,
    PRIMARY KEY (scope, repository, environment, name, expires_at, days),
    CHECK ((state = 'skipped') = (reason IS NOT NULL)),
    CHECK (state = 'sent' OR delivery = 'none'),
    CHECK ((delivery = 'pending') = (next_attempt_at IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE webhook (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    config_blob BLOB NOT NULL,                             -- ADR 0015 value v1, context lp8("webhook-config")
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE webhook_deliveries (
    id INTEGER PRIMARY KEY,
    created_at INTEGER NOT NULL,
    event TEXT NOT NULL CHECK (event IN ('variable.expiring', 'variable.expired', 'webhook.test')),
    event_id TEXT NOT NULL CHECK (length(event_id) BETWEEN 1 AND 64),
    subject TEXT NOT NULL CHECK (length(subject) <= 256), -- e.g. 'API_BASE_URL, 6 days'; never a value
    outcome TEXT NOT NULL CHECK (outcome IN ('delivered', 'failed', 'blocked')),
    http_status INTEGER CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599),
    error TEXT                                             -- a fixed reason code, never a response body
) STRICT;

ALTER TABLE audit_log ADD COLUMN subject TEXT;
CREATE INDEX audit_log_subject ON audit_log (subject, id) WHERE subject IS NOT NULL;
