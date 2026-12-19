-- Seraf upgrade database written by the code of v0.3.0, with the test KDF parameters.
-- Passphrase: "seraf upgrade fixture passphrase". Every value is made up. See fixtures/generators/README.md.

CREATE TABLE keystore (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    master_key_id      INTEGER NOT NULL CHECK (master_key_id BETWEEN 1 AND 4294967295),
    wrapped_master_key BLOB    NOT NULL,
    kdf_algorithm      INTEGER NOT NULL,
    kdf_memory_kib     INTEGER NOT NULL,
    kdf_iterations     INTEGER NOT NULL,
    kdf_parallelism    INTEGER NOT NULL,
    kdf_salt           BLOB    NOT NULL,
    kek_check          BLOB    NOT NULL,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
) STRICT;

CREATE TABLE repositories (
    id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE environments (
    id            INTEGER PRIMARY KEY,
    repository_id INTEGER NOT NULL REFERENCES repositories (id) ON DELETE RESTRICT,
    name          TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    UNIQUE (repository_id, name),
    UNIQUE (id, repository_id)
) STRICT;

CREATE TABLE variables (
    id              INTEGER PRIMARY KEY,
    scope           INTEGER NOT NULL CHECK (scope IN (1, 2, 3)),
    repository_id   INTEGER REFERENCES repositories (id) ON DELETE RESTRICT,
    environment_id  INTEGER,
    name            TEXT    NOT NULL,
    secured         INTEGER NOT NULL CHECK (secured IN (0, 1)),
    current_version INTEGER NOT NULL CHECK (current_version >= 1),
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    FOREIGN KEY (environment_id, repository_id) REFERENCES environments (id, repository_id) ON DELETE RESTRICT,
    CHECK ((scope = 1 AND repository_id IS NULL AND environment_id IS NULL)
        OR (scope = 2 AND repository_id IS NOT NULL AND environment_id IS NULL)
        OR (scope = 3 AND repository_id IS NOT NULL AND environment_id IS NOT NULL))
) STRICT;

CREATE TABLE variable_versions (
    variable_id INTEGER NOT NULL REFERENCES variables (id) ON DELETE CASCADE,
    version     INTEGER NOT NULL CHECK (version >= 1),
    value_blob  BLOB    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (variable_id, version)
) STRICT, WITHOUT ROWID;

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
, subject TEXT) STRICT;

CREATE TABLE certificate_authorities (
    ca_id INTEGER PRIMARY KEY CHECK (ca_id BETWEEN 1 AND 4294967295),
    state INTEGER NOT NULL CHECK (state IN (1, 2, 3)),     -- 1 active, 2 next, 3 retired
    cert_der BLOB NOT NULL CHECK (length(cert_der) BETWEEN 1 AND 16384),
    key_blob BLOB NOT NULL,                                -- ADR 0015 value v1, context lp8("ca-key") | ca_id (u32)
    created_at INTEGER NOT NULL,
    mac BLOB NOT NULL CHECK (length(mac) = 32)
) STRICT;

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

CREATE TABLE access_integrity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    set_mac BLOB NOT NULL CHECK (length(set_mac) = 32),
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE operator_recovery_codes (
    user_id INTEGER NOT NULL REFERENCES operator_users (id) ON DELETE CASCADE,
    code_hash BLOB NOT NULL CHECK (length(code_hash) = 32),
    PRIMARY KEY (user_id, code_hash)
) STRICT, WITHOUT ROWID;

CREATE TABLE operator_role_merge (
    user_id INTEGER PRIMARY KEY REFERENCES operator_users (id) ON DELETE CASCADE,
    old_role TEXT NOT NULL CHECK (old_role IN ('viewer', 'editor'))
) STRICT;

CREATE TABLE "operator_users" (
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

INSERT INTO "keystore" (id, master_key_id, wrapped_master_key, kdf_algorithm, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, kek_check, created_at, updated_at) VALUES (1, 1, X'015d35c99f9b8f81a3b03f4045dd2047457ca6dedf8568a66487b069164464eea11a04b9521f8bdb02b21c578d407fc2cd83915e873f8c547df04406d8', 1, 64, 1, 1, X'3c024e85a92a5850a832ffd6421e1fbd', X'62f0feed3fc4acb9fdc9485c2389a4a5d4db5baf03e9c9fa5b8ebeec0e970690', 1797704132, 1797704132);
INSERT INTO "repositories" (id, slug, created_at) VALUES (1, 'web-app', 1797704132);
INSERT INTO "environments" (id, repository_id, name, created_at) VALUES (1, 1, 'production', 1797704132);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (1, 1, NULL, NULL, 'GLOBAL_PLAIN', 0, 1, 1797704132, 1797704132);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (2, 1, NULL, NULL, 'GLOBAL_SECURED', 1, 1, 1797704132, 1797704132);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (3, 2, 1, NULL, 'REPO_PLAIN', 0, 1, 1797704132, 1797704132);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (4, 2, 1, NULL, 'REPO_SECURED', 1, 1, 1797704132, 1797704132);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (5, 3, 1, 1, 'ENV_PLAIN', 0, 1, 1797704132, 1797704132);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (6, 3, 1, 1, 'ENV_SECURED', 1, 2, 1797704132, 1797704132);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (1, 1, X'0100000001cb37b7d43a9e81289ed3229c57e9f44dd041535bdaf25563e235c8fa9980ffaf7fe3a296141e2b884d6f81f8d6ae3d0faf34d073ee0bf6b2ac763c12a1577b2df639ad7017ffccd405bbb3caf267a3033d5032235c6bd8f0ad1c39af5a30456e0163955357d6ca606f0fa748', 1797704132);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (2, 1, X'0100000001cd5d8d0a9b4c46bdb193493f2e20331b87fb33140f40cf43895516770f29698e72be9fe5f0c80d96aeb1012e751b08d3552e62d4a7b04343b5eda8278f12dcf603a860ae2220f4e43098a9723a932f87dd85652faf26d95b0f839fb7cdf45f61f850e785e94f03929d978c8b3656', 1797704132);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (3, 1, X'0100000001898609e5ac3aa824bebd3fe967f4347057315658c802f9e4bccf66d658a022e9430d40e5b63df5b07cd1d0616fb3c9a709c0d1497bb05ec14163bbd49548b1317c76cbff5d6eb161c29338fe3674a3c8120a1001af7f60c3242ae26d1d1d3fd00e83f3aef639c478260ac020c9ab2063', 1797704132);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (4, 1, X'010000000195e55d3276e784f483d4b7c51f10cf4fc2d3f04a5b241feaaa6031a2c2b1167048520d82e6cf058e7ca8c67a32e841b38360eb221d2803d4faf83567505fbfa63af1651fd5fd41589067973abfa047a3261447166504262cf6863a619d9370a1c61e75a81c5413eb9ce7f945f47dfe2f340c', 1797704132);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (5, 1, X'01000000018c971d315e42e2c2863334485cf51ab2b892972ec5e30f16e265d434945ab306036f5990acc08e42fafc0de10f7b75e5a1cdcff3f6c7fa53be051d9f45c9b7b5e2e7c1020f7dfc29fd34ee010b104f6066cd138f0b30a77c627758e22a42e0e1a7b63c4396e63f5371f1243587b31139da', 1797704132);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (6, 1, X'01000000017f64f2b1d5dcf938b0ca476ba6fbe9096b2d7da0ff882cba12e4ef26296cae512bd7ff8fb3ecaaaecca07989eb60fc7fc9281015178aa5b054138c9318c02173f0771867eab0043b552618755acc129743e0feadb994053a3cfe813fc449d63d40df0c50b4cd89ca1f882d2d469cc3bce1258231564c41', 1797704132);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (6, 2, X'01000000013f45668d510749347bd2adf80c55989d6fcf6e7fc1dbb27bb8a5a00c247b7565195e4c7f4d7901a4521a48230e4181c3c7ceecb1328a47445b2609828b200b23857c7c5be8a99493cc4ebe05ee4ca83156ae51286bf4f7b2966a7b3f34cc01789988e0a5bb471e8609449522f84a5b79740dbc0c8e5d1b', 1797704132);
INSERT INTO "recovery_key" (id, master_key_id, wrapped_master_key, check_value, created_at) VALUES (1, 1, X'01b1b3d69414c161a4da90c712ef3543b1ce1dafcac65e0b171cd1f34fd7ef9ae75260ee03c38950e2b1a8ca394a2d680f16bbec78eaa5b44d2edd9cbb', X'0561ca904c5812cbcee0a3590dd1769f65f7a7500a07ecc25057f62c9e0c11ac', 1797704132);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (1, 1797704132, 'container', 'keystore.init', 'success', 'recovery key 0561ca90', NULL);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (2, 1797704132, 'container', 'repository.create', 'success', 'repository web-app', NULL);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (3, 1797704132, 'container', 'environment.create', 'success', 'environment web-app/production', NULL);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (4, 1797704132, 'container', 'variable.set', 'success', 'global GLOBAL_PLAIN version 1 plain; created', 'variable:global:::GLOBAL_PLAIN');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (5, 1797704132, 'container', 'variable.set', 'success', 'global GLOBAL_SECURED version 1 secured; created', 'variable:global:::GLOBAL_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (6, 1797704132, 'container', 'variable.set', 'success', 'repository web-app REPO_PLAIN version 1 plain; created', 'variable:repository:web-app::REPO_PLAIN');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (7, 1797704132, 'container', 'variable.set', 'success', 'repository web-app REPO_SECURED version 1 secured; created', 'variable:repository:web-app::REPO_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (8, 1797704132, 'container', 'variable.set', 'success', 'environment web-app/production ENV_PLAIN version 1 plain; created', 'variable:environment:web-app:production:ENV_PLAIN');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (9, 1797704132, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 1 secured; created', 'variable:environment:web-app:production:ENV_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (10, 1797704132, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 2 secured', 'variable:environment:web-app:production:ENV_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (11, 1797704132, 'container', 'variable.disable', 'success', 'disabled expires=none; generation 1', 'variable:repository:web-app::REPO_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (12, 1797704132, 'container', 'variable.expiry', 'success', 'enabled, expires never, reminders none -> enabled, expires 2033-05-18 03:33 UTC, reminders 30, 7, 1 days before; generation 2', 'variable:environment:web-app:production:ENV_PLAIN');
INSERT INTO "access_integrity" (id, generation, set_mac, updated_at) VALUES (1, 2, X'8dcfbc2e1cb6d11ff93ca77a5d78443ec80750be4317ada97cca4b2c432c2df6', 1797704132);
INSERT INTO "variable_lifecycle" (scope, repository, environment, name, enabled, expires_at, remind_mask, updated_at, mac) VALUES (2, 'web-app', '', 'REPO_SECURED', 0, NULL, 0, 1797704132, X'd8b45e6102bc2fcf70b18f0f87a68996732a2819c65fee2d15b6b1ec3f771230');
INSERT INTO "variable_lifecycle" (scope, repository, environment, name, enabled, expires_at, remind_mask, updated_at, mac) VALUES (3, 'web-app', 'production', 'ENV_PLAIN', 1, 2000000000, 21, 1797704132, X'4630f7a15dcb9cf36512901106dd961e2133352c85b9b4fd520005ec04b99e99');

CREATE UNIQUE INDEX variables_identity
    ON variables (scope, ifnull(repository_id, 0), ifnull(environment_id, 0), name);
CREATE UNIQUE INDEX certificate_authorities_one_active ON certificate_authorities (state) WHERE state = 1;
CREATE INDEX certificates_identity ON certificates (identity_id);
CREATE UNIQUE INDEX certificates_one_current ON certificates (identity_id) WHERE state = 1;
CREATE UNIQUE INDEX certificates_one_previous ON certificates (identity_id) WHERE state = 2;
CREATE INDEX enrollment_tokens_identity ON enrollment_tokens (identity_id);
CREATE INDEX audit_log_subject ON audit_log (subject, id) WHERE subject IS NOT NULL;

PRAGMA application_id = 1397051969;
PRAGMA user_version = 6;
