-- Seraf upgrade database written by the code of v0.1.0, with the test KDF parameters.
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
) STRICT;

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

INSERT INTO "keystore" (id, master_key_id, wrapped_master_key, kdf_algorithm, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, kek_check, created_at, updated_at) VALUES (1, 1, X'01521b80efdc82d34f6d3327011a80af5f20d274e096b527cb4be709a4540ac54580f76f7b5e6669cb9dd2d6f51e0881951615233e7df59ebc4d696cbc', 1, 64, 1, 1, X'e6882ff0437f37f9b11180317be2d892', X'6c14cf6f828c9c39bc3066cc065e52b6b406a8ee5742abf3a277c525e6fba7a5', 1797704107, 1797704107);
INSERT INTO "repositories" (id, slug, created_at) VALUES (1, 'web-app', 1797704107);
INSERT INTO "environments" (id, repository_id, name, created_at) VALUES (1, 1, 'production', 1797704107);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (1, 1, NULL, NULL, 'GLOBAL_PLAIN', 0, 1, 1797704107, 1797704107);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (2, 1, NULL, NULL, 'GLOBAL_SECURED', 1, 1, 1797704107, 1797704107);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (3, 2, 1, NULL, 'REPO_PLAIN', 0, 1, 1797704107, 1797704107);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (4, 2, 1, NULL, 'REPO_SECURED', 1, 1, 1797704107, 1797704107);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (5, 3, 1, 1, 'ENV_PLAIN', 0, 1, 1797704107, 1797704107);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (6, 3, 1, 1, 'ENV_SECURED', 1, 2, 1797704107, 1797704107);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (1, 1, X'01000000016b92c7874e8f137bdbac1fcefc9b993139952eaebc0a526ebee6aa39cea92dba8dc1bb175e257a38d9adf2abdec37c1b5f7000c60c89940e377051ce83f7fb46f2ee2bc23eb10c2f67f959e0ca0b9155f3fe47bf1d9352ec21c3cfa4f649fe7c1f827aa2a23cac9b3884e118', 1797704107);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (2, 1, X'010000000155423e5b0537c0da37880d9bfe1d3d35377279a1d6eb65c02c81c635a0296bda1367a2735f37bcdfcbdd7ee1053ebecf491fe6229701718b028d2ef37a0e6a0b0e0ee81e316afb12d76574516a3b907ba64afe7a8585d342705999d0790da1515a4cc0c86553d87c094a411b7bd4', 1797704107);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (3, 1, X'01000000019d201f3073f8a8b43f3e1c57b50ab4cac83864a344ca239ebf1737c3546e6d4a23e01a4c1724626a19f29e1763f70a8f266e84d5a6ca96fdaeed4afbbf1055452db5d8901deb2aba2b0d066acbc004c013e133fe2d54f47155e2a2f35dfa68888696d4df0861c6f7e77b126972e38217', 1797704107);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (4, 1, X'01000000010b2d7aab8cb4c3ac459a3d92eaea7d622fb3b14b8bae171bb03209adb12e5ef95e573c4455e5e67d4b3f8b7e82c4724197a7f621d62cf25a8a338093d83780d2db61ca4002ac71c3303c27cb6441e0a64bbae282cd4d6a75fed63e70d3bc54ecc3c3efdfb870d5739753761bcc483ee5a7d4', 1797704107);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (5, 1, X'0100000001f521c256f960dadfd7541aa98d96f508e686e08969a3a58b37f062b6620436c5b4a85409610f99d9709aea5cc0f0f9682cb592dc0f15501862f2b49038c6064476b7d6f531915a07b4166f47e0cbf8ab583a16713be84a19b48dcfe028fa9f0f22e9b6192701cf99fd2b1eab5ccb63de2a', 1797704107);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (6, 1, X'01000000016d2b8e6dcf323dfa05ac57c153a1b2778fbd1820bde740d2cc8420974ef04c70b43f134dde66c3b13a83da5dc44ab7c70203e278edd185d99ac1074eab464577ab3dba7932d296e867274182b77a0e45b98035726f8a185535bdd2a66d09d612c3eee864541363f5f8318b0db8a409711167bac2848ac1', 1797704107);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (6, 2, X'0100000001d8f70ab7a5787641bbe656b21a06c17392ff3f226fb79acf81a87bcd6a4ae022a1a3fa5da568575c676e7ebc166b3d27b696e15833522bcc4c3a53325f7e92eb6138cff5adbe92127972236d6064099d784f9a52533d56d35c579540d6a0e61f36f09712b38402e83a339df19eeafc57e108007564594e', 1797704107);
INSERT INTO "recovery_key" (id, master_key_id, wrapped_master_key, check_value, created_at) VALUES (1, 1, X'0167c1eecbe45e845ce9a7cbd303c63ad638ab93bb005a7bc548234385b4c9bad0c94225708314c5654fc9b691f0ede1617f1c038458b178217b11432f', X'cb4a3e81c7d9c2d564199448f1afd330860cb7b226dfa6f6be836c11f2eb141f', 1797704107);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (1, 1797704107, 'container', 'keystore.init', 'success', 'recovery key cb4a3e81');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (2, 1797704107, 'container', 'repository.create', 'success', 'repository web-app');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (3, 1797704107, 'container', 'environment.create', 'success', 'environment web-app/production');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (4, 1797704107, 'container', 'variable.set', 'success', 'global GLOBAL_PLAIN version 1 plain; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (5, 1797704107, 'container', 'variable.set', 'success', 'global GLOBAL_SECURED version 1 secured; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (6, 1797704107, 'container', 'variable.set', 'success', 'repository web-app REPO_PLAIN version 1 plain; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (7, 1797704107, 'container', 'variable.set', 'success', 'repository web-app REPO_SECURED version 1 secured; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (8, 1797704107, 'container', 'variable.set', 'success', 'environment web-app/production ENV_PLAIN version 1 plain; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (9, 1797704107, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 1 secured; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (10, 1797704107, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 2 secured');

CREATE UNIQUE INDEX variables_identity
    ON variables (scope, ifnull(repository_id, 0), ifnull(environment_id, 0), name);
CREATE UNIQUE INDEX certificate_authorities_one_active ON certificate_authorities (state) WHERE state = 1;
CREATE INDEX certificates_identity ON certificates (identity_id);
CREATE UNIQUE INDEX certificates_one_current ON certificates (identity_id) WHERE state = 1;
CREATE UNIQUE INDEX certificates_one_previous ON certificates (identity_id) WHERE state = 2;
CREATE INDEX enrollment_tokens_identity ON enrollment_tokens (identity_id);

PRAGMA application_id = 1397051969;
PRAGMA user_version = 4;
