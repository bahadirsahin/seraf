-- Seraf upgrade database written by the code of v0.2.0, with the test KDF parameters.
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

INSERT INTO "keystore" (id, master_key_id, wrapped_master_key, kdf_algorithm, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, kek_check, created_at, updated_at) VALUES (1, 1, X'01785148e8de0a0b8d7c3a5f9bacf7327e3e07d1fd2839abf598b9eca6c8f24a15b1b2c00540e1e9d82e2c63949cb83e5f032becc9c2f286647d97a87d', 1, 64, 1, 1, X'551ff0efb557ba4e339e4c293d78af88', X'16e5881cc995b5950e79f38a4ac155936d249d0add0f35e3ee4ca57827c98d24', 1797704120, 1797704120);
INSERT INTO "repositories" (id, slug, created_at) VALUES (1, 'web-app', 1797704120);
INSERT INTO "environments" (id, repository_id, name, created_at) VALUES (1, 1, 'production', 1797704120);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (1, 1, NULL, NULL, 'GLOBAL_PLAIN', 0, 1, 1797704120, 1797704120);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (2, 1, NULL, NULL, 'GLOBAL_SECURED', 1, 1, 1797704120, 1797704120);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (3, 2, 1, NULL, 'REPO_PLAIN', 0, 1, 1797704120, 1797704120);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (4, 2, 1, NULL, 'REPO_SECURED', 1, 1, 1797704120, 1797704120);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (5, 3, 1, 1, 'ENV_PLAIN', 0, 1, 1797704120, 1797704120);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (6, 3, 1, 1, 'ENV_SECURED', 1, 2, 1797704120, 1797704120);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (1, 1, X'010000000162f43d4c5d67b5019a839fa2d5a2977cfb94957f4772523a6770168bb33ec43615771d75aa2810c196e6fee5a6872fadb17a8f9f318f2aa136091914a569d7d9eacb08da0cbaa209252f0a925faed86e87467f4c91aab69db8c8fb234ca522f7c28b897f8db848cb3829ca74', 1797704120);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (2, 1, X'0100000001dcf328d5d9fae5ee6d8690f60a80d822e8e93864cddb2d0ed2304031c471d6785093065f5a0d689ee656ed2c28d21056c90f527335e1e818bcc4f119068de17f5f52ff2feeb5396530f26031221058ee4b0a6788cb28ff097ced78df31026e9dce95c39f0323e32aa09aba0512c6', 1797704120);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (3, 1, X'0100000001acc3e0548a2c103223f1129fd720f53f3c2034627dcbb526d0dce7e10d9f4b90218939542aba165659f24fd28a2615285ef5f4d0a33ac7cd7727671b071c6e4377da16e489ee2109528efdb5f36480c2dfcd4965d2e7a16fb7c88fd0fee9132de002dc625125e9da1803edc58634f75b', 1797704120);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (4, 1, X'0100000001a20287aa4f71c37ba8a8fa44d98911240a59cccaa0b327e597d6e8b5d6f4b523773f018d305386d749d63f99f66b4d4485f60f00192762593ae6ff7673570119c3af60fca779b02a209cd2b7abf04daf35f37970190c393ff1dd0bbeef63c6e16006edb5717fb765ad6866fc3efd3f0054e3', 1797704120);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (5, 1, X'01000000016d9a757d002045c0a5a531e291b00c5770fad7350e37ce6f5112d68afd610d5f3739bda5775e0b71e33627d0d734c52ea0af889ab96230a926f6f90b14e00f6933487c1ce3f855ad53f30af54df6d02a4f6b8828d034c1deda294d52c09a9f88b63fa290818d43c4b88d7f87780f840ef4', 1797704120);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (6, 1, X'01000000011b7a062f5bdc8e8a10604c1a414e2ff92c08e0b49b5190451c29fe95084282d4a3c66e62d7aa811caf4d1017fb15b16597065a55b0b8ca49635d5b2e05d1458e1911f3ccb5f0c08ffa870e70ee79514de3ee40f7e0b2578e680bfea374a02d72f15f059c35b72e6ba74b0b94f39d3e1dc5b0d39463eb25', 1797704120);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at) VALUES (6, 2, X'0100000001fde1aa02013a3f8095fa623bbdca6c7063ee3952b3d8f39de5bd0107af0341004f47735aa6994bc0b51563f1235d8420ae9e932807e06d7c8929d3e2f067d0d4090327a282fa651de5d481aed9ab772cb5e78ada8c09e0dfd9c35dbd0aee67582afa038f9e89f5063a43e86822edca2e7f85dcc9b5c836', 1797704120);
INSERT INTO "recovery_key" (id, master_key_id, wrapped_master_key, check_value, created_at) VALUES (1, 1, X'01f07798efad8b5238f42ed066493f402af241ca19ab462c9350f96992b449aada4ce5f55e9953d9d7c6cf56674078143d6f3644ad980d534eec2179f2', X'007fe3625b33dc77f268aaa2fe7fa8ddd2f61eef494566f79c74dc7eb9628cb4', 1797704120);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (1, 1797704120, 'container', 'keystore.init', 'success', 'recovery key 007fe362');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (2, 1797704120, 'container', 'repository.create', 'success', 'repository web-app');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (3, 1797704120, 'container', 'environment.create', 'success', 'environment web-app/production');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (4, 1797704120, 'container', 'variable.set', 'success', 'global GLOBAL_PLAIN version 1 plain; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (5, 1797704120, 'container', 'variable.set', 'success', 'global GLOBAL_SECURED version 1 secured; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (6, 1797704120, 'container', 'variable.set', 'success', 'repository web-app REPO_PLAIN version 1 plain; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (7, 1797704120, 'container', 'variable.set', 'success', 'repository web-app REPO_SECURED version 1 secured; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (8, 1797704120, 'container', 'variable.set', 'success', 'environment web-app/production ENV_PLAIN version 1 plain; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (9, 1797704120, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 1 secured; created');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail) VALUES (10, 1797704120, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 2 secured');

CREATE UNIQUE INDEX variables_identity
    ON variables (scope, ifnull(repository_id, 0), ifnull(environment_id, 0), name);
CREATE UNIQUE INDEX certificate_authorities_one_active ON certificate_authorities (state) WHERE state = 1;
CREATE INDEX certificates_identity ON certificates (identity_id);
CREATE UNIQUE INDEX certificates_one_current ON certificates (identity_id) WHERE state = 1;
CREATE UNIQUE INDEX certificates_one_previous ON certificates (identity_id) WHERE state = 2;
CREATE INDEX enrollment_tokens_identity ON enrollment_tokens (identity_id);

PRAGMA application_id = 1397051969;
PRAGMA user_version = 5;
