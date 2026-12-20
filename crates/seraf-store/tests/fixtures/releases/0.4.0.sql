-- Seraf upgrade database written by the code of v0.4.0, with the test KDF parameters.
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
    created_at  INTEGER NOT NULL, format INTEGER NOT NULL DEFAULT 1
    CHECK (format IN (1, 2, 3)), file_name TEXT
    CHECK (file_name IS NULL OR (format = 3 AND length(CAST(file_name AS BLOB)) BETWEEN 1 AND 128)), line_count INTEGER
    CHECK (line_count IS NULL OR line_count >= 0),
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

INSERT INTO "keystore" (id, master_key_id, wrapped_master_key, kdf_algorithm, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, kek_check, created_at, updated_at) VALUES (1, 1, X'01a4c3d8ea9a4f8884363fd7b9976aefe567572efae5dba94756577a0cf06158e6cde41a0b2a788b999d5f97aa9a903503a93fe2aecd3a278d38ce9c66', 1, 64, 1, 1, X'5c5c626b8083461913580ae1809f8168', X'0fbc529572b06bfcaed5efbe254ab2f40294db64015195d60325df3bc13f5b86', 1797714217, 1797714217);
INSERT INTO "repositories" (id, slug, created_at) VALUES (1, 'web-app', 1797714217);
INSERT INTO "environments" (id, repository_id, name, created_at) VALUES (1, 1, 'production', 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (1, 1, NULL, NULL, 'GLOBAL_PLAIN', 0, 1, 1797714217, 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (2, 1, NULL, NULL, 'GLOBAL_SECURED', 1, 1, 1797714217, 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (3, 2, 1, NULL, 'REPO_PLAIN', 0, 1, 1797714217, 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (4, 2, 1, NULL, 'REPO_SECURED', 1, 1, 1797714217, 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (5, 3, 1, 1, 'ENV_PLAIN', 0, 1, 1797714217, 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (6, 3, 1, 1, 'ENV_SECURED', 1, 2, 1797714217, 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (7, 2, 1, NULL, 'MULTI_NOTE', 0, 1, 1797714217, 1797714217);
INSERT INTO "variables" (id, scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) VALUES (8, 3, 1, 1, 'FILE_BLOB', 1, 1, 1797714217, 1797714217);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (1, 1, X'010000000145382601c7875e3124aad0ffa263a26a50a460e1e6c66bd9685ad5aecaa0c929a3e47419346603771ad7e24ea578a3871e666d1a57bd81266463200802eb63afd551f9b32237b6070c0c8bb93b199260b19825bcad6bb43b37ecdd5223da3e7a24ea5984a4c10fb0d6ad1dee', 1797714217, 1, NULL, 1);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (2, 1, X'0100000001ac9190e625f96c4f4fee5a152f2a363ef0dff309ef8bd96303e85673f385326f6851c6d0b6b80369d875518837f905d9fae0b69d2f87f329be4d1e30e4b96efe48b5539afb265b7ea5a0f96df884c4e39066fac5b71e171912296492d5f6fba5f21d08e96e7687fa896a240fef68', 1797714217, 1, NULL, 1);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (3, 1, X'01000000014082060e252caf2b71dcc8094c1c53887abe37e848c29d63561f8e2fe973a997cde3559382003bc57fa8f9132c1b422d08ca49cc291b00e22b4f5124acc93b31fc699217ce557be9778f938633bab6601e296c17de43a3d972af998f1a16cd87d20ab31efd2c1619d52fe3fae57e77a1', 1797714217, 1, NULL, 1);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (4, 1, X'01000000018d7b617395972d02d102ec6547405b5a4174162b4bf9fa772cea5c9f4f69e2d7dfb7f90befa9a7564d43d22cf2a27fa3d36295d9e8dec4ba8d37ed516f39452c96811d77820ab813f72d710a9cf5ab26d002851c54e4bb2c0f46f9dfbc563954a7568999112812cfe0263095baa829292de1', 1797714217, 1, NULL, 1);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (5, 1, X'0100000001d412ece431759e4b996b227d18964d98511341ea0d51e14af8ecf835cef0ecab032a79f85ad9fe32d0625b0703496eb91ed6c58688d96a4cae5cdddd7fe8a72e8ed2d9d8e838508fe1f5b4387f1b9bfeaf4e260bbaa8be5c934d4ef2f0d7a771e295edff158262ee046208684e79c2e057', 1797714217, 1, NULL, 1);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (6, 1, X'010000000146b5dfae99d2bf5b46b03cd898d1f5a9882560afe4722ea7b5fe993704814bebbd68708da640e27b2f02fb62058868993f363d7418c8416994c6b69b1d98fb0d8fbfe77ac2ead3afb65b0b56edc2848e747e72d786dd9a759cbaa3b4da42544e78f3b912ed61278141a8b73a1cbfc05af2feb9c9f0e84a', 1797714217, 1, NULL, 1);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (6, 2, X'0100000001243e2dd78799e3ad54f8feef97dc2c4cf487cce734610570cf0faf3da66ab7309ee849203b348d3292972305e79cbb97be8ac22e61617e5296bb6973074d77b75c1080658c439cfff95b8f174db16d864dc3e3f6ead425a6cab49a5352c714f430aff3f87360cfa50b3667b30c12ddcd43f3a49427ee24', 1797714217, 1, NULL, 1);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (7, 1, X'010000000150ac0d24d1bf00cd8f26cfd6404aa050c93488f51041bdc3c38a65fc3b7e7f8e72997063afb0a759755decdf811410cfc7e5d3f528d1374d8ea8960fb31301bb936f589d8dec0f9f7fca88dc24caa39003c976747841196bd1ff2aa7233dbbca947fed23da60ed8d86d306c1bce0aacbc43e5df8f52d708bf663', 1797714217, 2, NULL, 2);
INSERT INTO "variable_versions" (variable_id, version, value_blob, created_at, format, file_name, line_count) VALUES (8, 1, X'0100000001a949a2d6da482b12d623645180da3df21902814eda64f15afec349ad45b8941e70e25016c1d4ace0cfcc18e1316ef839cecd3a732c137828674355043986d4f1931dbaf5fd91c4b38967fe0067419630805add63498a1bf404c77e34b78ecb07f6380099aaf04ed0f96e6903383784f4211d31f9', 1797714217, 3, 'made-up-file.txt', 1);
INSERT INTO "recovery_key" (id, master_key_id, wrapped_master_key, check_value, created_at) VALUES (1, 1, X'017919c5611e54ca3b1258b36c4020eb4d8efe1bceb39c12581c0eed20bda6d6086b427afbd72835171620d6ec5fe7f638554f7e3912ce44a1032e58b8', X'818b69dad77065760e3000f92ed3732c411bc1a29b8efb91daf3aada105aa951', 1797714217);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (1, 1797714217, 'container', 'keystore.init', 'success', 'recovery key 818b69da', NULL);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (2, 1797714217, 'container', 'repository.create', 'success', 'repository web-app', NULL);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (3, 1797714217, 'container', 'environment.create', 'success', 'environment web-app/production', NULL);
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (4, 1797714217, 'container', 'variable.set', 'success', 'global GLOBAL_PLAIN version 1 plain; created; format=text', 'variable:global:::GLOBAL_PLAIN');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (5, 1797714217, 'container', 'variable.set', 'success', 'global GLOBAL_SECURED version 1 secured; created; format=text', 'variable:global:::GLOBAL_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (6, 1797714217, 'container', 'variable.set', 'success', 'repository web-app REPO_PLAIN version 1 plain; created; format=text', 'variable:repository:web-app::REPO_PLAIN');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (7, 1797714217, 'container', 'variable.set', 'success', 'repository web-app REPO_SECURED version 1 secured; created; format=text', 'variable:repository:web-app::REPO_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (8, 1797714217, 'container', 'variable.set', 'success', 'environment web-app/production ENV_PLAIN version 1 plain; created; format=text', 'variable:environment:web-app:production:ENV_PLAIN');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (9, 1797714217, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 1 secured; created; format=text', 'variable:environment:web-app:production:ENV_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (10, 1797714217, 'container', 'variable.set', 'success', 'environment web-app/production ENV_SECURED version 2 secured; format=text', 'variable:environment:web-app:production:ENV_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (11, 1797714217, 'container', 'variable.set', 'success', 'repository web-app MULTI_NOTE version 1 plain; created; format=multiline', 'variable:repository:web-app::MULTI_NOTE');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (12, 1797714217, 'container', 'variable.set', 'success', 'environment web-app/production FILE_BLOB version 1 secured; created; format=file; file_name="made-up-file.txt"; bytes=19', 'variable:environment:web-app:production:FILE_BLOB');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (13, 1797714217, 'container', 'variable.disable', 'success', 'disabled expires=none; generation 1', 'variable:repository:web-app::REPO_SECURED');
INSERT INTO "audit_log" (id, created_at, actor, action, outcome, detail, subject) VALUES (14, 1797714217, 'container', 'variable.expiry', 'success', 'enabled, expires never, reminders none -> enabled, expires 2033-05-18 03:33 UTC, reminders 30, 7, 1 days before; generation 2', 'variable:environment:web-app:production:ENV_PLAIN');
INSERT INTO "access_integrity" (id, generation, set_mac, updated_at) VALUES (1, 2, X'bc7b60663614d7e3f457ae78f8a569a38c9c17d5653d37b9798c5ab559a7445b', 1797714217);
INSERT INTO "variable_lifecycle" (scope, repository, environment, name, enabled, expires_at, remind_mask, updated_at, mac) VALUES (2, 'web-app', '', 'REPO_SECURED', 0, NULL, 0, 1797714217, X'e3de3b1027a6121846252531c4b0698e035808e6d4a851d2f5dca763b1c8f04b');
INSERT INTO "variable_lifecycle" (scope, repository, environment, name, enabled, expires_at, remind_mask, updated_at, mac) VALUES (3, 'web-app', 'production', 'ENV_PLAIN', 1, 2000000000, 21, 1797714217, X'48f765a66a7bab99db917c3b20faf52a9e8fb454212fabbe2b21ce3d839f4b26');

CREATE UNIQUE INDEX variables_identity
    ON variables (scope, ifnull(repository_id, 0), ifnull(environment_id, 0), name);
CREATE UNIQUE INDEX certificate_authorities_one_active ON certificate_authorities (state) WHERE state = 1;
CREATE INDEX certificates_identity ON certificates (identity_id);
CREATE UNIQUE INDEX certificates_one_current ON certificates (identity_id) WHERE state = 1;
CREATE UNIQUE INDEX certificates_one_previous ON certificates (identity_id) WHERE state = 2;
CREATE INDEX enrollment_tokens_identity ON enrollment_tokens (identity_id);
CREATE INDEX audit_log_subject ON audit_log (subject, id) WHERE subject IS NOT NULL;

PRAGMA application_id = 1397051969;
PRAGMA user_version = 7;
