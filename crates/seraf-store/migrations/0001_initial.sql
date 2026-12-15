-- Seraf database schema, version 1. See ADR 0014. Timestamps are Unix seconds, UTC.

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

CREATE UNIQUE INDEX variables_identity
    ON variables (scope, ifnull(repository_id, 0), ifnull(environment_id, 0), name);

CREATE TABLE variable_versions (
    variable_id INTEGER NOT NULL REFERENCES variables (id) ON DELETE CASCADE,
    version     INTEGER NOT NULL CHECK (version >= 1),
    value_blob  BLOB    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (variable_id, version)
) STRICT, WITHOUT ROWID;
