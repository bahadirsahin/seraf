# Architecture decision records

Each file records one decision: the context, what was decided and what follows from it. See [ADR 0001](0001-record-architecture-decisions.md).

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-rust-for-the-server-and-the-cli.md) | Rust for the server and the CLI | Accepted |
| [0003](0003-grpc-over-mutual-tls-for-the-runner-api.md) | gRPC over mutual TLS for the runner API | Accepted (amended by 0018 and 0019) |
| [0004](0004-single-container-with-embedded-sqlite.md) | Single container with embedded SQLite | Accepted |
| [0005](0005-envelope-encryption-sealed-on-start-unsealed-from-the-container.md) | Envelope encryption; sealed on start, unsealed from the container | Accepted (amended by 0015) |
| [0006](0006-admin-users-are-created-only-from-inside-the-container.md) | Admin users are created only from inside the container | Accepted |
| [0007](0007-admin-ui-with-askama-and-htmx-reachable-only-through-an-ssh-tunnel.md) | Admin UI with askama and htmx, reachable only through an SSH tunnel | Accepted (amended by 0020) |
| [0008](0008-ci-style-variables-and-scopes.md) | CI-style variables and scopes | Superseded by 0017 |
| [0009](0009-runner-enrollment-with-one-time-tokens.md) | Runner enrollment with one-time tokens | Accepted (amended by 0018 and 0019) |
| [0010](0010-a-cli-for-runners-secrets-stay-out-of-argv-and-files.md) | A CLI for runners; secrets stay out of argv and files | Accepted (amended by 0019) |
| [0011](0011-distribution-and-signing.md) | Distribution and signing | Accepted (amended by 0021) |
| [0012](0012-repository-practices.md) | Repository practices | Accepted |
| [0013](0013-release-tags-are-created-locally-and-signed.md) | Release tags are created locally and signed | Accepted (amended by 0030) |
| [0014](0014-container-image-build.md) | Container image build: native per-architecture builds on Alpine | Accepted |
| [0015](0015-encrypted-store-key-hierarchy-and-database-layout.md) | Encrypted store: key hierarchy, sealing and database layout | Accepted (amended by 0016, 0017 and 0022) |
| [0016](0016-recovery-key-for-the-encrypted-store.md) | Recovery key for the encrypted store | Accepted (amended by 0022) |
| [0017](0017-ci-neutral-variables-scopes-and-platform-presets.md) | CI-neutral variables, scopes and platform presets | Accepted (amended by 0027) |
| [0018](0018-internal-ca-and-runner-enrollment.md) | Internal CA and runner enrollment | Accepted (amended by 0023 and 0027) |
| [0019](0019-runner-api-and-identities.md) | Runner API and identities | Accepted (amends 0003, 0009, 0010; amended by 0022, 0023 and 0027) |
| [0020](0020-admin-ui-and-operator-authentication.md) | Admin UI and operator authentication | Accepted (amends 0007; amended by 0022 and 0025) |
| [0021](0021-release-and-supply-chain.md) | Release and supply chain | Accepted (amends 0011; amended by 0030) |
| [0022](0022-master-key-rotation-backup-and-restore.md) | Master-key rotation, backup and restore | Accepted (amends 0015, 0016, 0019 and 0020; amended by 0023) |
| [0023](0023-ca-rotation-and-replace.md) | CA rotation and `ca replace` | Accepted (amends 0018, 0019 and 0022) |
| [0024](0024-variable-expiry-disable-and-notifications.md) | Variable expiry, enable/disable and expiry notifications | Accepted (amends 0015, 0016, 0019, 0020, 0022 and 0025) |
| [0025](0025-merge-editor-and-viewer-into-one-user-role.md) | Merge the editor and viewer roles into one user role | Accepted (supersedes the role table of 0020) |
| [0026](0026-multiline-and-file-variables.md) | Multiline and file variables | Accepted (amends 0010, 0015, 0019 and 0020) |
| [0027](0027-oidc-job-tokens.md) | OIDC job tokens | Accepted (amends 0017, 0018 and 0019) |
| [0028](0028-a-note-on-each-variable.md) | A note on each variable | Accepted (amends 0015 and 0022) |
| [0029](0029-remember-a-refused-older-copy.md) | Remember a refused older copy across seal and restart | Accepted (amends 0019 and 0023) |
| [0030](0030-who-creates-release-tags.md) | Who creates release tags | Accepted (amends 0013 and 0021) |
| [0031](0031-maintainer-tools-in-rust.md) | Maintainer tools in Rust | Accepted |
| [0032](0032-linux-packages-and-a-homebrew-tap.md) | Linux packages and a Homebrew tap for `seraf` | Accepted (extends 0021) |
