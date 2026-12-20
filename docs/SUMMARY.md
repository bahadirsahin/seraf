# Summary

[Introduction](introduction.md)

# Operators

- [Install and verify a release](release.md)
- [Run the server container](container.md)
- [Operate serafd](operations.md)

# Runners

- [Install and use seraf on a runner](runners.md)

# Decisions

- [Architecture decision records](adr/README.md)
  - [1. Record architecture decisions](adr/0001-record-architecture-decisions.md)
  - [2. Rust for the server and the CLI](adr/0002-rust-for-the-server-and-the-cli.md)
  - [3. gRPC over mutual TLS for the runner API](adr/0003-grpc-over-mutual-tls-for-the-runner-api.md)
  - [4. Single container with embedded SQLite](adr/0004-single-container-with-embedded-sqlite.md)
  - [5. Envelope encryption; sealed on start, unsealed from the container](adr/0005-envelope-encryption-sealed-on-start-unsealed-from-the-container.md)
  - [6. Admin users are created only from inside the container](adr/0006-admin-users-are-created-only-from-inside-the-container.md)
  - [7. Admin UI with askama and htmx, reachable only through an SSH tunnel](adr/0007-admin-ui-with-askama-and-htmx-reachable-only-through-an-ssh-tunnel.md)
  - [8. CI-style variables and scopes](adr/0008-ci-style-variables-and-scopes.md)
  - [9. Runner enrollment with one-time tokens](adr/0009-runner-enrollment-with-one-time-tokens.md)
  - [10. A CLI for runners; secrets stay out of argv and files](adr/0010-a-cli-for-runners-secrets-stay-out-of-argv-and-files.md)
  - [11. Distribution and signing](adr/0011-distribution-and-signing.md)
  - [12. Repository practices](adr/0012-repository-practices.md)
  - [13. Release tags are created locally and signed](adr/0013-release-tags-are-created-locally-and-signed.md)
  - [14. Container image build: native per-architecture builds on Alpine](adr/0014-container-image-build.md)
  - [15. Encrypted store: key hierarchy, sealing and database layout](adr/0015-encrypted-store-key-hierarchy-and-database-layout.md)
  - [16. Recovery key for the encrypted store](adr/0016-recovery-key-for-the-encrypted-store.md)
  - [17. CI-neutral variables, scopes and platform presets](adr/0017-ci-neutral-variables-scopes-and-platform-presets.md)
  - [18. Internal CA and runner enrollment](adr/0018-internal-ca-and-runner-enrollment.md)
  - [19. Runner API and identities](adr/0019-runner-api-and-identities.md)
  - [20. Admin UI and operator authentication](adr/0020-admin-ui-and-operator-authentication.md)
  - [21. Release and supply chain](adr/0021-release-and-supply-chain.md)
  - [22. Master-key rotation, backup and restore](adr/0022-master-key-rotation-backup-and-restore.md)
  - [23. CA rotation and `ca replace`](adr/0023-ca-rotation-and-replace.md)
  - [24. Variable expiry, enable/disable and expiry notifications](adr/0024-variable-expiry-disable-and-notifications.md)
  - [25. Merge the editor and viewer roles into one user role](adr/0025-merge-editor-and-viewer-into-one-user-role.md)
  - [26. Multiline and file variables](adr/0026-multiline-and-file-variables.md)
  - [27. OIDC job tokens](adr/0027-oidc-job-tokens.md)
  - [28. A note on each variable](adr/0028-a-note-on-each-variable.md)
  - [29. Remember a refused older copy across seal and restart](adr/0029-remember-a-refused-older-copy.md)
  - [30. Who creates release tags](adr/0030-who-creates-release-tags.md)
  - [31. Maintainer tools in Rust](adr/0031-maintainer-tools-in-rust.md)
  - [32. Linux packages and a Homebrew tap for `seraf`](adr/0032-linux-packages-and-a-homebrew-tap.md)
