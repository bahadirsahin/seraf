# 5. Envelope encryption; sealed on start, unsealed from the container

- Status: Accepted; key hierarchy amended by [ADR 0015](0015-encrypted-store-key-hierarchy-and-database-layout.md)
- Date: 2026-12-15

## Context

A stolen volume or backup must not reveal secrets. The key that decrypts them therefore cannot be stored next to them.

## Decision

Encrypt every value with **AES-256-GCM** using per-value data keys (envelope encryption), with the row identity as associated data so ciphertexts can't be swapped between rows. Data keys are wrapped by a master key derived from an **unseal passphrase with Argon2id**; the master key exists only in memory. After every start the server is **sealed** and serves nothing until an operator runs `docker exec -it serafd /serafd unseal` and types the passphrase.

## Consequences

- The database, volume and backups are useless without the passphrase.
- Every restart needs a human (or a later auto-unseal mechanism). This is a deliberate trade-off.
- Unsealing is not available in the UI, because the UI's own secrets (for example TOTP keys) need the master key.
