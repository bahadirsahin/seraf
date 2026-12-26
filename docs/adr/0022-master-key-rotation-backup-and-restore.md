# 22. Master-key rotation, backup and restore

- Status: Accepted (amends [ADR 0015](0015-encrypted-store-key-hierarchy-and-database-layout.md), [ADR 0016](0016-recovery-key-for-the-encrypted-store.md), [ADR 0019](0019-runner-api-and-identities.md) and [ADR 0020](0020-admin-ui-and-operator-authentication.md))
- Date: 2026-12-17

## Context

ADR 0015 and ADR 0016 say that changing the passphrase or the recovery key keeps the same master key. After a real leak of a credential together with a copy of the database, the master key must be replaced. M1 has no way to do that. ADR 0015 also says to take backups with the container stopped, and it has no restore.

Rotation, backup and restore interlock. A rekey makes older backups stale. A restore brings back older access data, which ADR 0019 calls a rollback.

Attackers considered:
- **Someone with an old passphrase or recovery key and an old copy of the database.** They must not open any copy taken after a rekey.
- **Someone with a backup file.** They must learn no value without the passphrase or recovery key that was valid when the backup was taken.
- **Someone who can swap the backup file** before a restore. A crafted file must not harm the server, and a genuine but older file must not silently bring back revoked access.
- **A crash or a kill** during a rekey or a restore. The store must never be half changed.
- **An operator mistake.** A restore must not destroy a live database.

Out of scope, as in ADR 0015: the memory of the daemon, and anyone who is already root on the host.

## Decision

### Rekey: what it is

`serafd rekey` replaces the master key in one SQLite transaction. The server stays unsealed and keeps serving. The new master key gets the next key id (old id + 1).

| Command | Changes |
|---|---|
| `passphrase change`, `passphrase reset`, `unseal --recovery` | the passphrase wrap only; same master key |
| `recovery rotate` | the recovery wrap only; same master key |
| `rekey` | a new master key, and every item bound to it |

When to use which:
- A credential was seen by someone who has no copy of the database: `passphrase change` or `recovery rotate`.
- A credential may have leaked together with a copy of the database, or you want a routine key replacement: `rekey`.
- After a confirmed leak with a database copy, `rekey` stops the old master key from opening any later copy. It does not help for the copy that leaked. See "Limits".

### Re-encrypt every value

Rekey re-encrypts every encrypted item under a fresh data key. It does not only re-wrap data keys. The associated data of a value contains `master_key_id`, so a value whose data key was only re-wrapped would fail to authenticate under the new key. ADR 0015 said that rotation "rewraps data keys without re-encrypting values". That was wrong; see the amendment to ADR 0015.

Reasons to also use a new key id:
- With the same id, old and new blobs would look alike. With a new id, a row spliced in from a copy that is older than the rekey is refused by its id alone (`UnknownMasterKey`).
- Decrypting every item proves that the whole store is readable before the commit.
- The cost is small. A value is at most 64 KiB, and AES-GCM is fast.

Trade-off: the pause grows with the total size of the values. If a store ever grows so large that the pause passes the 30 s request timeout, a new value format without the master key id in its associated data, and a batched rekey, would be the answer. That is not needed now.

### Everything bound to the master key

Nothing else in the store uses the master key.

| Item | Rekey action |
|---|---|
| Passphrase wrap (`keystore`) | New salt and `KdfParams::RECOMMENDED`; wraps the new master key; the new passphrase may equal the old one |
| Recovery wrap (`recovery_key`) | A new recovery key, made by the client and confirmed before it is sent (as in `init`) |
| Values (`variable_versions.value_blob`) | Re-encrypt, one row at a time, under a fresh data key |
| CA private keys (`certificate_authorities.key_blob`) | Re-seal, then recompute the row MAC |
| `operator_users.password_blob` and `totp_blob` | Re-wrap under the new key, with the same context |
| Recovery-code hashes, keyed with `HKDF(mk, "seraf/ui-recovery-code")` | Delete all rows. A keyed hash cannot be re-keyed without the plaintext code |
| Row MACs of the access tables | Verify under the old key, recompute under the new key |
| Set MAC and generation | Generation + 1, new set MAC |
| Enrollment-token verifiers | Delete unused rows (the secret is not stored, so the verifier cannot be recomputed). Keep used rows with new row MACs |
| Server TLS keys, CA certificate and pin | Not derived from the master key; unchanged. Runners keep their `ca.pem` and pin |
| Audit log | Not protected (ADR 0016). One `keystore.rekey` entry |

A test lists every `BLOB` column and every label given to the key derivation, and compares them with an allow-list. A new encrypted column fails CI until rekey handles it.

### Credentials and authorization

- **The current passphrase is required.** This keeps the rule of ADR 0016: anything that installs a new way to open the master key needs an existing one. Access to the control socket alone cannot rekey to a passphrase the caller knows.
- **A new passphrase is always asked, typed twice.** The operator may type the current one again to keep it. The outcome says "kept" or "replaced". This is useful when only the recovery key leaked.
- **A new recovery key is always issued.** The daemon never holds the recovery key (ADR 0016). A possibly leaked key must not survive a rekey.
- **The store must be unsealed.**

### Steps

1. Take the key-derivation gate. The state must be unsealed.
2. Open the keystore with the current passphrase and check that it gives the master key in memory. A failure is audited as `keystore.rekey` with the outcome `denied`, best effort.
3. Check the new passphrase.
4. Generate the new master key with the next id.
5. Derive the new wrap keys and build both wraps. This runs Argon2 twice, one after the other, before any data lock is taken, so runners never wait for it. Peak memory stays 128 MiB.
6. Take the key lock for writing, then the connection, then start an `IMMEDIATE` transaction:
   1. Access data: refuse unless it is verified; check that the stored integrity data equals the data in memory; re-seal the CA keys; delete unused tokens; recompute every row MAC and the set MAC under the new key with generation + 1. Skip this when the access data is empty.
   2. Values: read, re-encrypt and update each row.
   3. Operator credentials and recovery codes, as in the table.
   4. Write both wraps.
   5. Write one `keystore.rekey` audit entry.
   6. Commit.
7. Checkpoint the WAL (`wal_checkpoint(TRUNCATE)`), as ADR 0016 does after replacing a wrap.
8. Install the new access data and the new master key in memory. The old master key is zeroized when dropped.

The lock order stays: key-derivation gate, keys, connection, access.

A plan call needs no secrets. It decrypts everything with the current master key, throws the plaintext away and returns counts, the unused tokens, the users who will be signed out, the generation, the database size, the free disk space and a list of blockers.

### Atomicity and crashes

One transaction, not a resumable process. A crash, a kill or a power loss before the commit leaves only uncommitted WAL frames, which SQLite rolls back. The old passphrase, the old recovery key and every value stay as they were. After the commit everything is new. There is never a mixed state and never two master keys on disk.

- **A broken connection after the request was sent.** The client does not know the result. It says to run `serafd recovery status`. If that shows the new recovery key ID, the rekey finished. If not, discard the new key; the old credentials still work.
- **`docker stop` during a rekey.** Shutdown waits for the gate. After the stop time (10 s by default, 30 s for a container started by `run.sh`) Docker sends SIGKILL, and the transaction rolls back.
- **Disk.** The WAL grows to about the size of the database. The plan checks the free space before it asks for anything.

### Online behaviour

- **Runners.** Calls wait while the rekey holds the key lock, then succeed. There is no error, no new enrollment and no pin change. The runner API listener is not cycled, because the server key and the CA key in memory stay valid. Nothing is disconnected.
- **Enrollment.** An unused token gets the existing text: ask an operator for a new token. An `Enroll` that verified its token before the rekey is refused when it re-checks the token inside its transaction.
- **UI.** Requests wait. Users who were `active` or `recovery_codes_pending` are signed out, because their epoch rises, and get a new set of recovery codes at their next sign-in. Users in `pending_setup` keep their temporary password, which is re-encrypted.
- **Control socket.** It serves one request at a time, so `status` waits for the rekey.

### Command and messages

`docker exec -it serafd /serafd rekey`. It needs a terminal; there is no `--yes`.

1. The plan is shown before any secret is typed: what will be re-encrypted, the generation change, the unused tokens that will stop working, the UI users who will be signed out, and `Continue? Type yes:`.
2. The current passphrase, then the new passphrase twice.
3. The new recovery key is shown, the screen is cleared and the operator types it back.
4. The request is sent. A wrong current passphrase gets up to the usual number of attempts, and the confirmed key is kept for them.
5. The outcome and the next steps: keep the new recovery key and destroy the old sheet; take a new backup, and delete older backups if a credential leaked; create new enrollment tokens; after a confirmed leak with a database copy, also rotate every secret at its source, run `serafd user reset NAME` for each UI user, and read "Limits".

Every refusal says what to do next:

| Situation | Message ends with | Exit |
|---|---|---|
| Sealed | run `serafd unseal`, then `serafd rekey` again | 1 |
| Not initialized | run `serafd init` | 1 |
| Access data not verified | run `serafd access verify`, then `access accept` or `access reset`, then `serafd rekey` again | 1 |
| A value does not decrypt | delete it with `serafd var rm`, set it again, run `serafd rekey` again; nothing was changed | 1 |
| A UI credential does not decrypt | run `serafd user reset USER`, then `serafd rekey` again; nothing was changed | 1 |
| A CA key does not decrypt | see `serafd status`; restore from a backup if the CA is damaged; nothing was changed | 1 |
| Not enough disk | free space on the database volume, then run `serafd rekey` again | 1 |
| Wrong passphrase, three times | the existing text, and the new recovery key was not installed: discard it | 3 |
| Connection lost after sending | run `serafd recovery status` and read the key ID, as above | 1 |

### Limits of a rekey

- It stops the old master key from opening any copy taken later. It does not change anything in a copy taken before. Values, the CA key, password hashes and TOTP keys in a leaked copy stay compromised.
- Rotate those values at their source and run `serafd user reset` for every UI user.
- **The CA key gap.** Rekey does not change the CA key. After a confirmed leak of a credential together with a database copy, the CA key is exposed too. The only complete recovery today is a new store. This is documented now. ADR 0023 decides how `serafd ca replace`, run right after `serafd rekey`, closes this gap; rekey alone leaves runner certificates minted with the leaked CA key working.
- Backups taken before a rekey still open with the old credentials. After a leak-driven rekey, delete them.

### Backup

- **Online.** `serafd backup` runs `VACUUM INTO` on the daemon's own connection, under the connection lock. `locking_mode=EXCLUSIVE` forbids a second connection. The statement gives one consistent snapshot of committed data. The copy is compact and carries no freed pages. A spike in the first store change must show that `VACUUM INTO` works with the store's pragmas (`DEFENSIVE`, `EXCLUSIVE`, WAL, `trusted_schema=OFF`). The fallback is the online backup API.
- **Any seal state** except uninitialized. The database is ciphertext, so no key is needed. While the store is unsealed, the access data of the copy is also verified with the key in memory, so the summary shows a verified generation.
- **Output: standard output by default, or `--dir DIR`.** The image is distroless and has no shell, so files left in `/data/backups` could be neither listed nor deleted. Standard output puts the file on the host, where normal tools manage retention and encryption, for example `| age -r KEY`. The daemon writes a staging file on `/data`, checks it and tells the client its path. The client streams it to standard output, refuses a terminal, and deletes it. `--dir` is for a host directory mounted into the container. It must exist, be absolute, be a real directory owned by serafd's user, and have no group or other access. serafd never creates it. The file is named `seraf-<UTC>-g<generation>.db`; it is written under a temporary name, synced and renamed. Staging files are created with `O_CREAT|O_EXCL|O_NOFOLLOW` and mode 0600. Stale staging files are removed when `serve` starts and before each backup.
- **Checks on the copy.** `integrity_check`, `application_id`, `user_version`, the exact schema, and that the keystore row loads. Then sync, rename, and sync of the directory. A `store.backup` audit entry goes into the live database.
- **Summary on standard error.** The generation (verified, or "as stored" when sealed) and the time of the last access change; the master key id, the recovery key ID and the time the passphrase was set; counts and size; and which passphrase or recovery key opens the file.

### What a backup contains

The whole database: wrapped master keys, encrypted values, encrypted CA keys, encrypted operator credentials, keyed recovery-code hashes, MAC-protected access data, and the plaintext metadata and audit log.
- The secrets rest on the passphrase that was valid when the backup was taken (Argon2id, 128 MiB, 3 passes) or on that recovery key (256 bits).
- Metadata is readable: variable, repository and environment names, identities, rules and the audit log. Encrypt the file on the host if that matters.
- A later passphrase change, recovery rotation or rekey does not protect existing backups.

### Restore

`serafd restore` is offline. It runs in a one-off container, reads the backup from standard input and writes only into an empty or uninitialized volume.

```
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --ulimit core=0 \
  -v serafd-data-restored:/data "$IMAGE" restore < seraf-backup.db
```

Steps:
1. Refuse a terminal on standard input.
2. Refuse if the target database or its `-wal`, `-shm` or `-journal` files exist, unless that database is uninitialized (no keystore row). The message says to restore into a new volume.
3. Stream the input to a staging file created with `O_EXCL`, mode 0600.
4. Open it read-only with `immutable=1`, `DEFENSIVE`, `trusted_schema=OFF` and `cell_size_check=ON`.
5. Check `application_id`; `user_version` not newer than supported; `integrity_check`; `foreign_key_check`; the exact schema of its own version; and that the keystore and recovery rows load.
6. `VACUUM INTO` a temporary name, sync, rename to the database name, sync the directory, delete the staging file.
7. With a plain connection, and without migrating, in one transaction: if `access_integrity` has a row, set the set MAC to 32 zero bytes; if `audit_log` exists, insert `store.restore`.
8. Print the summary and the next steps: deploy on the new volume; unseal with the passphrase that was valid at backup time, or the recovery key whose ID is shown; review with `identity ls` and `rule ls` and revoke again what was revoked after the backup; run `access verify`, then `access accept --generation N --fingerprint F`; remove the old volume when satisfied.

Why:
- **An empty volume** means a restore can never destroy anything, so it needs no confirmation and works with a pipe. The old volume stays as the fallback until `docker volume rm`.
- **No migration.** The same command can restore a backup taken before an upgrade, so it works as a downgrade. `serve` migrates later. Migrations only go forward (ADR 0015), so a backup is the only way back.
- **A forced review.** A restore can bring back identities that were revoked after the backup (ADR 0019, "Limits"). The zeroed set MAC makes the next unseal fail the access check. The runner API stays closed and enrollment is refused until the operator runs `serafd access accept`. The UI and the control socket keep working. This reuses `access verify` and `access accept` and needs no migration.
- **Advice for a restore.** When the stored set MAC is all zeros, the integrity report says it was restored from a backup: review the data, then accept it; if you did not run `serafd restore`, someone changed the database, and `serafd access reset` is the safer choice. Without this text, the usual advice would be wrong after a restore.

If operators find "failed its integrity check" alarming after a planned restore, a separate "restored" state could replace the zeroed MAC. It would need a migration. That is not done now.

### Restoring onto a new host

Use the same command on the new host, with a new volume. Then:
- `serve --server-name` must list the names runners use. The CA pin is unchanged, so `ca.pem` and the pin stay valid.
- Runners that enrolled or renewed after the backup get `unknown-certificate` and enroll again.
- Tokens, identities, rules, UI users and variable changes made after the backup are missing. The audit log of the old server, if it survived, lists them.

### Rollback signals

Nothing on the volume can prove that it is current (ADR 0015, ADR 0019). This ADR adds signals and a procedure outside the volume. It does not promise detection.
- `serafd status` and the unseal log line show the access state, the generation and the time of the last change.
- The backup summary and the `store.backup` audit detail name the generation.
- After an unexpected restart or any restore, compare `serafd status` with the last `generation` line that the previous container logged. A lower generation, or an older "last change", means the database is older than the one serafd last ran with: revoke again. Container logs are lost when a container is re-created, so ship them to journald or syslog if this check matters.
- Runners whose newer certificates the server does not know get `unknown-certificate`.
- After a rekey, rows spliced in from an older copy fail with `UnknownMasterKey`.

A later option, not in M3: runners remember the highest generation they have seen. That needs an additive proto field.

### Commands and exit codes

- `serafd backup [--dir DIR]`: exit 0 on success; 1 on an error (not initialized, standard output is a terminal, unsafe or missing `--dir`, the copy check failed, disk full, a write failed); 4 if the daemon is not running. A failed run can leave a partial file on the host; the message says to delete it and try again. Run it with `umask 077`.
- `serafd restore [--db PATH]`: exit 0; 1 for an invalid input or a target that is not empty; 2 for usage errors. It never talks to the control socket.
- `serafd rekey`: as in the table above.

Every message ends with the next step, for example:
- `standard output is a terminal: redirect it to a file (backup > seraf-backup.db) or use --dir`;
- `/backup does not exist in the container: mount a host directory there with --mount type=bind,source=DIR,target=/backup`;
- `DIR is not owned by uid 65532 or is open to others: on the host run install -d -m 0700 -o 65532 -g 65532 DIR`;
- `the backup was written by a newer serafd (schema N, this one supports M): restore it with that version or newer`;
- `the input is not a Seraf backup: check the file`;
- `the backup's schema differs from what serafd creates for its version: it was modified; use another backup`;
- `/data already holds an initialized database: restore writes only into an empty volume; create one with docker volume create NAME`.

### Containers

- The image needs no change: no new paths, and `/data` already belongs to uid 65532 with mode 0700. A new named volume copies that ownership.
- `--dir` needs `--mount type=bind`, not `-v`, because `-v` creates a missing source as `root:root`.
- Staging needs free space on `/data` about equal to the database size. `/tmp` is a small tmpfs and is not used.
- `status` and `health` wait while `VACUUM INTO` runs.
- Cron and systemd-timer examples, retention and encryption go into the operations guide.

### Audit

New actions: `keystore.rekey`, `store.backup` and `store.restore`. Their details are fixed texts that may name key IDs, counts and the generation; never a passphrase, a key or a value.

### Threats

| Attacker | Prevented | Not prevented |
|---|---|---|
| Holder of an old passphrase or recovery key and an old database copy | Opening any copy taken after a rekey; reading values set after it; splicing old rows into the live store | Everything in copies from before the rekey, including the CA key |
| Same-uid process with access to the control socket | Rekeying to a passphrase or recovery key it knows (it needs the current passphrase) | Reading counts and names from the plan |
| Writer of the volume, before a rekey | Laundering tampered rows: rekey refuses unless the access data is verified and every item decrypts | A full rollback before the rekey (ADR 0019) |
| Crash or kill during a rekey | A half-rekeyed store | |
| Holder of a backup file | Reading values without the passphrase or recovery key that was valid at backup time | Metadata and the audit log; guessing a weak passphrase offline; using a credential that was valid at backup time |
| Someone who swaps the backup file | A crafted file (defensive SQLite settings, integrity and exact schema checks, AEAD and MACs at unseal, forced access review) | A genuine but older backup; the summary shows its time, generation and key ID |
| Operator mistake | Overwriting a live database: the target must be empty and the copy is checked before the rename | |
| Symlink tricks in `--dir` or in staging | Writing outside the intended place (`O_EXCL`, `O_NOFOLLOW`, directory checked without following links) | |

### Tests

- **Rekey:** a round trip of every value (all scopes, several versions); every blob header has the new id and the old key gets `UnknownMasterKey`; the old passphrase and recovery key fail and the new ones work; keeping the passphrase works; the CA key bytes and the pin are unchanged; the generation is + 1 and unused tokens are gone; credentials open under the new key; recovery codes are gone and `active` users are `recovery_codes_pending`; a fault injected at each stage, and a process abort inside the transaction, leave the old state intact; refusals; the WAL is empty after the rekey; a concurrent reader blocks, then reads correct values; exactly one audit entry and no secret in any message; the inventory guard.
- **Backup:** works sealed and unsealed; the copy unseals and reads back; a writer thread during the backup does not break the copy; mode 0600 and the file name; stale staging files are cleaned; a deleted variable's ciphertext is absent; an unsafe `--dir` is refused; the `VACUUM INTO` spike.
- **Restore:** an empty directory works; an initialized database is refused; an uninitialized one is allowed; a newer schema, a wrong application id, an extra trigger and a truncated file are refused; older schema versions restore without migration; the set MAC is zeroed and `access accept` restores service; a crash never leaves a partial database.
- **Interaction:** a backup from before a rekey opens only with the old passphrase.
- **Process test:** serve, set values, back up through the real client, restore into a new directory, serve, unseal, verify and accept, read.

## Alternatives considered

- **Re-wrap the data keys only.** Not possible: the associated data of a value contains the master key id.
- **Keep the master key id on rekey.** It removes the cheap check against spliced rows.
- **Ask for the current recovery key and re-wrap it.** The daemon would have to see a key that it is meant never to hold, and a leaked key would survive.
- **A public-key (X25519) recovery wrap.** It needs a new design and new dependencies.
- **A resumable, batched rekey.** More states and more ways to fail; not needed at this size.
- **Backups as files in `/data/backups` by default.** The image has no tools to list or delete them.
- **Restore in place.** It could destroy a live database. An empty target needs no confirmation.
- **Open the runner API at once after a restore, with a warning.** A revoked identity could work again before anyone looks.
- **A separate "restored" state.** It needs a migration; the zeroed set MAC needs none.
- **Two ADRs.** The pieces interlock, so one ADR is easier to read.

## Consequences

- A leaked passphrase or recovery key has a full remedy for later copies. The CA key is the exception until `serafd ca replace` exists. ADR 0023 decides how `serafd ca replace`, run right after `serafd rekey`, closes this gap; rekey alone leaves runner certificates minted with the leaked CA key working.
- A rekey pauses data operations for its whole transaction. For a normal store this is about two seconds for the two Argon2 runs, plus a short time for the data.
- A rekey signs UI users out and deletes unused enrollment tokens. The plan says so before the operator confirms.
- Every rekey issues a new recovery key, so the operator must store a new sheet each time.
- Backups can be taken while the server runs. Backup files hold all secrets, wrapped. Store and encrypt them like the volume itself.
- A restore always needs one extra step, `access accept`, and the runner API stays closed until then.
- The same restore command works for a downgrade, because it never migrates.
- No migration is needed for anything in this ADR.
- Follow-ups: an opt-in backup before an upgrade (`run.sh deploy` with `SERAF_BACKUP_DIR`), after backup ships; `serafd ca replace` with the CA rotation; a keyed hash chain for the audit log, which rekey will then have to carry over.

## Amendments

- 2026-12-18 ([ADR 0024](0024-variable-expiry-disable-and-notifications.md)): rekey also re-seals `webhook.config_blob` and recomputes table 7's MACs. The restore answer adds a note on lifecycle and webhook settings. The BLOB and label allow-list gains `variable_lifecycle.mac` and `webhook.config_blob`.
- 2026-12-19 ([ADR 0028](0028-a-note-on-each-variable.md)): rekey also re-seals `variable_notes.note_blob` and blocks on a note that does not decrypt. The BLOB and label allow-list gains `variable_notes.note_blob`.
- 2026-12-26 ([ADR 0019](0019-runner-api-and-identities.md)): while the wrap keys are derived (step 5), new runner connections wait, and the rekey first waits at most 5 seconds for those that are being set up. Open connections still never wait for the derivation. The free space is checked after it, right before the transaction.
