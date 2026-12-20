# 15. Encrypted store: key hierarchy, sealing and database layout

- Status: Accepted (amends ADR 0005); recovery key added by [ADR 0016](0016-recovery-key-for-the-encrypted-store.md); scope names updated by [ADR 0017](0017-ci-neutral-variables-scopes-and-platform-presets.md); master-key rotation, backup and restore by [ADR 0022](0022-master-key-rotation-backup-and-restore.md)
- Date: 2026-12-16

## Context

ADR 0005 sets the principles: every value is encrypted with AES-256-GCM under its own data key, the row identity is associated data, the keys are protected by a key derived from an unseal passphrase with Argon2id, and the server starts sealed until an operator runs `docker exec -it serafd /serafd unseal`. ADR 0004 adds embedded SQLite with forward-only migrations, and ADR 0006 a local Unix socket checked with `SO_PEERCRED`.

Building this needs choices that are expensive to change once databases exist: byte formats, KDF parameters, what the associated data binds, the schema, and how the unseal command reaches the daemon.

Attackers considered:
- **Someone with a copy of the volume or a backup.** They must learn no value.
- **Someone who can modify the volume while serafd is stopped.** They must not be able to make serafd return one variable's value as another's, or change whether a value is secured. They can still delete data, roll it back to an older copy, or change unencrypted metadata; encryption does not prevent that.
- **A process in the container running as serafd's user** (anyone who can `docker exec`). Trusted: it can read the database file and attack the passphrase offline anyway.
- Root on the host and the memory of an unsealed server are out of scope (SECURITY.md).

## Decision

### Key hierarchy

1. **Key-encryption key (KEK).** Argon2id (version 0x13) of the passphrase with a random salt, 64 bytes of output. Bytes 0–31 are the KEK; bytes 32–63 are the **check value**, stored in the database.
2. **Master key.** 32 random bytes created by `init`, stored only wrapped by the KEK. It has a numeric id (1 for now).
3. **Data keys.** 32 random bytes for every stored value, created anew on every write, wrapped by the master key and stored with the value.

ADR 0005 said the master key is derived from the passphrase. It is now random and unlocked by a key derived from the passphrase. This way changing the passphrase or the Argon2 parameters rewraps one 32-byte key; a future recovery key or auto-unseal (anticipated by ADR 0005) adds another wrapped copy of the same master key; and rotating the master key rewraps data keys without re-encrypting values.

### Argon2id parameters

New keystores use **m = 128 MiB (131072 KiB), t = 3, p = 1, a 16-byte random salt and 64 bytes of output**. That is twice the memory of RFC 9106's second recommended setting; p = 1 because the implementation computes lanes one after another anyway. Unsealing takes about a second and 128 MiB.

The algorithm id, m, t, p and salt are stored in the keystore row and bound into the master key's associated data. They can be raised later by changing the passphrase (to the same one, if wanted) with new values. Values read from disk are accepted within sanity bounds (m ≤ 4 GiB, t ≤ 64, p ≤ 16, salt 16–64 bytes) so older keystores keep working; new keystores always use the current defaults. The KDF's working memory is allocated by Seraf and zeroized after use.

### Passphrase check

On unseal, the check value is compared in constant time first. A mismatch means **wrong passphrase**. A match followed by a failed GCM unwrap means **the keystore is corrupt or was tampered with**. The check value gives an attacker who has the database nothing new: like the GCM tag, testing a guess costs one Argon2 run. It also makes the wrapped master key key-committing, so a crafted keystore can't accept several passphrases.

### Nonces

Every encryption uses a fresh random 96-bit nonce from the operating system. Each data key encrypts exactly one value. Each KEK (new salt each time) wraps one master key. The master key wraps one data key per write, far below the 2^32 limit for random nonces (NIST SP 800-38D). Nonce reuse can't happen by construction, so AES-GCM-SIV is not needed.

### Byte formats

Integers are big-endian. `lp8(x)` is one length byte followed by the bytes of `x` (at most 255). The first byte of every format is its version.

Wrapped master key, version 1 (61 bytes):

    0x01 | nonce (12) | ciphertext (32) | tag (16)
    AAD = lp8("seraf/master-key") | 0x01 | master_key_id (u32)
        | kdf_algorithm (u8, 1 = Argon2id v19) | m_KiB (u32) | t (u32) | p (u32) | lp8(salt)

Encrypted value, version 1 (93 + n bytes for an n-byte value):

    0x01 | master_key_id (u32) | key_nonce (12) | wrapped data key (32) | key_tag (16)
         | value_nonce (12) | ciphertext (n) | value_tag (16)
    data key AAD = lp8("seraf/data-key") | 0x01 | master_key_id (u32) | context
    value AAD    = lp8("seraf/value")    | 0x01 | master_key_id (u32) | context

Context of a variable value:

    lp8("variable") | scope (u8: 1 global, 2 repository, 3 environment)
    | repository_id (u64, 0 if none) | environment_id (u64, 0 if none)
    | lp8(repository_slug, empty if none) | lp8(environment_name, empty if none)
    | secured (u8: 0 or 1) | version (u32) | lp8(name)

Every variable-length field is length-prefixed, so the encoding is unambiguous. A blob with an unknown version is an error, never a guess. Released formats are never changed: a change gets a new version byte, and old versions stay readable.

The context identifies a variable by its scope, the internal ids and the names of its repository and environment, its own name and its version. Lookups go by repository slug and environment name, which are stored in plaintext, so binding only the ids would let someone who swaps two environment names in the database (for example production and staging) receive one environment's values under the other's name. Binding the names makes that fail instead; renaming a repository or environment therefore re-encrypts its variables. It also includes the `secured` flag, so clearing the flag in the database makes the value unreadable instead of visible. Making a variable secured, or renaming it, re-encrypts all its stored versions.

### What is encrypted

Every value is encrypted, plain configuration as well as secured ones, as ADR 0005 requires. The `secured` flag only controls visibility. Variable, repository and environment names, versions and timestamps are stored in plaintext because lookups need them: a stolen volume shows which variables exist, not their values.

### Seal states

    Uninitialized --init--> Unsealed --seal--> Sealed --unseal--> Unsealed

At start the store is Sealed if a keystore exists, otherwise Uninitialized. Every data operation fails unless the store is Unsealed. `unseal` on an unsealed store answers "already unsealed" without checking the passphrase. Only one Argon2 computation runs at a time. There is no further rate limiting: anyone who can reach the socket can read the database file and guess offline, so online throttling would add nothing. Argon2 already limits attempts to about one per second. Failed attempts are logged with the peer's uid and pid.

### Control socket and passphrase input

`serafd serve` listens on `/run/serafd/control.sock` (a tmpfs in the container), in a directory with mode 0700 owned by serafd's user. It refuses to start if that directory is accessible to group or others. Every connection is checked with `SO_PEERCRED`: the peer's uid must equal serafd's effective uid. The client checks the server the same way before it sends a passphrase. Each connection carries one request in a small versioned binary framing. The client and the daemon are the same binary in the same image, so the protocol is internal and may change between releases. The first version supports `status`, `init`, `unseal` and `seal`; `user add` (ADR 0006) and passphrase change will be added to the same socket.

The passphrase is read only from the controlling terminal (`/dev/tty`) with echo off. It is never taken from arguments, environment variables or files, and never logged. `init` asks twice. Passphrases are normalized to Unicode NFC, must not contain control characters, and are at most 1024 bytes; new passphrases need at least 16 characters.

### Memory

The passphrase, KEK, master key, data keys, decrypted values, the Argon2 working memory and buffers that carry the passphrase use `secrecy`/`zeroize`. Secret types have no `Clone` or `Display`, and their `Debug` output is redacted. Buffers are sized up front so secrets aren't left behind by reallocation.

Every `serafd` process sets umask 077, `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0, through the safe wrappers in `nix` (no `unsafe` code). That disables core dumps and stops other processes of the same user from attaching with ptrace or reading `/proc/<pid>/mem`.

Memory is not locked yet. `mlockall` is available without unsafe code, but with the container's default memlock limit and Argon2's 128 MiB it would make allocations fail; ADR 0002's "mlock where possible" is not yet possible. Until then the host must run without swap, or with encrypted swap.

### Database

One SQLite file, `/data/seraf.db`, accessed through `rusqlite` with SQLite bundled, over one connection. Settings:
- `locking_mode=EXCLUSIVE`: only one serafd per database, and no `-shm` file;
- `journal_mode=WAL`;
- `synchronous=FULL`;
- `foreign_keys=ON`;
- `secure_delete=ON`;
- `temp_store=MEMORY`;
- `trusted_schema=OFF`;
- `SQLITE_DBCONFIG_DEFENSIVE`.

`application_id` is `0x53455241` ("SERA"), and `user_version` counts applied migrations. Files are created with mode 0600.

Migrations are plain SQL files embedded in the binary and applied in one transaction when the database is opened. They are forward-only; a database newer than the binary is refused. Migrations run while the store is sealed, so they can never need a key. Anything that has to re-encrypt data runs as a separate step after unsealing.

### Code layout and toolchain

Encryption and storage live in a new crate, `seraf-store`, used only by `serafd`. `seraf-core` stays small because the runner CLI depends on it. The store is synchronous; async code will call it on blocking threads.

The minimum supported Rust version rises to 1.89, because `rusqlite` 0.41 and later and `aes` 0.9.3 and later need it. Staying on 1.85 would keep the bundled SQLite at 3.53.2, and SQLite parses the database file, which an attacker with access to the volume controls.

## Consequences

- If the passphrase is lost, the data is lost. A recovery key or auto-unseal can be added later as another wrapped copy of the master key, without touching stored values.
- Changing the passphrase does not protect copies taken earlier: every backup opens with the passphrase that was valid when it was taken.
- Changing the passphrase keeps the same master key. Anyone who combined a leaked passphrase with any copy of the database already has that master key, and it opens every later copy too. After a passphrase leak, the master key must be replaced (a new master key, with every data key re-wrapped) before the secrets themselves are rotated. M1 has no master-key rotation, so until it exists the only recovery is to re-initialize a new store and enter the secrets again. Master-key rotation is to be decided before v0.1.0, together with the recovery key.
- Swapped, moved or modified values, renamed or swapped repositories and environments, and a changed `secured` flag, are detected and refused. Deleted variables and rollbacks to older rows or older copies of the database are not.
- Plaintext never reaches SQLite, so the database, WAL and backups contain only ciphertext and metadata.
- Only one process can open the database. Until a backup command exists, take backups with the container stopped.
- The container needs a tmpfs at `/run/serafd`, `--ulimit core=0`, room for 128 MiB more memory while unsealing, and `docker exec` as the image's own user.
- Every restart still needs the operator, as ADR 0005 accepted.

## Amendments

### Amendment 2026-12-16: operator credentials and recovery codes (ADR 0020)

- **Operator-credential context.** The accounts of ADR 0020 are encrypted with the value format above. Their context bytes are `lp8("operator-credential") | user id (u64, big-endian) | lp8(username) | lp8(role) | lp8(field)`, with `field` one of `password`, `temp-password` or `totp`.
- **Recovery-code subkey.** Recovery-code hashes are keyed with a subkey of the master key, derived with the PRF above and the info string `seraf/ui-recovery-code`. The old subkey is not kept.
- **Rotation.** A master-key rotation must re-wrap `operator_users.password_blob` and `totp_blob` under the new key. It must also regenerate the recovery codes, because a keyed hash cannot be re-keyed without the plaintext code: rotation deletes the `operator_recovery_codes` rows and sets every affected active user to the state `recovery_codes_pending`, so each gets a new set of codes at their next sign-in.

### Amendment (2026-12-17, ADR 0022)

[ADR 0022](0022-master-key-rotation-backup-and-restore.md) decides master-key rotation, backup and restore. It changes this ADR as follows.

- **Rotation re-encrypts every value.** The sentence "rotating the master key rewraps data keys without re-encrypting values" is wrong. The associated data of a value contains `master_key_id`, so a value whose data key was only re-wrapped would fail to authenticate under the new key. `serafd rekey` opens every value with the old master key and seals it again, under a fresh data key, with the new key and its new id.
- **Key ids increase.** Each rekey gives the new master key the next id. A row from a copy older than the rekey is refused by its id (`UnknownMasterKey`).
- **Carry-over.** Rekey also re-wraps `operator_users.password_blob` and `totp_blob`; deletes the recovery-code hashes, which are keyed with `HKDF(mk, "seraf/ui-recovery-code")`, and sets `active` users to `recovery_codes_pending`; recomputes the MAC of every access row and the set MAC; and re-seals the CA key blobs. It does all of this in one transaction, so a crash leaves the old state.
- **The Consequences change.** "M1 has no master-key rotation" no longer holds. After a leak of the passphrase or the recovery key together with a copy of the database, run `serafd rekey`. It protects later copies only. The CA key is not replaced; see ADR 0022, "Limits of a rekey".
- **Online backups.** "Until a backup command exists, take backups with the container stopped" is replaced by `serafd backup`, which works while the server runs. Backups taken before a rekey still open with the old credentials.
- **Restore never migrates.** `serafd restore` writes only into an empty volume and leaves the schema version as it is. `serve` migrates later. This also makes a restore a way back from an upgrade.

### Amendment (2026-12-18, ADR 0024)

[ADR 0024](0024-variable-expiry-disable-and-notifications.md) adds one encrypted item, `webhook.config_blob`, with the context `lp8("webhook-config")`.

### Amendment (2026-12-19, ADR 0028)

[ADR 0028](0028-a-note-on-each-variable.md) adds one encrypted item, `variable_notes.note_blob`, with the context `lp8("variable-note")`.
