# 16. Recovery key for the encrypted store

- Status: Accepted (amends ADR 0015); amended by [ADR 0022](0022-master-key-rotation-backup-and-restore.md)
- Date: 2026-12-16

## Context

ADR 0015 wraps a random master key under a key derived from the unseal passphrase, so that other ways to unlock it can be added without touching stored values. It shipped without a recovery key: a lost passphrase meant lost data. That default is overridden here. Seraf now gives the operator a second credential, the recovery key, that opens the same master key.

The design fixes things that are expensive to change once databases and written-down keys exist: how the key is derived and written, its stored format, what using it does to the passphrase, how it is replaced, and how its use is recorded.

The attackers are those of ADR 0015, plus:
- **Someone who finds the recovery key** (a printed sheet, a password-manager entry). With any copy of the database it opens the master key, exactly like the passphrase. Keeping the two apart is the operator's job; Seraf makes the key easy to store and hard to mistype.
- **A process in the container running as serafd's user.** ADR 0015 trusts it, since it can read the database. Still, reaching the control socket alone must not become knowledge of the master key: anything that installs a new way to open the master key needs an existing one.

## Decision

### The key and its derivation

`init` creates a recovery key: 32 bytes from the operating system's random number generator. It is shown once and never stored. The database holds a second copy of the master key, wrapped under a key derived from the recovery key, and a check value.

The derivation does not use Argon2id. Argon2id makes guessing a human-chosen secret expensive; a uniformly random 256-bit key cannot be guessed whatever each guess costs (about 2^255 attempts on average). Argon2id would only add 128 MiB and a second per use, and recovering, which also sets a new passphrase, would need two runs. Instead:

    out = BLAKE2b-512(key = recovery key, message = lp8("seraf/recovery-kek") | 0x01)

Bytes 0–31 are the **recovery KEK**; bytes 32–63 are the **recovery check value**, stored in the database. Keyed BLAKE2b (RFC 7693) is a pseudorandom function, and for a key that is already uniform one call with its own label is a sound derivation (HKDF's extract step exists for keys that are not; RFC 5869, section 3.3). BLAKE2b is already in the binary because Argon2 is built on it, so no crate is added; HKDF-SHA256 would have added three.

The check value works like the passphrase check value. It is compared in constant time before unwrapping. A mismatch means **wrong recovery key**; a match followed by a failed unwrap means **the recovery record is corrupt or was tampered with**. It tells an attacker nothing about the key.

### Byte formats

Recovery-wrapped master key, version 1 (61 bytes), the layout of the wrapped master key in ADR 0015:

    0x01 | nonce (12) | ciphertext (32) | tag (16)
    key = recovery KEK
    AAD = lp8("seraf/recovery-wrap") | 0x01 | master_key_id (u32)

The label keeps the passphrase wrap and the recovery wrap apart, so neither can be accepted in the other's place. Nonces are random, and each recovery KEK wraps one master key. As in ADR 0015, a change to the derivation or the layout gets a new version byte.

### Written form

The key is written as 56 characters of Crockford base32 in 14 groups of four:

    XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX

The characters encode 35 bytes, most significant bit first: the 32 key bytes, then a 3-byte checksum, which is the first 3 bytes of BLAKE2b-512(key = recovery key, message = lp8("seraf/recovery-text") | 0x01). The alphabet is `0-9` and `A-Z` without `I`, `L`, `O` and `U`. When reading, lower case is accepted, `I` and `L` count as `1`, `O` counts as `0`, and hyphens and spaces are ignored. The checksum catches a typo (all but 1 in 16.7 million) before anything reaches the daemon, and tells a mistyped key from a different one. It exists only in the written form.

Each key has an **ID**: the first 4 bytes of its check value, in hex. It is printed above the key, shown by `serafd recovery status` and written to the audit log, so an operator can tell which of two sheets is current without typing either. It comes from a stored value and reveals nothing about the key.

Hex would need 70 characters for the same content. Word lists (BIP-39) are easier to read aloud but need an embedded list and are English only.

### Creating it at init

`init` asks for the new passphrase twice and checks it. The client, which is the same hardened binary as the daemon, then generates the recovery key and writes it, with its ID and instructions, to the terminal only (`/dev/tty`): never to stdout, stderr or a log. The operator saves it and presses Enter. The client clears the screen and its scrollback and asks for the whole key again; pasting it from a password manager works, and Enter alone shows it again. Only when the typed key matches does the client send one `init` request carrying the passphrase and the recovery key. The daemon writes the keystore row, the recovery row and an audit entry in one transaction.

So `init` is atomic. Before the confirmation nothing has been sent: Ctrl-C, a closed terminal or a crash leaves the store uninitialized, and the key that was shown is void. Running `init` again shows a new one. Retyping the whole key, rather than a part, checks every character of the saved copy while a mistake is still cheap.

Generating the key in the client means the daemon never sends a secret back over the socket and never holds a half-finished `init`. The daemon cannot check the client's randomness, but the client is the operator, who chooses the passphrase too.

### Using it: recovery sets a new passphrase

`serafd unseal --recovery` reads the recovery key from the terminal with echo off. Like the passphrase, it is never taken from arguments, environment variables or files. The client checks the checksum and compares the key's ID with the store's, then asks for a new passphrase twice and sends both in one request. The daemon checks the key and unwraps the master key. It wraps the master key under the new passphrase (new salt, current Argon2 parameters) and replaces the passphrase in the keystore row, with an audit entry, in one transaction. Then it unseals.

There is no separate "unsealed by recovery" state. Using the recovery key always sets a new passphrase. So nothing is left to finish, `status` and `health` report the usual states, and the next restart needs the passphrase, not the recovery key. The same operation on an unsealed store is `serafd passphrase reset`, for a passphrase forgotten while the server is still running. The recovery key stays valid; the client suggests `serafd recovery rotate` in case someone else saw it.

The daemon checks the recovery key before running Argon2 for the new passphrase, so a wrong key costs microseconds and no memory.

### Replacing it, and changing the passphrase

`serafd recovery rotate` needs an unsealed store and the current passphrase. It generates, shows and confirms a new key as `init` does, then sends the passphrase and the new key. The daemon checks the passphrase and checks that the master key it unwraps equals the one in memory. It wraps the master key under the new key and replaces the recovery row, with an audit entry, in one transaction. After a wrong passphrase the client asks for it again and keeps the confirmed key. Until the request succeeds the old key keeps working; afterwards only the new one opens the database. A store without a recovery key gets its first one this way.

`serafd passphrase change` (the current passphrase, then the new one twice), anticipated by ADR 0015, is added at the same time.

The passphrase and the recovery key live in separate rows. Changing or resetting the passphrase never touches the recovery row, and rotating the recovery key never touches the passphrase.

Every operation that adds or replaces a way to open the master key requires an existing one: the passphrase for `passphrase change` and `recovery rotate`, the recovery key for `passphrase reset` and `unseal --recovery`. Only `init` has none. So access to the control socket while the store is unsealed is not enough to install a passphrase or recovery key that the caller knows.

After each of these changes the daemon checkpoints and truncates the write-ahead log, so the replaced wrap does not stay in the live files.

### Stores without a recovery key

Stores created before this ADR have no recovery row. Migration 0002 cannot create one, because that needs the operator. These stores keep working. Until `serafd recovery rotate` creates a key, the daemon logs a warning at start, and `status`, `unseal` and `recovery status` say there is no recovery key. A missing row means "no recovery key", never an error, so deleting it from the volume cannot lock the store.

### Brute force

There is no rate limiting. A 256-bit key cannot be guessed online or offline, the check needs no Argon2 run, and the socket serves one request at a time. Failed attempts are audited.

### Audit log

Migration 0002 adds an `audit_log` table, the first part of the audit log planned for the admin UI. Each entry has a time, an actor, an action, an outcome (`success`, `denied` or `error`) and a short detail. Details are fixed texts that may name key IDs and, for later entries such as variable changes, a scope and the names of variables, repositories and environments; never passphrases, keys or values. The actor is `container`: these operations exist only on the control socket (ADRs 0005 and 0006).

| Action | Recorded when |
|---|---|
| `keystore.init` | the keystore and its first recovery key are created |
| `recovery.unseal` | the recovery key unseals a sealed store and sets a new passphrase |
| `passphrase.reset` | the recovery key sets a new passphrase on an unsealed store |
| `passphrase.change` | the passphrase is changed with the current one |
| `recovery.rotate` | a recovery key is created or replaced |

A successful change and its entry are written in one transaction, so neither exists without the other. Failed attempts (wrong key or passphrase, corrupt records) are recorded on a best-effort basis. Every event also goes to the container log; plain unseal and seal stay in the container log only for now. The table is unencrypted metadata, like names: someone who can write the volume can delete entries. Tamper evidence (a hash chain) is a separate, later decision.

### Database

Migration 0002 adds:
- `recovery_key`: at most one row (id 1, referencing the keystore row) with the master key id, the 61-byte recovery wrap, the 32-byte check value and the time the key was created;
- `audit_log`, as above.

The recovery row is validated like the keystore row when it is read: a wrong length, or a master key id that differs from the keystore's, means corrupt.

### Control socket

The protocol becomes version 2. It is still internal. Responses carry the recovery state after the seal state: not reported, none, present (with the key ID) or damaged. Requests that carry secrets send them as a list of length-prefixed fields. `init` now carries the passphrase and the recovery key. The new requests are `recover` (recovery key, new passphrase), `change passphrase` (current, new) and `rotate recovery key` (passphrase, new key). A new status, wrong recovery key, gives exit code 3, like a wrong passphrase.

### Memory

The recovery key, its written form, its KEK and the buffers that carry them are handled like the passphrase: `secrecy`/`zeroize`, no `Clone` or `Display`, redacted `Debug`, buffers sized up front. BLAKE2b's state is zeroized on drop. Peak memory is unchanged, because no operation runs more than one Argon2 at a time.

### Alternatives considered

- **Argon2id for the recovery key:** no security gain, 128 MiB more per use, and two runs per recovery within a 256 MiB container.
- **HKDF-SHA256:** equally sound, but three new crates. It would come back as a new wrap version if a standards requirement appears.
- **Daemon-generated key with a two-phase `init`:** it needs a secret in a response and half-finished state in the daemon.
- **A restricted "unsealed by recovery" state followed by `passphrase reset`:** an extra state, a second command to forget, and a window in which socket access alone could set a passphrase.
- **A public-key recovery wrap (X25519):** it would let master-key rotation re-wrap without the recovery key, but needs new dependencies. Revisit together with master-key rotation.

## Consequences

- A lost passphrase no longer means lost data, as long as the recovery key is kept. Losing both still means losing everything.
- The recovery key is as powerful as the passphrase: with any copy of the database it yields the master key. Keep it offline, apart from the passphrase, the server and its backups. Backups contain both wrapped copies.
- Rotating the recovery key retires a key that was lost, or seen by someone without a copy of the database. It does not protect copies taken before the rotation, which still open with the old key. Because the master key stays the same, the old key with any old copy also opens later copies. After a real leak of either credential the master key has to be replaced, as ADR 0015 says for the passphrase. Master-key rotation is still to be decided before v0.1.0.
- The daemon never holds the recovery key, so master-key rotation will have to issue a new recovery key in the same step (or ask for the current one).
- Using the recovery key always replaces the passphrase. If the passphrase was not lost but its holder was unavailable, they have to be told the new one. To test the recovery key, run `serafd passphrase reset` and enter the current passphrase as the new one.
- Someone who can write the volume can delete or replace the recovery row or the audit entries. That can make recovery fail, as deleting the keystore can, but it cannot reveal the master key.
- `init` and `recovery rotate` take longer: the operator saves the key and types it again.
- The control protocol version changes. Client and daemon are always the same binary, so nothing else is affected.

## Amendments

### Amendment (2026-12-17, ADR 0022)

- **Rekey issues a new recovery key.** The daemon never holds the recovery key, so `serafd rekey` always generates a new one, shows it and asks for it to be typed back, as `init` does. The old key is retired in the same transaction. The consequence "master-key rotation will have to issue a new recovery key in the same step (or ask for the current one)" is decided: it issues a new one. The current passphrase is required.
- **The passphrase may be kept.** The operator may type the current passphrase as the new one. The outcome says "kept". This is the remedy when only the recovery key leaked.
- **The X25519 alternative** is not taken. A rekey with a new recovery key needs no new dependency.
- **New audit actions:**

| Action | Recorded when |
|---|---|
| `keystore.rekey` | the master key is replaced |
| `store.backup` | a backup is written |
| `store.restore` | a backup is restored into a volume |

  A failed rekey (a wrong current passphrase, a refusal) is recorded as `denied` or `error` on a best-effort basis. Details name key IDs, counts and the generation, never a passphrase, a key or a value.
- **Backups.** A backup holds both wrapped copies of the master key, as before. Rotating the recovery key or rekeying does not protect backups taken earlier.

### Amendment (2026-12-18, ADR 0024)

[ADR 0024](0024-variable-expiry-disable-and-notifications.md) adds the audit actor `system` and the column `audit_log.subject`.
