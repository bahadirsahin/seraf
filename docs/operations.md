# Operating serafd

This page is for the person who runs the `serafd` container. The design is in [ADR 0015](adr/0015-encrypted-store-key-hierarchy-and-database-layout.md) (the encrypted store), [ADR 0016](adr/0016-recovery-key-for-the-encrypted-store.md) (the recovery key) and the image is described in [container.md](container.md).

`serafd` encrypts everything it stores. It starts **sealed**: the key that decrypts the data is not in memory until you give it the passphrase. The commands below talk to the running daemon through a Unix socket inside the container, so you run them with `docker exec`. They work without a shell.

## 1. First start

Start the container as described in [container.md](container.md), then create the keystore once:

```bash
docker exec -it serafd /serafd init
```

It asks for a new passphrase twice. Then it shows the **recovery key** once, with its ID, and asks you to type it back. Save it first: write it down or put it in a password manager, apart from the passphrase (see [Recovery key](#5-recovery-key)). Pasting the whole key works, and pressing Enter alone shows it again. The server is unsealed afterwards.

`-it` is required: the passphrase and the recovery key are read from the terminal, never from arguments, environment variables or files. The recovery key is written to the terminal only, never to the container log.

- Ctrl-C (or a closed terminal) before the key is confirmed creates nothing. The key that was shown is void, and running `init` again shows a new one.
- Do not run `init` in a recorded terminal (`script`, asciinema and the like), because the recording would contain the key.
- If you use a terminal multiplexer such as tmux or screen, clear its scrollback afterwards.

## 2. After every restart

The master key lives only in memory, so every restart (a crash, `docker restart`, a reboot of the host, an image upgrade) leaves the server sealed. Unseal it:

```bash
docker exec -it serafd /serafd unseal
```

## 3. Other commands

| Command | What it does |
|---|---|
| `docker exec serafd /serafd status` | Prints `uninitialized`, `sealed` or `unsealed` |
| `docker exec serafd /serafd health` | Exits 0 if the daemon answers, in any seal state. The image's health check runs this |
| `docker exec serafd /serafd seal` | Forgets the master key; the server is sealed until the next `unseal` |
| `docker exec -it serafd /serafd init` | First start only (see above) |
| `docker exec -it serafd /serafd unseal` | See above; prints `already unsealed` if it already is |
| `docker exec -it serafd /serafd unseal --recovery` | Sealed store, lost passphrase: asks for the recovery key, then a new passphrase (see section 6) |
| `docker exec -it serafd /serafd passphrase change` | Asks for the current passphrase, then a new one twice |
| `docker exec -it serafd /serafd passphrase reset` | Like `unseal --recovery`, but also works while the store is unsealed |
| `docker exec -it serafd /serafd recovery rotate` | Creates or replaces the recovery key; needs an unsealed store and the passphrase |
| `docker exec serafd /serafd recovery status` | Prints the recovery key's ID, `none`, `uninitialized` or `damaged` |

`status` also warns on stderr when the store has no recovery key (or its record is damaged); the word it prints on stdout is unchanged.

Always run these as the image's own user (the default for `docker exec`). Do not use `docker exec -u root`: `serafd` only talks to processes of its own user, and root is refused.

`docker stop` sends SIGTERM. The daemon seals the store, removes its socket and exits with code 0.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, including "already unsealed". For `status`: unsealed. For `recovery status`: a key is present. For `health`: the daemon answered |
| 1 | Error or invalid state (for example `init` on an initialized store, `recovery rotate` on a sealed store, a store without a recovery key, an uninitialized store), cancelled, no terminal, bad request, the socket belongs to another user. For `recovery status`: the record is damaged. For `health`: the daemon did not answer in time |
| 2 | Usage error (unknown command or option) |
| 3 | Wrong passphrase or recovery key, passphrase rejected, entries did not match, the recovery key was not confirmed, or the connection was refused for the caller's user |
| 4 | The daemon is not running. For `status`: also sealed or uninitialized. For `recovery status`: no key, or uninitialized |

A sealed server is healthy: the container stays up so that you can unseal it.

## 4. Passphrase rules

- At least 16 characters when you create it (`init`), at most 1024 bytes.
- No control characters (tab, newline, escape and so on).
- Unicode is accepted and normalized (NFC), so the same text typed on different keyboards gives the same passphrase.
- A passphrase manager entry or a few random words works well. There is no limit on spaces.
- Nothing is echoed while you type.

## 5. Recovery key

`init` creates a recovery key: 56 characters in 14 groups of four, with an 8-character ID printed above it. It opens the same data as the passphrase, so treat it as equally powerful.

- **Where to keep it:** offline (paper, or a password manager), apart from the passphrase, and away from the server and its backups. Anyone with the key and a copy of the database can read every secret. Losing both the passphrase and the key still means losing the data.
- **Check which sheet is current:** `docker exec serafd /serafd recovery status` prints the ID. Compare it with the ID on your sheet.
- **Test the key:** run `serafd passphrase reset`, enter the key, and enter your *current* passphrase as the new one. The key stays valid.
- **Rotate it** with `serafd recovery rotate` (it asks for the passphrase, then shows and confirms a new key) when the sheet was lost, someone who had access left, or the key was used in front of other people. The old key stops working as soon as the new one is installed. If the confirmation fails, nothing is changed and the old key still works.
- **Older stores:** a store created before the recovery key existed has none. `status` warns about it, and the daemon logs a warning at start. Create one with `recovery rotate`.

## 6. If you lose the passphrase

With the recovery key:

- **The store is sealed** (for example after a restart): `docker exec -it serafd /serafd unseal --recovery`. It asks for the recovery key and then for a **new passphrase** (twice), and unseals. Using the recovery key always sets a new passphrase; tell anyone else who needs it.
- **The store is still unsealed:** `docker exec -it serafd /serafd passphrase reset` does the same.

The recovery key stays valid afterwards. If anyone else may have seen it, rotate it (section 5).

**Without the passphrase and without the recovery key, the data is lost.** Nobody can decrypt the database, including you.

## 7. If the passphrase or the recovery key leaks

Changing the passphrase (`passphrase change`) re-wraps the same master key, and so does rotating the recovery key. Anyone who has both a leaked credential (the old passphrase, or the recovery key) and any copy of the database (a backup, a disk snapshot) already holds that master key, and it opens every later copy too. A leaked recovery key is therefore as serious as a leaked passphrase, and rotating it only helps against someone who has no copy of the database. After a leak, the master key itself has to be replaced and the secrets rotated. **M1 has no master-key rotation**, so the only recovery is to create a new store with `init` on an empty `/data` volume and enter the secrets again, then rotate the leaked secrets at their source. Master-key rotation will be decided before v0.1.0 (see ADR 0015).

## 8. Memory and swap

Unsealing and `init` use about 128 MiB of extra memory for a second or two (Argon2). The container limit in [container.md](container.md) (256 MiB) has room for it. Memory is not locked, so run the host without swap or with encrypted swap; the documented `--memory-swap` equal to `--memory` keeps the container itself out of swap.

## 9. Backups

Only one process can open the database. Until a backup command exists, stop the container before copying `/data/seraf.db`. A backup opens with the passphrase and the recovery key that were valid when it was taken. A backup holds both wrapped copies of the master key, so keep it apart from the recovery key.

## 10. Audit

`init`, `unseal --recovery`, `passphrase reset`, `passphrase change` and `recovery rotate` (and failed attempts at them) are recorded in the `audit_log` table of the database and in the container log. Entries hold times, actions, outcomes and key IDs, never passphrases or keys. There is no reader before the admin UI; if you need one, copy the database and use `sqlite3`.
