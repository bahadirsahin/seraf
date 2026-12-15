# Operating serafd

This page is for the person who runs the `serafd` container. The design is in [ADR 0015](adr/0015-encrypted-store-key-hierarchy-and-database-layout.md) (the encrypted store) and the image is described in [container.md](container.md).

`serafd` encrypts everything it stores. It starts **sealed**: the key that decrypts the data is not in memory until you give it the passphrase. The commands below talk to the running daemon through a Unix socket inside the container, so you run them with `docker exec`. They work without a shell.

## 1. First start

Start the container as described in [container.md](container.md), then create the keystore once:

```bash
docker exec -it serafd /serafd init
```

It asks for a new passphrase twice. The server is unsealed afterwards. `-it` is required: the passphrase is read from the terminal, never from arguments, environment variables or files.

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

Always run these as the image's own user (the default for `docker exec`). Do not use `docker exec -u root`: `serafd` only talks to processes of its own user, and root is refused.

`docker stop` sends SIGTERM. The daemon seals the store, removes its socket and exits with code 0.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, including "already unsealed". For `status`: unsealed. For `health`: the daemon answered |
| 1 | Error: invalid state (for example `init` on an initialized store), bad request, no terminal, the socket belongs to another user. For `health`: the daemon did not answer in time |
| 2 | Usage error (unknown command or option) |
| 3 | Wrong passphrase, passphrase rejected, passphrases did not match, or the connection was refused for the caller's user |
| 4 | The daemon is not running. For `status`: also sealed or uninitialized |

A sealed server is healthy: the container stays up so that you can unseal it.

## 4. Passphrase rules

- At least 16 characters when you create it (`init`), at most 1024 bytes.
- No control characters (tab, newline, escape and so on).
- Unicode is accepted and normalized (NFC), so the same text typed on different keyboards gives the same passphrase.
- A passphrase manager entry or a few random words works well. There is no limit on spaces.
- Nothing is echoed while you type.

## 5. If you lose the passphrase

**A lost passphrase means lost data.** There is no recovery key and no reset in M1. Without the passphrase the database cannot be decrypted by anyone, including you. Keep the passphrase somewhere safe and separate from the server and its backups.

## 6. If the passphrase leaks

Changing the passphrase re-wraps the same master key. Anyone who has both the old passphrase and any copy of the database (a backup, a disk snapshot) already holds that master key, and it opens every later copy too. After a leak, the master key itself has to be replaced and the secrets rotated. **M1 has no master-key rotation**, so the only recovery is to create a new store with `init` on an empty `/data` volume and enter the secrets again, then rotate the leaked secrets at their source. Master-key rotation will be decided before v0.1.0 (see ADR 0015).

## 7. Memory and swap

Unsealing and `init` use about 128 MiB of extra memory for a second or two (Argon2). The container limit in [container.md](container.md) (256 MiB) has room for it. Memory is not locked, so run the host without swap or with encrypted swap; the documented `--memory-swap` equal to `--memory` keeps the container itself out of swap.

## 8. Backups

Only one process can open the database. Until a backup command exists, stop the container before copying `/data/seraf.db`. A backup opens with the passphrase that was valid when it was taken.
