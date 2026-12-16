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
| `docker exec serafd /serafd status` | Prints `uninitialized`, `sealed` or `unsealed`; once unsealed, it also shows the access data (state and generation), the CA (pin and expiry, or what is wrong with it) and whether the runner API listens (section 12). Exits 1 if the access data failed its check |
| `docker exec serafd /serafd health` | Exits 0 if the daemon answers, in any seal state. The image's health check runs this |
| `docker exec serafd /serafd seal` | Forgets the master key; the server is sealed until the next `unseal` |
| `docker exec -it serafd /serafd init` | First start only (see above) |
| `docker exec -it serafd /serafd unseal` | See above; prints `already unsealed` if it already is |
| `docker exec -it serafd /serafd unseal --recovery` | Sealed store, lost passphrase: asks for the recovery key, then a new passphrase (see section 6) |
| `docker exec -it serafd /serafd passphrase change` | Asks for the current passphrase, then a new one twice |
| `docker exec -it serafd /serafd passphrase reset` | Like `unseal --recovery`, but also works while the store is unsealed |
| `docker exec -it serafd /serafd recovery rotate` | Creates or replaces the recovery key; needs an unsealed store and the passphrase |
| `docker exec serafd /serafd recovery status` | Prints the recovery key's ID, `none`, `uninitialized` or `damaged` |
| `docker exec serafd /serafd ca init` | Creates the internal CA of a store made before M2 (`serafd init` creates it for new stores); does nothing if there is one. Needs an unsealed store |
| `docker exec serafd /serafd identity`, `rule`, `token`, `env`, `access` | Identities, access rules, enrollment tokens, protected environments and the integrity check of the access data: section 12 |
| `docker exec serafd /serafd ca show` | Prints the CA's pin (`sha256:` and 64 hex digits, the SHA-256 of its public key as `openssl` computes it) and its expiry |
| `docker exec -it serafd /serafd var set (--global \| --repo SLUG [--env NAME]) NAME` | Sets a variable; asks for the value twice (section 11). `docker exec -i ... --stdin` reads it from standard input |
| `docker exec serafd /serafd var ls [--global \| --repo SLUG [--env NAME]]` | Lists variables (names and metadata, never values); alias `var list` |
| `docker exec -it serafd /serafd var rm (--global \| --repo SLUG [--env NAME]) NAME` | Deletes a variable with all its versions; asks first unless `--yes`; alias `var delete` |

`status` also warns on stderr when the store has no recovery key (or its record is damaged); the word it prints on stdout is unchanged.

Always run these as the image's own user (the default for `docker exec`). Do not use `docker exec -u root`: `serafd` only talks to processes of its own user, and root is refused.

`docker stop` sends SIGTERM. The daemon seals the store, removes its socket and exits with code 0.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, including "already unsealed". For `status`: unsealed. For `recovery status`: a key is present. For `health`: the daemon answered |
| 1 | Error or invalid state (for example `init` on an initialized store, `recovery rotate` on a sealed store, a store without a recovery key, an uninitialized store), cancelled, no terminal, bad request, the socket belongs to another user. For `var`: also not found, a conflict, an invalid or empty value, a listing that is too large. For `identity`, `rule`, `token`, `env` and `access`: not found, already exists, a stale generation or fingerprint, a failed integrity check (`status` and `access verify` too), no terminal to confirm on. For `recovery status`: the record is damaged. For `health`: the daemon did not answer in time |
| 2 | Usage error (unknown command or option; for `var`: a missing or conflicting scope, an invalid name, or a value on the command line; for `rule`: not exactly one scope; for `token create`: a `--ttl` outside 1m to 24h) |
| 3 | Wrong passphrase or recovery key, passphrase rejected, entries did not match (for `var set`: the two value entries), the recovery key was not confirmed, or the connection was refused for the caller's user |
| 4 | The daemon is not running. For `status`, `var`, `identity`, `rule`, `token`, `env` and `access`: also sealed or uninitialized (unlike `recovery rotate`, which exits 1 for those states). For `recovery status`: no key, or uninitialized |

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

`init`, `unseal --recovery`, `passphrase reset`, `passphrase change` and `recovery rotate` (and failed attempts at them) are recorded in the `audit_log` table of the database and in the container log. Entries hold times, actions, outcomes and key IDs, never passphrases or keys.

Variable changes are recorded too, in the same transaction as the change: `variable.set` and `variable.delete` (the detail names the scope, repository, environment and variable name, plus the version and whether it is secured), and `repository.create` and `environment.create` (written only when something was created). Values are never recorded, and neither are failed attempts, which only reach the container log. Changes to the access data are recorded as well (section 12). There is no reader before the admin UI; if you need one, copy the database and use `sqlite3`.

## 11. Variables

`var set`, `var ls` and `var rm` manage variables in the three scopes: global, one repository, or one environment of a repository. The store must be unsealed.

```sh
# Type the value (asked twice, never shown):
docker exec -it serafd /serafd var set --repo myapp --env production --create DB_PASSWORD

# Read the value from standard input (note -i, not -it):
docker exec -i serafd /serafd var set --repo myapp --stdin TLS_KEY < key.pem
pass show myapp/db | docker exec -i serafd /serafd var set --repo myapp --env production --stdin DB_PASSWORD

docker exec serafd /serafd var ls --repo myapp
docker exec -it serafd /serafd var rm --repo myapp --env production DB_PASSWORD
```

- **Write-only.** There is no `var get`: values go in, and `var ls` shows names, scope, secured flag, version and time only.
- **Secured by default.** A new variable is secured unless you pass `--plain`. Updating a variable keeps its flag. `--secured` makes a plain variable secured for good. A secured variable cannot be made plain (`--plain` is refused); delete it with `var rm` and set it again.
- **Versions.** Each `set` adds a version. Old versions are kept until `var rm`, which deletes the variable with all its versions.
- **The value is never an argument.** Anything after the name is refused with exit 2, and nothing is set. If it was a real secret, it is in your shell history and the process list: rotate it.
- **`--stdin` is stored byte for byte**, a trailing newline included (an SSH key needs its final newline). `echo` adds one. To leave it out without putting the value on the command line, use `tr -d '\n' < file | docker exec -i serafd /serafd var set ... --stdin NAME`, or for a password manager `pass show x | head -n1 | tr -d '\n' | docker exec -i ...`; `var set` warns when the only newline is the last byte. `--stdin` refuses a terminal. A multi-line value pasted at the prompt is refused too, not cut to its first line: use `--stdin` for those.
- **Limits.** A value is UTF-8 text without NUL characters, at most 64 KiB. An empty value is refused unless you pass `--allow-empty`, which catches a `docker exec` that forgot `-i`.
- **Names are case-sensitive**, and `var set` refuses a repository or environment that does not exist (`myapp` and `MyApp` are different) unless you pass `--create`. There is no command to delete a repository or an environment yet.
- **Before the prompt,** `var set` and `var rm` ask the daemon about the target, so a stopped daemon, a sealed store or a typo is reported before you type anything, and it prints what it is about to do (new or replacing version N, secured or plain).
- **Delete temporary files** that held a value (`key.pem` above) when you are done; `shred` is not reliable on modern file systems, so prefer a `tmpfs` or a pipe.

## 12. Access: identities, rules, tokens and the integrity check

Machines and people that read variables are **identities**. An identity gets **rules** that say what it may read, and enrolls once with a **token** that you create here. All of these commands need an unsealed store; they talk to the daemon over the control socket like `var`. The runner API itself is a later change: until then `status` reports it as not started.

### Identities

```sh
docker exec serafd /serafd identity add ci-1               # a runner (a machine)
docker exec serafd /serafd identity add --personal ayse    # a person's laptop
docker exec serafd /serafd identity ls
docker exec serafd /serafd identity revoke ci-1            # stops its certificates; rules are kept
docker exec serafd /serafd identity rm ci-1                # deletes it, its rules and its tokens
```

Names are 1 to 64 characters: letters, digits, `.`, `_` and `-`, starting with a letter or a digit. A new identity has no rules, so it can read nothing. `identity ls` shows the name, kind, status (`pending`, `active` or `revoked`), when it enrolled and expires, and when its certificate ends and it was last seen. A row marked `(unverified)` failed the integrity check (below). When a list is empty, the hint (for example "no identities: create one with ...") goes to standard error and standard output stays empty, so scripts can read the output as is. A revoked identity comes back by enrolling again with a new token; its rules are kept.

### Rules

```sh
docker exec serafd /serafd rule add ci-1 --global
docker exec serafd /serafd rule add ci-1 --repo myapp
docker exec serafd /serafd rule add ci-1 --repo myapp --env production
docker exec serafd /serafd rule add ci-1 --any-repo --any-env
docker exec serafd /serafd rule add ci-1 --repo myapp --any-env --allow-protected
docker exec serafd /serafd rule ls [NAME]
docker exec serafd /serafd rule rm ci-1 --repo myapp --env production
```

A rule has exactly one scope: `--global`, a repository (`--repo SLUG` or `--any-repo`), or an environment (`--env NAME` or `--any-env`, which need a repository). `--allow-protected` (only with an environment scope) lets the rule reach protected environments. `rule rm` takes the same flags as `rule add`. Rules may name repositories and environments that do not exist yet, and nothing here says whether one does.

### Protected environments

```sh
docker exec serafd /serafd env protect --repo myapp --env production
docker exec serafd /serafd env unprotect --repo myapp --env production
docker exec serafd /serafd env ls
```

A rule with a wildcard reaches a protected environment only with `--allow-protected`. A **personal** identity needs `--allow-protected` for any protected environment, even with an exact rule. `rule add` prints a warning on standard error (the exit code stays 0) when it adds an exact rule for a personal identity to a protected environment without `--allow-protected`: the rule is stored and the identity is denied until you add one with the flag.

### Enrollment tokens

```sh
docker exec serafd /serafd token create ci-1                  # valid 15 minutes
docker exec serafd /serafd token create ci-1 --ttl 30m
TOKEN=$(docker exec serafd /serafd token create ci-1 --quiet)
```

- The lifetime is `Ns`, `Nm` or `Nh`, from 1 minute to 24 hours.
- **The token is printed once.** The server keeps only its public id and a MAC (the verifier), not the token, so it cannot show it again. If it is lost, create another: a new token replaces the identity's unused one.
- The output also has the expiry, the CA pin and the `seraf enroll --server HOST:8443 --ca-pin PIN` line to run on the machine. Replace `<server>` with the address the machine uses to reach this server (the daemon does not know its own name yet). `--quiet` prints the token alone.
- A token is a secret until it is used or expires: do not paste it into a ticket or a chat, and do not put `--quiet` output in a shell history or a CI log. The token never reaches the daemon's log or the audit log; both show its id only.
- A CA must exist: run `serafd ca init` first on a store made before M2.

### Checking, accepting and resetting the access data

Identities, rules, protected environments, certificates and tokens are protected by MACs, and every change raises a **generation** number. The daemon checks them when it unseals and refuses to use them if a row or the set does not match (a hand edit of the database, a restore of part of it, or corruption). `status` then shows `access: failed` and exits 1, the runner API stays closed, and the admin commands that change data refuse with a pointer to `serafd access verify`.

```sh
docker exec serafd /serafd access verify
```

`verify` prints the generation in the database, the number of rows per table, the rows that failed and, on failure, a `fingerprint` of what it found, then exits 1. Read the rows. If they are what you expect, for example after you restored a backup:

```sh
docker exec serafd /serafd access accept --generation N --fingerprint FINGERPRINT
```

`accept` takes the numbers from `verify`, so it only accepts what you reviewed: if the data changed since, it refuses (exit 1) and you run `verify` again. If you cannot trust the data:

```sh
docker exec -it serafd /serafd access reset
```

`reset` deletes all identities, rules, protected environments, certificates and tokens, keeps the variables and the CA, and starts a new generation; every machine must enroll again. It asks first (`--yes` skips the question; without a terminal and without `--yes` it does nothing). The reset is sent for the generation that `status` showed, so a reset that races with another change is refused: run it again. A restore of a whole older database passes the check: revoke again whatever was revoked since the backup.

### Status

`serafd status` prints the seal state and, when unsealed:

- `access: empty (nothing stored yet)`, `access: verified, generation N`, or `access: failed its integrity check ...: run serafd access verify`;
- `ca: sha256:... (expires ...)`, or what is wrong with the CA;
- `runner API: closed: <reason>` (the runner API is a later change; the reason says whether the store is sealed, there is no CA, the CA is damaged or the access data failed its check).

### Audit

Every change to the access data (for example `identity.create`, `token.create`, `environment.protect`, `access.accept`, `access.reset`) is recorded in the `audit_log` table in the same transaction as the change, and the detail ends with `generation N`. Tokens and keys are never recorded; a token is recorded by its id.
