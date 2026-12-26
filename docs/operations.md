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
| `docker exec serafd /serafd status` | Prints `uninitialized`, `sealed` or `unsealed`; once unsealed, it also shows the access data (state, generation and the time of the last change), the CA (pin and expiry, or what is wrong with it) and whether the runner API listens (section 12). Exits 1 if the access data failed its check |
| `docker exec serafd /serafd health` | Exits 0 if the daemon answers, in any seal state. The image's health check runs this |
| `docker exec serafd /serafd seal` | Forgets the master key; the server is sealed until the next `unseal` |
| `docker exec -it serafd /serafd init` | First start only (see above) |
| `docker exec -it serafd /serafd unseal` | See above; prints `already unsealed` if it already is |
| `docker exec -it serafd /serafd unseal --recovery` | Sealed store, lost passphrase: asks for the recovery key, then a new passphrase (see section 6) |
| `docker exec -it serafd /serafd passphrase change` | Asks for the current passphrase, then a new one twice |
| `docker exec -it serafd /serafd passphrase reset` | Like `unseal --recovery`, but also works while the store is unsealed |
| `docker exec -it serafd /serafd recovery rotate` | Creates or replaces the recovery key; needs an unsealed store and the passphrase |
| `docker exec -it serafd /serafd rekey` | Replaces the master key and re-encrypts everything under it: shows a plan, asks `Continue? Type yes:`, then the current passphrase, a new passphrase (the current one keeps it) and a new recovery key to write down. Needs an unsealed store and a terminal; there is no `--yes`. See section 7 |
| `docker exec serafd /serafd recovery status` | Prints the recovery key's ID, `none`, `uninitialized` or `damaged` |
| `docker exec serafd /serafd backup > FILE` | Writes a consistent copy of the database to standard output while the server runs, in any seal state except uninitialized; prints a summary on standard error. Always redirect it. Section 9 |
| `docker exec serafd /serafd backup --dir DIR` | Writes `seraf-<UTC>-g<generation>.db` into a directory inside the container instead (a host directory you mounted); section 9 |
| `docker run --rm -i ... restore < FILE` | Restores a backup from standard input into an empty `/data` volume, before the server starts on it. Never talks to a running server. Section 9 |
| `docker exec serafd /serafd ca init` | Creates the internal CA of a store made before M2 (`serafd init` creates it for new stores); does nothing if there is one. Needs an unsealed store |
| `docker exec serafd /serafd identity`, `rule`, `token`, `env`, `access` | Identities, access rules, enrollment tokens, protected environments and the integrity check of the access data: section 12 |
| `docker exec serafd /serafd user add\|reset\|disable\|enable\|remove\|set-role\|list` | Operator accounts of the admin UI: section 13. Needs an unsealed store and a build with the `ui` feature |
| `docker exec -it serafd /serafd ca rotate [--yes]`, `ca activate [--yes]` | The planned CA rollover without a leak: runners move to the new CA at their next renewal, and the enrollment pin changes at activation. Each shows a plan first. Section 7, "Plan a CA rollover" |
| `docker exec -it serafd /serafd ca replace` | After a leak: replaces the CA with a new one and distrusts the old one at once; every runner must enroll again. Shows a plan first; run `rekey` before it. Section 7 |
| `docker exec serafd /serafd ca show` | Prints the CA's pin (`sha256:` and 64 hex digits, the SHA-256 of its public key as `openssl` computes it) and its expiry |
| `docker exec -it serafd /serafd var set (--global \| --repo SLUG [--env NAME]) NAME` | Sets a variable; asks for the value twice (section 11). `docker exec -i ... --stdin` reads it from standard input, and `--format multiline` or `--format file` sets a multiline value or a binary file |
| `docker exec serafd /serafd var ls [--global \| --repo SLUG [--env NAME]]` | Lists variables (names and metadata, never values); alias `var list` |
| `docker exec -it serafd /serafd var rm (--global \| --repo SLUG [--env NAME]) NAME` | Deletes a variable with all its versions and its note; asks first unless `--yes`; alias `var delete` |
| `docker exec -i serafd /serafd var note (show \| set \| clear) (--global \| --repo SLUG [--env NAME]) NAME` | Shows, sets or clears the note of a variable (section 11). `set` reads the note from standard input |
| `docker exec -i serafd /serafd webhook set - [--allow-internal]` | Sets the expiry webhook, URL on standard input; `webhook show`, `enable`, `disable`, `rotate-secret`, `test` and `clear` are in section 11 |

`status` also warns on stderr when the store has no recovery key (or its record is damaged); the word it prints on stdout is unchanged.

Always run these as the image's own user (the default for `docker exec`). Do not use `docker exec -u root`: `serafd` only talks to processes of its own user, and root is refused.

`docker stop` sends SIGTERM. The daemon seals the store, removes its socket and exits with code 0.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, including "already unsealed". For `status`: unsealed. For `recovery status`: a key is present. For `health`: the daemon answered |
| 1 | Error or invalid state (for example `init` on an initialized store, `recovery rotate` on a sealed store, a store without a recovery key, an uninitialized store), cancelled, no terminal, bad request, the socket belongs to another user. For `var`: also not found, a conflict, an invalid or empty value, a listing that is too large. For `user`: not found, already exists, busy (try again in a few seconds). For `identity`, `rule`, `token`, `env` and `access`: not found, already exists, a stale generation or fingerprint, a failed integrity check (`status` and `access verify` too), no terminal to confirm on. For `recovery status`: the record is damaged. For `health`: the daemon did not answer in time. For `backup`: not initialized, standard output is a terminal, an unsafe or missing `--dir`, the copy failed its check, the disk is full, writing to standard output failed. For `restore`: the input is not a usable backup, it was written by a newer serafd, or the target is not empty |
| 2 | Usage error (unknown command or option; for `restore`: standard input is a terminal; for `var`: a missing or conflicting scope, an invalid name, or a value on the command line; for `rule`: not exactly one scope; for `token create`: a `--ttl` outside 1m to 24h; for `user`: an invalid name or role, an `--expires` outside 5m to 24h, or a build without the `ui` feature) |
| 3 | Wrong passphrase or recovery key, passphrase rejected, entries did not match (for `var set`: the two value entries), the recovery key was not confirmed, or the connection was refused for the caller's user |
| 4 | The daemon is not running (also for `backup`). For `status`, `var`, `identity`, `rule`, `token`, `env`, `access` and `user`: also sealed or uninitialized (unlike `recovery rotate`, which exits 1 for those states). For `recovery status`: no key, or uninitialized |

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

Changing the passphrase (`passphrase change`) re-wraps the same master key, and so does rotating the recovery key. Anyone who has both a leaked credential (the old passphrase, or the recovery key) and any copy of the database (a backup, a disk snapshot) already holds that master key, and it opens every later copy too. A leaked recovery key is therefore as serious as a leaked passphrase, and rotating it only helps against someone who has no copy of the database. After a leak, the master key itself has to be replaced and the secrets rotated. `serafd rekey` (below) replaces the master key, so that the leaked credentials stop opening any later copy of the database. It does not help for a copy taken before it, and it does not replace the CA key. After a confirmed leak together with a database copy, run `serafd ca replace` right after `serafd rekey` (below), rotate the secrets at their source, and have every runner enroll again (ADR 0022 and ADR 0023).

### Replacing the master key

`docker exec -it serafd /serafd rekey` (ADR 0022) re-encrypts every value, the CA keys and the UI credentials under a new master key in one transaction. The server stays unsealed and keeps serving; runners are not disconnected and their requests wait a few seconds.

1. It shows the plan first: what is re-encrypted, the access generation, the unused enrollment tokens that will stop working, and the UI users who will be signed out. Type `yes` to go on. If something blocks the rekey (a value that does not decrypt, access data that is not verified, too little disk space), the plan says what to run next, and nothing is changed.
2. Enter the current passphrase, then the new passphrase twice (type the current one to keep it).
3. A new recovery key is shown once. Write it down; the screen is cleared and you type it back. The old recovery key stops working.
4. The result lists the next steps: keep the new recovery key and destroy the old sheet, take a new backup (older backups still open with the old credentials; delete them after a leak), create new enrollment tokens, and after a leak together with a database copy also rotate every secret at its source and run `serafd user reset NAME` for each UI user.

Exit codes: 0 done; 1 refused or failed (the message says what to do); 3 wrong passphrase three times or the key was not confirmed (the new recovery key was not installed: discard it); 4 the daemon is not running. If the connection breaks after the request was sent, run `serafd recovery status`: if it shows the new recovery key ID, the rekey finished; if not, discard the new key, because the old credentials still work.

### Limits of a rekey

- A rekey stops the old master key from opening any copy taken **later**. It changes nothing in a copy taken before it: that copy's values, CA key, password hashes and TOTP keys stay compromised. Rotate the values at their source and run `serafd user reset NAME` for each UI user.
- It does not replace the CA private key. Certificate serials are stored in every copy of the database, so someone who has the leaked CA key and a copy can mint runner certificates that the server accepts, and a rekey alone does not stop that. **`serafd ca replace` is available now** and closes this gap: after a leak of a credential together with a database copy, run it right after `serafd rekey`. The planned CA rollover without a leak (`ca rotate`, `ca activate`) is also available. See [Replace the CA after a leak](#replace-the-ca-after-a-leak) and [Plan a CA rollover](#plan-a-ca-rollover).
- Backups taken before a rekey still open with the old credentials. After a leak, delete them.

### Replace the CA after a leak

Use `serafd ca replace` when the CA private key may be in someone's hands: a credential (the passphrase or the recovery key) leaked together with a copy of the database. Certificate serials are stored in every copy, so a copy plus the CA key is enough to mint runner certificates that the server accepts, and a rekey alone does not stop that. The design is in [ADR 0023](adr/0023-ca-rotation-and-replace.md).

- **Replace is for a leak.** It distrusts the old CA at once, so every runner must enroll again.
- **A planned CA change without a leak** (`ca rotate` and `ca activate`, which let runners move to a new CA without enrolling again) is described in [Plan a CA rollover](#plan-a-ca-rollover). After a leak do not use it: someone who holds the old CA key can interfere with a rollover.
- A leak of a credential **without** a database copy needs only `passphrase change` or `recovery rotate` (see the table above), not a replace.

**Order.** Run `serafd rekey` first, then `serafd ca replace`. In that order the new CA key never exists under the leaked master key. If you ran `ca replace` first, run `rekey` and then `ca replace` again.

**Plan, then apply.** `docker exec -it serafd /serafd ca replace` first shows a plan and changes nothing. The plan lists:

- every CA that will be deleted and distrusted at once, with its pin, and the new CA that will be created with a new key;
- how many certificate records will be deleted: every runner certificate stops working, and the runner API restarts, so open connections end;
- the active identities that become pending and must enroll again, and the unused enrollment tokens that are deleted;
- what is kept: the rules, the revoked identities and the records of used tokens.

Type `yes` to go on. The command needs a terminal and has no `--yes` option, as with `rekey`. It asks for no passphrase, because it opens no old key. The store must be unsealed and its access data verified; otherwise it refuses and says what to run first. If the CAs changed after the plan was shown, nothing is changed: run the command again.

**What it does.** In one database transaction it deletes every CA and every certificate record, sets the active identities to pending, deletes the unused enrollment tokens, stores the new CA as active, and raises the access generation by one. Afterwards the write-ahead log is truncated, so the old CA key is not left in it. The result prints the **new CA pin** and its expiry. A runner with an old certificate is refused in the TLS handshake.

**Audit.** One `ca.replace` entry is written, in the same transaction. Its detail names the old CA numbers and pins, the new CA number and pin, and the counts of identities set to pending and of certificate records and unused tokens deleted. It holds no key.

**After the replace:**

1. Take a new backup and delete the older ones. A backup from before the replace brings back the leaked CA.
2. Rotate the secrets at their source, and run `serafd user reset NAME` for each UI user.
3. For each identity that must enroll again (see `serafd identity ls`), run `serafd token create NAME`. Give the token and the new CA pin (also shown by `serafd ca show`) to the person who runs that runner, over a trusted channel, not through the old server. On the runner, run `seraf enroll --ca-pin NEW_PIN`; no unenroll is needed.
4. On a machine that cannot enroll again soon, delete the `seraf` config directory. Its jobs then fail, instead of trusting a server that may be fake.

`serafd status` and `serafd ca show` show the pin and expiry of the active CA (`status` adds a line only when a next or retired CA exists). Exit codes of `ca replace`: 0 done; 1 refused, declined or no terminal (nothing was changed); 4 the daemon is not running. If the connection breaks after the request was sent, compare the active CA pin that `serafd ca show` prints with the old pin from the plan: if it is different, the replace finished, and the new pin is the one to give to runners; if it is the same, nothing was changed, so run `serafd ca replace` again.


### Plan a CA rollover

Use `serafd ca rotate` and `serafd ca activate` to move to a new CA before the active one expires, when nothing has leaked. Runners move on their own at their normal renewal and do not enroll again. Only the enrollment pin changes. The design is in [ADR 0023](adr/0023-ca-rotation-and-replace.md).

**When to start.** `serafd status` and `serafd ca show` add a warning to the active CA line when less than a year is left: `warning: less than a year left: run serafd ca rotate, at least 60 days before it expires`. Start at least 60 days before the expiry, because runner certificates end no later than the CA.

**1. Rotate.** Run:

```sh
docker exec -it serafd /serafd ca rotate
```

It shows a plan and asks `Continue? [y/N]`. `--yes` skips the question, so the command also works without a terminal. The plan says that a next CA is created with a new key, that the active CA keeps signing, and that the runner API restarts, so open connections end. It also names a retired CA that the rotate deletes, if there is one. The result prints the next CA pin and expiry, and says that activation is possible once every machine has renewed, by a date at the latest.

The rotate is refused while a next CA exists (run `serafd ca activate` when it is ready), and while a retired CA is still trusted for its certificates (run `serafd ca rotate` again after the date in the message).

**2. Wait until it is ready.** Runners get the next CA in the answer to their next renewal. A runner renews when less than a third of its 30 days is left. Run `serafd status` or `serafd ca show`. The next CA line says one of:

- `ca: next ca N sha256:... ready once every machine has renewed, by DATE at the latest (K identities use older certificates)`: wait. (Before v0.4.0 this line said `ready by DATE at the latest`.) DATE is a limit, not a waiting time. Those identities still hold a certificate that was issued before the next CA was trusted.
- `ca: next ca N sha256:... ready to activate (run serafd ca activate)`: go on.

Ready means that every certificate the server would still accept was issued at least one hour after the rotate. The worst case is one certificate lifetime plus one hour, and normal renewals make it ready about 20 days after the rotate. A machine that is offline until its certificate ends needs to enroll again, as before. Running `seraf renew --force` on a machine makes the server ready sooner.

**3. Activate.** Run:

```sh
docker exec -it serafd /serafd ca activate
```

It shows a plan and asks `Continue? [y/N]`; `--yes` skips the question (a daily timer can run `serafd ca activate --yes`). The plan shows the pin change from the old pin to the new one, the unused enrollment tokens that are kept, and whether the server is ready. On confirmation the next CA becomes active, the old one is retired and its key is destroyed, and the runner API restarts.

If it says `not ready to activate`, either wait until the date in the message, or revoke the identities that the plan lists with `serafd identity revoke NAME`, and enroll them again after the activation. There is no `--force`.

**4. Update provisioning.** The enrollment pin changes at activation. The result prints the new pin (`serafd ca show` and `serafd token create` print it too).

- Update every script, template or secret store that hard-codes the pin for `seraf enroll --ca-pin`.
- Unused enrollment tokens are kept. Give their holders the new pin with the token. A runner that is given the old pin refuses the server before it sends anything.
- Do not manage `ca.pem` on the runners by hand or with configuration management. Runners replace it at renewal.

**5. The retired CA.** Runners drop it at their first renewal after the activation. The server keeps trusting it only for certificates it issued, and only for records it would still accept. `serafd status` shows the line `ca: retired ca N sha256:... no longer signs; trusted for its certificates until DATE; deleted after DATE`. It leaves the trusted CAs once no such certificate is accepted, and its row is deleted at the first access change after the last record that names it is pruned (about 37 days after activation). A new `ca rotate` is possible after that.

**Audit.** `ca.rotate`, `ca.activate` and `ca.delete` entries are written, in the same transaction as the change. They hold no key.

**Exit codes.** 0 done; 1 refused, declined or no terminal (nothing was changed); 4 the daemon is not running. Every refusal ends with the next step.

**After a lost connection.** If the connection breaks after the request was sent, run `serafd ca show` and compare pins. After `ca rotate`: it finished if a next CA is listed whose pin is not one that you knew before; if not, nothing was changed, so run `ca rotate` again. After `ca activate`: it finished if the active CA now has the pin from the plan (the next CA's pin); if not, nothing was changed, so run `ca activate` again.

**After a leak.** Do not use rotate. Run `serafd rekey`, then `serafd ca replace`, as above.

## 8. Memory and swap

Unsealing and `init` use about 128 MiB of extra memory for a second or two (Argon2). The container limit in [container.md](container.md) (256 MiB) has room for it. Memory is not locked, so run the host without swap or with encrypted swap; the documented `--memory-swap` equal to `--memory` keeps the container itself out of swap.

## 9. Backups

A backup is a consistent copy of the whole database, made while the server runs, in any seal state except uninitialized. It needs no passphrase, because the database is already encrypted: a sealed server can be backed up. It opens with the passphrase and the recovery key that were valid when it was taken. Restoring never migrates or changes the keys.

### What a backup holds

Everything in the database: the wrapped master keys (one under the passphrase, one under the recovery key), the encrypted values, CA keys and operator credentials, and the readable metadata: variable, repository and environment names, identities, rules and the audit log (with runner network addresses, section 10). The secrets are protected by the passphrase (Argon2id) or the 256-bit recovery key, so a strong passphrase matters: anyone who gets the file can guess against it offline. Keep backups apart from the recovery key sheet. If the names and the audit log are sensitive, encrypt the file on the host as well (below).

A passphrase change, a recovery key rotation or a rekey made later does **not** protect older backups: they still open with the credentials that were valid when they were taken. After a leak, delete them.

### Taking a backup

```sh
umask 077
docker exec serafd /serafd backup > /srv/backups/seraf-$(date -u +%Y%m%dT%H%M%SZ).db
```

- The file goes to standard output and the summary to standard error, so the redirect holds the backup and nothing else. Always redirect: `serafd` refuses a terminal only when the command has one (`docker exec -t`). Without `-t`, `docker exec` has no way to tell, and a backup you forgot to redirect is printed to your screen as binary data.
- Set `umask 077` first: the redirect creates the file with your umask, not with mode 0600.
- The summary shows the schema version, the master key ID, the access generation (`verified` while the server is unsealed, `as stored` while it is sealed), the time of the last access change, the recovery key ID, the time the passphrase was set and the row counts. Keep it with the file: the generation is what you compare against after a restore (below).
- Free space: the server writes a temporary copy next to the database (`/data/.seraf-backup-*.tmp`, about the size of the database), streams it to your command and deletes it. `/tmp` is not used. A leftover (for example after a crash) is removed at the next start of serafd, or by a backup more than an hour later; the image has no shell, so there is nothing to delete by hand.
- While the copy is made, `status` and `health` wait for it (the control socket serves one request at a time). On a large database, schedule backups away from busy hours.
- If the command fails, the file on the host may be partial. The message says so: delete it and run the backup again. Check the exit code: 0 done, 1 failed, 4 the server is not running.

`--dir` is for operators who start the container with `docker run` themselves: `run.sh` cannot add the mount. To write into a directory inside the container instead, mount a host directory with `--mount` (not `-v`, which creates a missing source as root) and create it first, owned by the container's user:

```sh
install -d -m 0700 -o 65532 -g 65532 /srv/serafd-backups
# start the container with: --mount type=bind,source=/srv/serafd-backups,target=/backup
docker exec serafd /serafd backup --dir /backup
```

`--dir` must be an absolute path to an existing directory owned by the container's user with no group or other access; `serafd` never creates it. The file is named `seraf-<UTC>-g<generation>.db`, written under a temporary name, synced and then renamed, and an existing file is never replaced. On the host the files belong to uid 65532, so read them with `sudo`.

### Schedule, encrypt, keep

Run a backup from the host's cron or a systemd timer. Put the work in a small script, so that the quoting and the exit status are right:

```sh
#!/usr/bin/env bash
# /usr/local/bin/serafd-backup: encrypted nightly backup of serafd.
set -euo pipefail
umask 077
# Never let a terminal run this by hand and print the backup on screen.
[ -t 1 ] && { echo 'standard output is a terminal' >&2; exit 1; }
out="/srv/backups/seraf-$(date -u +%Y%m%dT%H%M%SZ).db.age"
trap 'rm -f "$out.partial"' ERR
docker exec serafd /serafd backup | age -r AGE_PUBLIC_KEY > "$out.partial"
mv "$out.partial" "$out"
```

`pipefail` makes a failed `serafd backup` fail the script even though `age` succeeds, and the file only gets its final name when everything worked. Then a timer (or a cron line, `30 2 * * * /usr/local/bin/serafd-backup` in a user's crontab; a line in `/etc/crontab` or `/etc/cron.d` also needs a user field: `30 2 * * * root /usr/local/bin/serafd-backup`):

```ini
# /etc/systemd/system/serafd-backup.service
[Unit]
Description=Back up serafd

[Service]
Type=oneshot
ExecStart=/usr/local/bin/serafd-backup

# /etc/systemd/system/serafd-backup.timer
[Unit]
Description=Back up serafd every night

[Timer]
OnCalendar=*-*-* 02:30:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable it with `systemctl enable --now serafd-backup.timer`. To encrypt with `gpg` instead of `age`, pipe through `gpg -e -r KEY_ID`. Keep the private key somewhere other than the backup storage, and restore by decrypting into the restore command (below).

Keep as many backups as you need and delete the rest, for example the ones older than 30 days:

```sh
find /srv/backups -name 'seraf-*.db*' -mtime +30 -delete
```

Keep at least one backup from before each upgrade (see [release.md](release.md)), and test a restore from time to time: a backup you have never restored is a guess.

### Restoring

A restore writes only into an **empty** `/data` volume, so it can never destroy a live database and needs no confirmation. Create a new volume, run the restore with the backup on standard input, and start the server on the new volume. The old volume stays untouched until you remove it.

```sh
docker volume create serafd-data-restored
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --ulimit core=0 \
  -v serafd-data-restored:/data "$IMAGE" restore < seraf-backup.db
```

`$IMAGE` is the image you run, the same one (or an older one, see below). For an encrypted backup, decrypt into the command: `age -d -i KEY FILE.age | docker run --rm -i ... restore`. A new named volume gets the right owner and mode; a bind mount must be created for uid 65532 with mode 0700.

The restore checks the whole input before it writes anything: it must be a Seraf database, not from a newer serafd, uncorrupted, with exactly the schema serafd creates, and with readable keys. The database appears by one atomic rename, so a failure leaves nothing behind. A refusal says why and what to do:

- `the backup was written by a newer serafd`: restore it with that version or newer;
- `the backup is not usable`: it is not a Seraf backup, or it is damaged or was modified: check the file or use another one;
- `already holds an initialized database`: restore into a new volume.

It prints a summary and the next steps. Then:

1. Start serafd on the new volume: `SERAF_VOLUME=serafd-data-restored bash run.sh deploy --server-name NAME`, or your own `docker run ... -v serafd-data-restored:/data`. `SERAF_VOLUME` must be set on **every** later `deploy` too: without it `run.sh` uses `serafd-data` and starts an empty server there.
2. Unseal with the passphrase that was valid **when the backup was taken**, or with `unseal --recovery` and the recovery key whose ID the summary names. If the passphrase was changed since, the old one still works for this backup.
3. Review the access data. A restore deliberately fails the access check once: the server unseals, the admin UI works, but the runner API stays closed and enrollment is refused until you accept the data. Run `serafd identity ls` and `serafd rule ls`: a restore brings back identities, rules and tokens as they were then, also the ones you revoked or removed since. Nothing can be revoked before the data is accepted, and accepting opens the runner API at once. So if something was revoked or removed after the backup, first block the runners' access to the port (section 12, "Blocking the runners for a moment"). Then run `serafd access verify` and `serafd access accept --generation N --fingerprint FINGERPRINT` (section 12), **revoke and remove again** what was revoked or removed after the backup, and open the port. If you did not run a restore and see this, someone changed the database: prefer `serafd access reset`.
4. Remove the old volume when you are satisfied: `docker volume rm serafd-data`.

The restore does not migrate the database, so a backup taken before an upgrade can be restored with the older image, and `serve` migrates it later when a newer image opens it. That is how you roll back (see [release.md](release.md)): migrations only go forward.

What a restore cannot bring back: tokens, identities, rules, UI users and variable changes made after the backup, and runner certificates issued after it (those runners get `unknown-certificate` and must enroll again). The old server's audit log, if it survived, lists what was lost.

### A new host

Use the same command on the new host with its own new volume. The CA is part of the database, so its pin and `ca.pem` stay valid and runners still trust the server. `serve --server-name` must list the names runners use for the new host; point the DNS name at it, or enroll the runners again if they use an address. Runners enrolled or renewed after the backup enroll again.

### Checking that the database is the newest one

Nothing in the volume can prove that it is the latest copy: someone with access to the volume could put an older database back. `serafd status` and the unseal log line show `access: verified, generation N, last change <UTC>`. Only the **generation** is authenticated (it is covered by the access data's MACs, and it only rises). The last-change time is informational: a writer of the volume can change it, so it is not evidence. After an unexpected restart, compare the generation in `status` with the **highest** generation the server has ever logged:

```sh
docker exec serafd /serafd status
docker logs serafd 2>&1 | grep -o 'generation [0-9]*' | awk '{print $2}' | sort -n | tail -n1
```

A lower generation in `status` than the highest logged one means the database is older than the one serafd last ran with: revoke again what was revoked since. If somebody runs `serafd access accept` on older data while the server still knows the newer generation, the new generation is above both, so this comparison no longer shows it. The audit log does (section 10), but it is in the same database and not protected against someone who can write to the volume, so look at a copy of the container log that is kept elsewhere.

Do this after every restart that you plan, such as an upgrade, too: an older copy that was put back while the server was stopped is not noticed. Write down the generation from `serafd status` before the restart and compare it after the unseal, because `run.sh deploy` creates a new container and its log starts empty.

If the server notices older data while it runs, it refuses the data and `serafd access verify` says so. Save the output of `serafd access verify`. A seal or restart does not clear the refusal, but it loses the list of differences. If `verify` says that the finding could not be saved, do not seal or restart (section 12).

serafd keeps this finding in `seraf.db-access-refused` beside the database. Do not delete the file: the server would then use data that nobody checked. `access accept` and `access reset` remove it. The server compares its data with the database file at `serafd access verify`, `serafd status`, `serafd backup` and `serafd rekey`, and before each seal or clean stop. In the container image the health check does this every 30 seconds; if you run serafd without it, run `serafd access verify` regularly. Between those moments it does not notice a swapped file, and if it is killed before the next check, for example by a power loss, the next start uses the older copy. Only the access data is compared, so an older copy of only the variables is not noticed. If the database file was replaced and the server is killed before its next seal or clean stop, its old write-ahead log can damage the file that was put there: then do not restart on that volume, but restore a backup into a new one. The database path must be the file itself: serafd does not open a symbolic link. The file cannot help if someone deletes it while the server is stopped, replaces the whole volume, or swaps the data while the server is stopped or before it notices. Sending the container log off the host helps, because the log keeps the highest generation outside the volume. A deliberate `serafd restore` lowers the generation on purpose, so after one you expect that difference; use it to see how much the restore lost. A container's log is lost when the container is re-created (`run.sh deploy` does that), so send the log to journald or syslog if this check matters to you. The backup summary shows the generation too, so you can tell which backup is newer.

## 10. Audit

`init`, `unseal --recovery`, `passphrase reset`, `passphrase change` and `recovery rotate` (and failed attempts at them) are recorded in the `audit_log` table of the database and in the container log. Entries hold times, actions, outcomes and key IDs, never passphrases or keys.

Variable changes are recorded too, in the same transaction as the change: `variable.set` and `variable.delete` (the detail names the scope, repository, environment and variable name, plus the version and whether it is secured), and `repository.create` and `environment.create` (written only when something was created). Values are never recorded, and neither are failed attempts, which only reach the container log. Changes to the access data are recorded as well (section 12). `ca replace` writes one `ca.replace` entry, and a planned rollover writes `ca.rotate`, `ca.activate` and `ca.delete` entries (section 7). There is no reader before the admin UI; if you need one, copy the database and use `sqlite3`.

**Network addresses and names in the log.** The runner API records the address and port a runner connected from (`peer 192.0.2.10:51234`) and the certificate serial, in `identity.enroll`, `identity.unenroll`, `certificate.renew`, `certificate.first_use`, `certificate.reuse`, `variable.read` and `access.denied`. They show which machine used an identity, which is what you need when a certificate may have been copied. The UI records the operator's name (`user:<name>`) and the local user id of the tunnel process, never a browser address. These addresses are usually build machines, not people; if a personal identity runs on a laptop, its entries hold that laptop's address, which may count as personal data where you are. seraf keeps every entry until the database is deleted: there is no retention period and no command that removes entries yet. Backups hold the log too (section 9), so keep them under the same rules.

## 11. Variables

`var set`, `var ls`, `var rm`, `var expire`, `var enable` and `var disable` manage variables in the three scopes: global, one repository, or one environment of a repository. The store must be unsealed.

```sh
# Type the value (asked twice, never shown):
docker exec -it serafd /serafd var set --repo myapp --env production --create DB_PASSWORD

# Read the value from standard input (note -i, not -it):
docker exec -i serafd /serafd var set --repo myapp --stdin TLS_KEY < key.pem
pass show myapp/db | docker exec -i serafd /serafd var set --repo myapp --env production --stdin DB_PASSWORD

# A binary file, such as a keystore (at most 48 KiB):
docker exec -i serafd /serafd var set --repo myapp --format file --file-name release.jks --stdin ANDROID_KEYSTORE < release.jks

docker exec serafd /serafd var ls --repo myapp
docker exec -it serafd /serafd var rm --repo myapp --env production DB_PASSWORD
```

- **Write-only.** There is no `var get`: values go in, and `var ls` shows names, formats, scope, secured flag, version and time only (and, for a file, its size and file name).
- **Secured by default.** A new variable is secured unless you pass `--plain`. Updating a variable keeps its flag. `--secured` makes a plain variable secured for good. A secured variable cannot be made plain (`--plain` is refused); delete it with `var rm` and set it again.
- **A secured variable cannot be written as plain by mistake.** Without `--secured` (also with `--plain`), `var set` refuses to write a variable that is stored as plain when an intact stored version shows that it was secured. Nothing is written and the exit code is 1: "NAME was secured, but the database now marks it as plain: it was changed outside serafd. Nothing was saved. Stop serafd and restore the database from a backup, or delete the variable with `serafd var rm` and set it again." It checks the current version, and older versions only if the current one is damaged. If no version is intact it cannot tell, and replaces the value.
- **Versions.** Each `set` adds a version. Old versions are kept until `var rm`, which deletes the variable with all its versions.
- **The value is never an argument.** Anything after the name is refused with exit 2, and nothing is set. If it was a real secret, it is in your shell history and the process list: rotate it.
- **Formats.** A value is **text** (one line), **multiline** (an SSH key, a PEM certificate, a kubeconfig) or **file** (binary content). `--format text|multiline|file` chooses; without it, input with a line break is multiline and anything else is text. `--format multiline` and `--format file` need `--stdin`, because the terminal prompt takes one line. New values are secured by default in every format. Runners get text and multiline values as they are, and a file as a decoded file (see [runners](runners.md), "Formats: text, multiline and file").
- **`--stdin` and line breaks.** Text and multiline values are stored as entered, with two changes for **multiline**: Windows line endings (CRLF) become LF, and a byte order mark at the start is removed. A note on standard error says so. To keep the bytes exactly, use `--format file` (at most 48 KiB); runners then get a file, not a text value.
- **A trailing newline.** An SSH key needs its final newline, and a multiline value keeps it. `echo` adds one: for a one-line value use `printf '%s' value`, or strip it with `tr -d '\r\n' < file | docker exec -i serafd /serafd var set ... --stdin NAME` (for a password manager: `pass show x | head -n1 | tr -d '\r\n' | docker exec -i ...`). `var set` warns when the only line break is the last one, because that value is saved as multiline. `--stdin` refuses a terminal. A multi-line value pasted at the prompt is refused too, not cut to its first line: use `--stdin` for those.
- **Files.** `--format file` stores the bytes as base64 and keeps the original name, which runners show and use for the extension of the files `seraf run` writes. The container cannot read host paths, so give the name with `--file-name release.jks` (only the part after the last `/` or `\` is kept; 1 to 128 bytes, no control or hidden characters, not `.` or `..`). `--file-name` works only with `--format file`. Input that is not UTF-8 or holds a NUL byte is refused as text, with the advice to add `--format file`.
- **Notes and warnings** go to standard error and the exit code stays 0: for example when a format changes between versions (`note: the format changed from text to multiline ...`, with the command to set it back), when a file's name is dropped by a new file without one, and when a multiline value looks like a private key without a final newline or like a PEM block that does not parse. They never show a value.
- **Limits.** Text and multiline values are UTF-8 text without NUL characters, at most 64 KiB. A file is at most 48 KiB (64 KiB stored as base64). A text value cannot contain a line break. An empty value is refused unless you pass `--allow-empty`, which catches a `docker exec` that forgot `-i`.
- **Names are case-sensitive**, and `var set` refuses a repository or environment that does not exist (`myapp` and `MyApp` are different) unless you pass `--create`. There is no command to delete a repository or an environment yet.
- **Before the prompt,** `var set` and `var rm` ask the daemon about the target, so a stopped daemon, a sealed store or a typo is reported before you type anything, and it prints what it is about to do (new or replacing version N, secured or plain).
- **Delete temporary files** that held a value (`key.pem` above) when you are done; `shred` is not reliable on modern file systems, so prefer a `tmpfs` or a pipe.

### Notes (ADR 0028)

A variable can have a note: up to 500 characters, several lines allowed, for example where the value comes from or who to ask. Runners never get it. Every signed-in user of the admin UI can read it, so it is not a place for secrets.

```sh
printf '%s\n' 'Issued by the platform team; ask them to rotate it.' | docker exec -i serafd /serafd var note set --repo myapp --env production DB_PASSWORD
docker exec serafd /serafd var note show --repo myapp --env production DB_PASSWORD
docker exec serafd /serafd var note clear --repo myapp --env production DB_PASSWORD
```

- **`set` reads standard input** to its end (a pipe, a file, or typing ended with Ctrl-D) and replaces the current note. The note is never an argument: if you pass one, nothing is changed and the message says so. If it held a secret, it is in your shell history and the process list: rotate it. An empty input changes nothing; use `clear` to remove a note.
- **If a secret was typed into a note,** clear the note and rotate the secret. Old backups still hold it.
- **`var set` leaves the note alone,** and `var ls` does not show it. `var rm` deletes the variable with all its versions and its note. The admin UI has a Note field on the Add and Edit forms.
- **`rekey` re-encrypts the notes** and shows their number. A note that does not decrypt stops it: the message names the command, `serafd var note clear`, and you run `rekey` again.
- **Not noticed:** a note deleted in the database file, or an older note of the same variable put back. A note moved to another variable, or changed, shows as damaged.
- **A damaged note** is not shown. The command says so and names `var note set` and `var note clear`; runners are not affected.
- **The `serafd` command and the daemon must be the same version** (control protocol 10). This matters only inside the one container, where both come from the same image.

### Expiry, disable and enable (ADR 0024)

A variable can have an end date, and it can be switched off without deleting its value. Both are settings of the variable, not new versions: a change adds no version.

```sh
# Set an expiry with the value (30d, 90d, 365d, never, or a UTC time):
docker exec -it serafd /serafd var set --repo myapp --env production --expires 90d DB_PASSWORD
# Change only the expiry, without a new value:
docker exec serafd /serafd var expire --repo myapp --env production --in 90d DB_PASSWORD
docker exec serafd /serafd var expire --repo myapp --env production --at 2027-03-18T14:00Z DB_PASSWORD
docker exec serafd /serafd var expire --repo myapp --env production --never DB_PASSWORD
# Switch off and on (no question is asked; you can undo it at once):
docker exec serafd /serafd var disable --repo myapp --env production DB_PASSWORD
docker exec serafd /serafd var enable --repo myapp --env production DB_PASSWORD
```

- **Time.** All times are UTC, judged by the clock of the host that runs serafd. A runner's clock is never used. `--expires` and `--at` take `30d`, `90d` or `365d` (counted from now, `--in` takes the same three), `never` (`--expires` and `--never`), or an RFC 3339 time such as `2027-03-18T14:00Z`. A new or changed expiry must be in the future and at most 10 years ahead. An expiry you do not change is kept, even if it has passed.
- **`var expire`** needs exactly one of `--in`, `--at` or `--never`.
- **`var set`** keeps the expiry and the on/off state of an existing variable unless you pass `--expires` or `--disabled`. `--disabled` creates a variable switched off, or switches an existing one off; to switch one on, use `var enable`.
- **Enable on an expired variable** is allowed, but the variable stays withheld until you set a new expiry. The answer says so.
- **While the access data fails its integrity check,** creating, deleting, enabling, disabling and changing an expiry are refused (section 12, `serafd access verify`). Updating the value of an existing variable still works.
- **Lifecycle is protected like access data.** Someone who can only write the volume cannot re-enable a variable or extend an expiry without the runner API closing at the next check.

**What runners see.** A disabled or expired variable is "not found": the same status, the same message and the same work as for a name that does not exist. It is also left out of name lists. A runner cannot tell the three apart. The name is hidden at its own scope and at every broader one (a disabled `S3_BUCKET` in `production` does not fall back to the repository or global `S3_BUCKET`). The audit log keeps the real reason as `variable.withheld`, written for names a runner asked for by name.

**Scope masking.** "Mask" here means scope masking, not hiding values in logs. A disabled or expired definition hides broader definitions of the same name, and there is no fallback. Example: `TOKEN` is defined globally and also for repository `myapp`.

```sh
docker exec serafd /serafd var disable --repo myapp TOKEN
```

Now a runner that reads `myapp` gets "not found" for `TOKEN`. It does not get the global `TOKEN`. Other repositories still get the global one. To serve a value again, enable the variable (`var enable`) or set a new expiry. Deleting the disabled variable's row from the database does not unmask the name either. A fallback would be unsafe: when a production variable expires, jobs could silently get a value meant for another place.

Seraf cannot promise that a secured value is masked in a runner's job logs. A secured variable is write-only on the server, but once a job has the value, what the job prints is outside Seraf's control.

**Reading the list.** `var ls` has two more columns, STATE and EXPIRES (UTC):

```sh
docker exec serafd /serafd var ls --repo myapp
docker exec serafd /serafd var ls --expiring --within 14   # enabled, expiring within 14 days
docker exec serafd /serafd var ls --expired
docker exec serafd /serafd var ls --disabled
```

STATE is `enabled`, `expires in N days` (rounded up; `expires in 1 day` is the last 24 hours), `expired`, `disabled` or `disabled, expired`. `(unverified)` means the access data failed its check, so the state is not trusted. `--expiring`, `--expired` and `--disabled` cannot be combined. `--within` takes 1 to 3650 days and defaults to 30. `--expiring` shows only enabled variables that have not expired yet; `--expired` also shows expired ones that are disabled.

**Reminders.** Choose any of 30, 14, 7, 3 and 1 days before the expiry with `--remind 30,7,1` (or `--remind none`). Reminders need an expiry. If you set a first expiry without `--remind`, you get 30, 7 and 1. Changing an expiry keeps the reminders you chose. When a reminder is due, serafd:
- writes a line to the container log with the next step (set a new expiry or value);
- sends a webhook message, if one is set (below);
- writes an audit entry (`variable.reminder`, actor `system`).

At the expiry time serafd sends one more notice, `variable.expired`, and writes a `variable.expired` audit entry. Things to know:
- A reminder that was already past when the expiry was set is skipped (`reason=past`).
- If serafd was sealed or down and several notices fell due, only the newest is sent and the older ones are skipped (`reason=missed`).
- No reminders are sent while a variable is disabled (`reason=disabled`).
- Nothing is checked or sent while the store is sealed. The first check after `unseal` catches up.
- Checks run once a minute.

**Status.** `serafd status` adds a line for the variables, for example:

```
variables: 3 expiring within 30 days, 1 expired, 1 disabled
```

If the system clock jumped, `status` also prints a `clock:` line that says by how many seconds and tells you to check time synchronisation on the host. The check compares the clock with a monotonic timer every minute and warns when they differ by more than 2 minutes. After an unseal, a clock more than 5 minutes behind the newest audit entry gives the same kind of warning. The line stays until the next unseal. serafd does not correct the clock: after a jump back, expired values can be served again, and after a jump forward, values are withheld early.

**The runner side.** Outside a CI job, `seraf ls` needs a default repository in `client.toml` (`seraf enroll --default-repo`) or `--repo NAME`. `seraf ls` has an `EXPIRES (UTC)` column (`-` means no expiry) and, with `--json`, the key `expires_at` (Unix seconds or `null`). `seraf ls --expiring` shows only the variables the machine can read that expire within a window, soonest first:

```sh
seraf ls --expiring                # expiring within 30 days
seraf ls --expiring --within 14    # expiring within 14 days
```

`--within` needs `--expiring`, takes 1 to 365 days and defaults to 30. (`serafd var ls --within` takes 1 to 3650.) The list holds only variables the server still serves, so none of them has expired, and a disabled variable is not in it. If the server is too old to send expiry dates, `seraf ls --expiring` exits 5 and says to upgrade serafd or run `serafd var ls --expiring` in the container. Runners see no reminders and no `enabled` state; operators get those from the commands above.

### The expiry webhook (ADR 0024)

`serafd webhook` sends signed JSON messages (names and dates, never values) for expiry reminders and expiry notices to one URL.

```sh
# Type the URL at the prompt, without echo (note -it):
docker exec -it serafd /serafd webhook set
# From a script: a 0600 file on a tmpfs, read from standard input (note -i, not -it):
docker exec -i serafd /serafd webhook set - < /dev/shm/url.txt

docker exec serafd /serafd webhook show
docker exec serafd /serafd webhook test
docker exec serafd /serafd webhook disable
docker exec serafd /serafd webhook enable
docker exec serafd /serafd webhook rotate-secret
docker exec -it serafd /serafd webhook clear
```

| Command | Does |
|---|---|
| `webhook set [-] [--allow-internal] [--quiet]` | Sets the URL. `-` reads it from standard input, one final line break is dropped; `-` refuses a terminal. With no URL, it asks at a prompt without echo and needs a terminal (`-it`). The first `set` creates the signing secret. `--quiet` leaves the advice text out of standard error |
| `webhook show` | The host, on or off, internal targets allowed or not, the signing key id, the last delivery, and how many notices wait or were given up. Never the secret, and the URL's path and query are hidden |
| `webhook test` | Sends a `webhook.test` message now, at most once every 10 seconds, and says what the receiver answered |
| `webhook enable`, `webhook disable` | Switches delivery on or off. While it is off, notices that fall due are not queued |
| `webhook rotate-secret` | Replaces the signing secret at once and prints the new one once |
| `webhook clear [--yes]` | Deletes the URL and the secret after a question (`--yes` skips it; without a terminal and without `--yes` it does nothing). Notices that were waiting stay and are sent if you set a webhook again |

- **Give the URL on standard input (`-`) or at the prompt, not as an argument.** A literal URL in a command line (an argument, or a `printf` or `echo` in front of a pipe) lands in your shell history and in the process list (`ps`), and it can carry a token. The argument form still works, and prints a reminder. A URL is at most 2048 bytes. The store must be unsealed.
- **The signing secret** looks like `whsec_` followed by base64 text. The first `set` prints it once, alone, on standard output (the advice goes to standard error). Put it into the receiver then. `rotate-secret` replaces it **at once**: only one secret works at a time, so the old one stops working immediately and the receiver must switch to the new one. `show` and the audit log never hold the secret. If you lose it, rotate. After `serafd restore`, the URL and secret of the backup come back: rotate if the secret changed since the backup.
- **The key id** is 8 hex characters that identify the secret. `show` and `set` print it and every message carries it, so a receiver with several secrets knows which one to use. It does not reveal the secret.
- **Container only.** `--allow-internal` can be set only with `set` in the container; it is cleared when the URL changes in the admin UI.

#### Verifying a message at the receiver

Messages follow Standard Webhooks, signature version `v1`. A request looks like this:

```
POST /path HTTP/1.1
Content-Type: application/json
User-Agent: seraf/<release>
webhook-id: evt_<26 characters>
webhook-timestamp: <Unix seconds>
webhook-signature: v1,<base64 HMAC-SHA256>
seraf-key-id: <8 hex characters>
```

- **Signed content:** `webhook-id`, a dot, `webhook-timestamp`, a dot, and the body exactly as received: `<id>.<timestamp>.<body>`.
- **Key:** the base64 text after `whsec_`, decoded to 32 bytes. The signature is `v1,` followed by the base64 of the HMAC-SHA256.
- **The receiver must:**
  - compare the signature in constant time;
  - refuse a timestamp more than 5 minutes away from its own clock;
  - drop a `webhook-id` it has seen already. The id is the same on every retry of one notice, and delivery is at least once, so duplicates can happen.
- **Rotation.** `seraf-key-id` tells you which secret signed the message. Only one signature is sent.
- Standard Webhooks libraries do all of this: pass them the secret including the `whsec_` prefix.

A short check in Python (standard library only; the secret is a placeholder):

```python
import base64, hashlib, hmac, time

SECRET = "whsec_REPLACE_WITH_THE_PRINTED_SECRET"
KEY = base64.b64decode(SECRET.removeprefix("whsec_"))

def verify(headers: dict, body: bytes) -> bool:
    msg_id = headers["webhook-id"]
    stamp = headers["webhook-timestamp"]
    if abs(time.time() - int(stamp)) > 300:  # 5 minutes
        return False
    signed = msg_id.encode() + b"." + stamp.encode() + b"." + body
    want = base64.b64encode(hmac.new(KEY, signed, hashlib.sha256).digest()).decode()
    got = headers["webhook-signature"].removeprefix("v1,")
    # Also check that you have not seen msg_id before.
    return hmac.compare_digest(want, got)
```

The body is JSON with fields in a fixed order and at most 2 KiB. `type` is `variable.expiring`, `variable.expired` or `webhook.test`:

```json
{"type":"variable.expiring","timestamp":"2026-12-23T12:00:04Z","data":{"name":"DB_PASSWORD","scope":"repository","repository":"payments-service","environment":null,"expires_at":"2026-12-30T12:00:00Z","days_before":7,"due_at":"2026-12-23T12:00:00Z"}}
```

`scope` is `global`, `repository` or `environment`; `repository` and `environment` are `null` when they do not apply. `variable.expired` has no `days_before`. `webhook.test` has `"data":{}`. A message never holds a value, the secured flag, versions or the server's address.

#### Address limits, redirects, timeouts and retries

serafd resolves the host name at every attempt, checks every address that comes back, and connects only to those addresses. If one address is refused, nothing is sent. No proxy variable (`HTTP_PROXY` and similar) is read.

- **URL rules.** `https://`, at most 2048 bytes, ASCII only, no user name or password, no `#` fragment. The host is a DNS name, or a normal IPv4 or `[IPv6]` address; forms such as `2130706433` or `0x7f.1` are refused.
- **Always refused, even with `--allow-internal`:** loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), the cloud metadata addresses, the "this network" range `0.0.0.0/8`, multicast, documentation, benchmarking and other reserved ranges, and IPv6 site-local, 6to4 and discard ranges. An IPv4-mapped or NAT64 IPv6 address is judged by the IPv4 address inside it. **Loopback stays blocked: you cannot send a webhook to `localhost` or `127.0.0.1`.**
- **Refused unless you pass `--allow-internal`:** `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7` and the local NAT64 range `64:ff9b:1::/48`. Every other address is public and allowed.
- **`--allow-internal`** (container only) also allows plain `http://`, but only to internal addresses: `http://` to a public address is refused. Use it for receivers inside your network.
- **TLS.** `https://` needs a certificate from a public CA that matches the host name (TLS 1.2 or 1.3). An internal receiver with a private CA cannot use `https://`; use `http://` with `--allow-internal`.
- **Redirects are not followed.** Any 3xx answer is a failure, and its `Location` is not read or logged.
- **Timeouts.** Name resolution 5 seconds. Connecting 5 seconds per address and 10 seconds in all. The TLS handshake, the request and the answer 15 seconds in all. At most 4 KiB of the answer body is read, and it is never stored or logged.
- **Delivered** means a 2xx answer. Anything else fails.
- **Retries.** After a failure serafd tries again after about 1 minute, 5 minutes, 30 minutes, 2 hours and 6 hours (each with 10 % jitter): six attempts over about 8.5 hours, then it gives up on that notice. A `Retry-After` header with a number of seconds replaces the wait, limited to 1 minute up to 6 hours. `webhook show` lists the notices that wait and the ones given up.

**Audit row.** A delivery, or a give-up after the last attempt, writes one `webhook.delivery` row (actor `system`). Each attempt is also in the delivery history that `show` summarizes. The row detail has this form, and never holds a response body, a URL path or an address:

```
result=<delivered|failed> attempts=<N> http=<code|none> reason=<code>
```

`reason` is `none` for a delivery, or one of these fixed codes:

| Code | Meaning |
|---|---|
| `blocked_address` | An address check refused the target; nothing was sent |
| `dns_failed` | The host name did not resolve |
| `connect_failed` | Nobody accepted a connection |
| `timeout` | A timeout (above) |
| `tls_failed` | The TLS handshake failed, for example the certificate does not verify |
| `bad_response` | The answer was not valid HTTP, or its head was over 16 KiB |
| `http_status` | The receiver answered with a status that is not 2xx or 3xx (`http=` has it) |
| `redirect` | The receiver answered with a 3xx; it was not followed |
| `url_invalid` | The stored URL no longer passes the URL rules |
| `internal` | serafd could not build the request |

A `webhook.test` is audited as well, with the outcome.

## 12. Access: identities, rules, tokens and the integrity check

Machines and people that read variables are **identities**. An identity gets **rules** that say what it may read, and enrolls once with a **token** that you create here. All of these commands need an unsealed store; they talk to the daemon over the control socket like `var`. The runner API that serves the variables to them is described in the last part of this section.

### Identities

```sh
docker exec serafd /serafd identity add ci-1               # a runner (a machine)
docker exec serafd /serafd identity add --personal ayse    # a person's laptop
docker exec serafd /serafd identity ls
docker exec serafd /serafd identity revoke ci-1            # stops its certificates; rules are kept
docker exec serafd /serafd identity rm ci-1                # deletes it, its rules and its tokens
```

Names are 1 to 64 characters: letters, digits, `.`, `_` and `-`, starting with a letter or a digit. A new identity has no rules, so it can read nothing. `identity ls` shows the name, kind, status (`pending`, `active` or `revoked`), when it enrolled and expires, and when its certificate ends and it was last seen. A row marked `(unverified)` failed the integrity check, or is not the data the server verified last (below). After a restore every row is marked until you accept the data. When a list is empty, the hint (for example "no identities: create one with ...") goes to standard error and standard output stays empty, so scripts can read the output as is. A revoked identity comes back by enrolling again with a new token; its rules are kept.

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
- The output also has the expiry, the CA pin and the `seraf enroll --server HOST:8443 --ca-pin PIN` line to run on the machine. The server name is the first `--server-name` that `serafd serve` was started with; without one the line has `<server>`, which you replace with the address the machine uses to reach this server. `--quiet` prints the token alone.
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

If the server still holds the data it verified last, `verify` also lists every difference from it, with the old and the new state of the row.

**An older copy of the data.** Someone who can write to the volume can put back a complete older copy of the access data. It verifies on its own, so the rows and the set match, but a running server that notices the change refuses it. `verify` then fails and says that this is not the data the server verified last. In that case:

1. Save the output of `serafd access verify`. A seal or restart does not clear the refusal, but it loses the list of differences. If `verify` says that the finding could not be saved, do not seal or restart.
2. Stop whoever can write to the volume, and read the differences that `verify` lists.
3. Run `serafd access reset`; every machine must then enroll again. Run `accept` only if you can explain the differences. It makes the older data valid at once, so first block the runners' access to the port (see below), and afterwards revoke and remove again what was revoked or removed since.

`serafd backup` is refused while the server refuses the access data, so that no backup of such data looks verified.

serafd keeps this finding in `seraf.db-access-refused` beside the database. Do not delete the file: the server would then use data that nobody checked. `access accept` and `access reset` remove it.

The file keeps a finding; it does not make findings more likely, and it is not proof. It cannot help if someone deletes it while the server is stopped, replaces the whole volume, or swaps the data while the server is stopped or before it notices. Sending the container log off the host helps (section 9).

After a restart, `verify` cannot list the differences, only say that the data is not the data verified last (with its generation) and whether the CAs match. Review the data with `serafd identity ls` and `serafd rule ls`. `accept` refuses changed CAs; then restore a newer backup into a new volume, or run `reset` and `serafd ca init`. `reset` after a restart keeps the lifecycle rows only if the data is exactly the data verified last; otherwise it disables them all. It also deletes the CAs that the saved finding does not know. If the file cannot be used, `verify` says why; `accept` still works but cannot check the CAs, and `reset` deletes all CAs, so run `serafd ca init` afterwards. If the data has job-token rules (issuers, repository mappings or trust policies) and the file cannot be used, nothing can prove them current, so `accept` refuses until they are removed; `reset` always works.

**Blocking the runners for a moment.** Take the container off its Docker network. First look which one it uses:

```sh
docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' serafd
```

`bridge` is the one that `run.sh` and the `docker run` line in [container.md](container.md) use. If it shows other names, use those below, and disconnect all of them. If it shows `host`, this does not work: block the port in the firewall instead.

Then disconnect it. The server keeps running and stays unsealed, and `docker exec` still works, but nothing reaches the port and the server reaches nothing outside:

```sh
docker network disconnect bridge serafd
```

The admin UI works too, because it uses a Unix socket. Runner connections that are already open are not cut: they pause, and may continue after you connect again. That is safe once you have revoked the machine, because the server checks the certificate again for every request.

Do what you have to do, for example `serafd access accept` and then `serafd identity revoke`. Finish all of it before you connect the container again; the published port then comes back by itself:

```sh
docker network connect bridge serafd
```

In a network of your own, give `connect` the same `--alias` and `--ip` as before, if you set any.

`accept` takes the numbers from `verify`, so it only accepts what you reviewed: if the data changed since, it refuses (exit 1) and you run `verify` again. If you cannot trust the data:

```sh
docker exec -it serafd /serafd access reset
```

`reset` deletes all identities, rules, protected environments, certificates and tokens, keeps the variables and the CA, and starts a new generation; every machine must enroll again. It asks first (`--yes` skips the question; without a terminal and without `--yes` it does nothing). The reset is sent for the generation that `status` showed, so a reset that races with another change is refused: run it again. Copying an older database file back by hand while serafd is stopped passes the check at the next unseal, unless the server had saved a finding earlier (`seraf.db-access-refused`). So revoke again whatever was revoked since it was taken (section 9 shows how to compare generations). `serafd restore` is different on purpose: it clears the set MAC, so the first unseal after a restore fails the check, `verify` says the data was restored from a backup, and you review it and `accept` it before the runner API opens.

### Status

`serafd status` prints the seal state and, when unsealed:

- `access: empty (nothing stored yet)`, `access: verified, generation N, last change <UTC>`, or `access: failed its integrity check ...: run serafd access verify`;
- `ca: sha256:... (expires ...)`, or what is wrong with the CA;
- `runner API: listening`, or `runner API: closed: <reason>`: the store is sealed, there is no CA, the CA is damaged, the access data failed its check, or the address could not be bound (see the next part).

### The runner API

`serafd serve` also runs the runner API: gRPC over mutual TLS, which `seraf` uses to read variables (ADR 0019). Two options of `serve` set it up; in the image they go after the command, for example `serve --server-name ci.example.org`.

| Option | What it does |
|---|---|
| `--listen ADDR` | The address to listen on. Default `0.0.0.0:8443` |
| `--server-name NAME` | A DNS name or IP address that runners use to reach the server. Repeatable. The certificate covers these names plus `localhost`, `127.0.0.1` and `::1`; runners refuse a name that is not in it. The first one appears in the `seraf enroll` line of `token create`. Without any, the daemon logs a warning and only clients on the same host can connect |

- **The port is open only while the store is unsealed**, the access data passed its check and a CA exists. At `seal` it closes and the server key is dropped; at the next unseal there is a new key. A runner cannot tell a sealed server from a stopped one: both refuse the connection. The server key and certificate exist only in memory and are never written to the volume.
- **The certificate** is valid for 30 days and replaced by the daemon when a third of its life is left; running connections are not cut.
- If `status` shows `runner API: closed: cannot listen ...`, another program holds the port: free it or choose another `--listen`, then run any command (for example `status`) so the daemon tries again. The daemon's log has the system's reason.
- Limits: TLS 1.3 only, 5 seconds for the TLS handshake and 30 for a request, requests up to 64 KiB, at most 256 names in one request and 4 MiB in one answer (names and a small overhead per variable count toward it, as well as values). Connections are asked to reconnect after one hour.
- Connections: at most 128 with a verified client certificate. Handshakes in progress have their own pool of 256, at most 128 from one source, so many runners behind one NAT address can still start together. Established connections without a client certificate (to enroll, or to send a job token) have a separate small pool: 16, at most 4 from one source (an IPv4 address or an IPv6 /56); once a job-token issuer is set up, 64, at most 16 from one source. A connection that finds no free place waits up to 5 seconds, then is dropped and leaves a (rate-limited) log line. A connection without a client certificate is closed after 10 seconds, or 30 seconds once it enrolls. Once a job token on it is accepted, it moves to the 128 connections, where job connections may take at most 64. It is then closed when that token expires, counted with the issuer's clock skew, and after one hour at the latest. If there is no free place for it there, it stays in the small pool and is still served. When the server is sealed, connections that are still open are cut after a 5 second grace period. A connection carries at most 4 requests at the same time. `seraf` needs no change; if your own client sends more at once, open more connections.
- Calls in progress: at most 64 from runners with a certificate, and at most 16 of them from one identity. A further call from that identity waits up to 10 seconds and is then refused with "too many requests at once for identity `ID`: run fewer jobs at the same time with this identity, or give each runner its own identity" (the reason `too-many-requests`, exit code 4 in `seraf`). The log says so at most once a minute. At most 4 `Enroll` calls are counted separately.
- During a passphrase change, a rekey, a recovery key rotation or a recovery, new runner connections and sign-ins wait a few seconds. Let the command finish; you don't need to stop any jobs.
- Log lines about failed handshakes and refused certificates are limited to 20 a minute; the next minute's first line says how many were left out. If the log says `N handshakes from this source are already in progress` and many runners share that address, start them a few seconds apart.
- **Enrollment.** `Enroll` is the one call that needs no client certificate. It takes the token from `token create` and a certificate request, and answers with a client certificate (30 days for a runner, 7 days for a personal identity) and the CA certificates the client must trust. The token is used up in the same change that records the certificate, so of two calls with one token exactly one succeeds. The key never leaves the machine: only the public key of the request is used, and any names, CA flag or usages the request asks for are ignored. Only P-384 and P-256 keys are accepted.
- **Refused tokens.** A wrong, expired, used or unknown token gets the client one answer ("enrollment token not accepted (wrong, expired or already used): ask an operator for a new token"), so a guesser learns nothing. The exact reason is in the daemon's log (`enrollment for identity NAME with token ID refused from ADDR: ...`) and in the audit log (`identity.enroll`, outcome `denied`, actor `identity:NAME`, or `anonymous` for a token the server does not know). A line saying "wrong secret" that repeats means someone may be guessing: look at the address in it. A token that was used before is also worth a look: if the machine did not use it, revoke the identity with `serafd identity revoke NAME` and make a new token with `serafd token create NAME`.
- **Limits are options of `serve`.** `--enroll-limit N` (1 to 600, default 10) is the most enrollments a minute the server answers over all machines, and `--enroll-limit-per-source N` (1 to 60, default 3) the most from one source address. Raise the second one if many machines enroll from behind one address. A limit per source above the total is allowed; the total still applies. The daemon logs both at start: "enrollment limits: 10 a minute in total, 3 a minute from one source".
- **Rate limit.** `Enroll` answers at most 10 calls a minute in total by default (a burst of 10, then one more every 6 seconds), whatever the token. Each source (an IPv4 address or an IPv6 /56, counted as for connections) gets at most 3 calls a minute by default, checked first, so one source cannot use up the total of the others; many runners behind one address enroll a few at a time. The call over either limit gets "too many enrollment attempts on this server: wait 18 seconds, then try again" (the server sends the wait; seconds up to 2 minutes, then minutes; a client that gets no wait says "wait a minute"), and the log says, at most once a minute and with the last address, "enrollment rate limit for one source reached (3 per minute), last attempt from ADDR: if these are your machines, raise `--enroll-limit-per-source`; if no enrollments are expected from there, find out who is connecting to the runner API", or the same for the total with `--enroll-limit`.
- **Renewal.** `Renew` needs a certificate and a request for a new key (the same key is refused). The new certificate becomes current and the old one previous: it keeps working until an hour after the new one is first used, so jobs that started just before can finish. If the response was lost, the old certificate may renew again and the unused certificate is revoked. Using a replaced certificate after that is refused and audited (`certificate.reuse`); nothing is revoked automatically, so read the audit log and decide. A personal identity's certificate never ends after the identity does, and a personal identity with less than an hour left cannot renew and must enroll again with a new token. Every renewal is audited as `certificate.renew`. When a retry replaces an unused certificate, that certificate is deleted from the records, so retries do not add rows. **Renew rate limit:** one identity may renew 3 times at once and then 6 times an hour (one every ten minutes); over that it gets "this identity renewed too often: wait 9 minutes, then run `seraf renew` again" (the wait the server sent; "ten minutes" from an older server) and the log names the identity. A client that renews daily never meets it; if the log shows an identity renewing that often, its credentials may be copied, so revoke it with `serafd identity revoke NAME`.
- **Unenroll.** `Unenroll` revokes the caller's identity, all its certificates and its unused token (audited as `identity.unenroll`). To bring the identity back, make a new token with `serafd token create NAME`; its rules are kept.

### Runners

The commands that run on the runner machine (`seraf enroll`, `renew`, `unenroll`, `get`, `ls`, `status`, `run` and `export`), the files `seraf` keeps and the exit codes are described in [runners](runners.md). On the server you create the identity, its rules and the token (sections above), and give the runner the server's name and the CA pin that `token create` prints.

### Audit

Every change to the access data (for example `identity.create`, `token.create`, `environment.protect`, `access.accept`, `access.reset`) is recorded in the `audit_log` table in the same transaction as the change, and the detail ends with `generation N`. Tokens and keys are never recorded; a token is recorded by its id.

## 13. The admin UI

`serafd serve --ui` also serves the admin UI (ADR 0020) on a Unix socket, `/run/serafd-ui/ui.sock` by default. It needs an image or build with the `ui` feature (the release image) and a socket directory that the host creates; [container](container.md#admin-ui-socket) has the host setup. A build without the feature exits 2 and says so.

| Option of `serve` | What it does |
|---|---|
| `--ui` | Serves the UI. Without it nothing listens, even in a build that has the feature |
| `--ui-socket PATH` | The socket. Default `/run/serafd-ui/ui.sock`. Needs `--ui` |
| `--ui-allow-uid UID` | Only serve this peer uid; repeatable. Needs `--ui`. Without it, anyone who can open the socket is served |

- **Open it** from your computer with `seraf ui --host <tunnel account>@<host>`.
- **It listens from the start**, also while the store is sealed or not set up. Then every page says so and names the command: `docker exec -it serafd /serafd unseal`, or `docker exec -it serafd /serafd init`. Nobody can sign in while the store is sealed, because the TOTP keys need the master key.
- **Sealing ends every session**, whether you run `serafd seal`, stop the container or restart it. After an unseal everyone signs in again.
- **Start errors** exit 1 and print what to run on the host: the directory is missing, is not owned by serafd's user, lacks the setgid bit, has group write or has access for others (`chmod 2710 /run/serafd-ui`). If `status` works but tunnel accounts cannot connect, check the socket's group: serafd warns at start when it is its own group.
- **Accounts.** Operators are created and managed with `serafd user`, described below. Nobody can sign in until you have added one.
- **Runners page.** Admins see the identities, their certificate expiry, rules and last use, can make an enrollment token (for an existing identity, or a new one that has no rules until you add them with `serafd rule add`) and can revoke an identity. The token is shown once, in the answer to the form; the page also shows the `seraf enroll` line with the CA pin. Rules are not edited in the UI. Each change is recorded once, by the store, with the actor `user:<name>`: `identity.create`, `token.create` (the token id, never the token) or `identity.revoke`. If the token cannot be made for a new identity, the identity is removed again (only while it has no rules or certificates), which the store records as `identity.delete`; each of these rows ends with `uid=<n> session=<id>`, the tunnel's local user id and the short public session id (the same one the sign-in rows show), so concurrent sessions of one user can be told apart. The UI adds `ui.runner.create.rollback` with an error outcome to say why; if it cannot be removed, `ui.runner.create` is recorded with an error outcome and the identity stays in the list.
- **Variables page.** The list shows Key, Value, Format, State, Scope, Expires, Created and Updated. The Format badge reads `text`, `multiline` or `file` (with the extension, such as `file .jks`), and a lock icon in it marks a secured variable. The Value column shows a plain text value, "first line + N lines" for a plain multiline value, "release.jks · 2.7 KiB" for a file (never its content), and a mask for a secured value. The variable page adds the format, the size (for a secured text value no size is shown) and, for a file, the file name and the runner command, such as `seraf get KEYSTORE --to-file release.jks`.
- **Add and edit form.** Choose the format: **Text** (one line), **Multiline text** (a box with **Load from file…** and a counter "N lines · N bytes") or **File** (**Choose file…**, up to 48 KiB). Every new variable is secured by default (Text, Multiline and File), and the box can be unticked. A new secured value is hidden when the field loses focus; **Show value** opens it again and **Replace value** empties it. The browser never receives an existing secured value: the form shows only its stored size and **Replace value** (**Replace file** for a file). Text and multiline can be switched without a new value; to or from File needs a new value or file. Warnings (a private key without a final newline, a PEM block that does not parse) appear under the box while you type and again after saving, with the same texts as `serafd var set`. After an error, a new value or a chosen file is not sent back to the page: enter it or choose the file again ("Your new value was not saved. Enter it again." and "No file chosen. Choose the file again.").
- **An outdated form.** The form remembers the version it was opened at. If someone changed the variable meanwhile and your save would replace the newer value or its format, the save is refused and nothing changes. For a plain variable: "This variable was changed after you opened this form, and your change was not saved. Check the current value on the variable's page, then make your change again." For a secured one, whose value is never shown, the message ends "To replace the newer value, enter your value again." If the variable was deleted meanwhile: "This variable was deleted after you opened this form, and your change was not saved. To create it again, enter a value."
- **Add and edit a variable (from v0.5.0).** The key and the scope of a variable cannot be changed on Edit. To move a variable, create it in the new scope and delete the old one. A new variable needs a value; when you edit, leave the value empty to keep the current one (secured values are never shown). A new expiry comes with the reminders 30, 7 and 1 days ticked; untick them all for none. A day count (30, 90 or 365 days) is counted from when you save. A custom date must be in the future and at most 10 years ahead, in UTC, checked against the server's clock; if you leave the date as it is when you edit, it is kept, even if it has passed. Each reminder is shown as an "Expiring soon" banner and is sent to the webhook if one is set up in Settings. A disabled or expired variable also hides variables of the same name in broader scopes (see "Scope masking" in section 11): runners get "not found", and only the UI shows the real state.
- **Note, names and damaged values (v0.5.0).** The Add and Edit forms have a **Note** field (up to 500 characters; "Do not enter passwords, tokens or keys here. Every signed-in user can read the note."). Add refuses a name that already exists in the same scope, also if that variable is disabled or expired: "A variable with this name already exists in this scope. Nothing was saved.", with a link to its Edit page; `serafd var set` still replaces the value. A save is refused as outdated also when only the note or the lifetime (Enabled, expiry or reminders) was changed after the form was opened, and Delete deletes nothing if the variable changed after its page was opened ("This variable was changed after you opened this page, and nothing was deleted. Check it, then type the key again to delete it."). A value that is damaged shows as **Damaged** in the list while the rest of the list opens. It can be replaced while one stored version is intact; otherwise delete the variable and add it again. A variable with a damaged version cannot be made secured, and after a replacement the damaged old version stays in the history, so `serafd rekey` refuses until the variable is deleted.
- **Audit.** Changes made in the UI are written to the audit log with the actor `user:<name>`; the rows of a variable change end with `uid=<n> session=<id>` as well. Commands run in the container keep the actor `container` and carry neither.
- **Stopping.** SIGTERM seals the store, ends the sessions, removes both sockets and exits 0.

### Managing operators: `serafd user`

```sh
docker exec serafd /serafd user add alice --role admin       # prints the temporary password
docker exec serafd /serafd user list
docker exec serafd /serafd user set-role alice user
docker exec serafd /serafd user disable alice
docker exec serafd /serafd user enable alice
docker exec serafd /serafd user reset alice                  # a lost password or authenticator
docker exec serafd /serafd user remove alice
```

| Command | What it does |
|---|---|
| `user add NAME --role admin\|user [--expires DURATION]` | Creates the account in the state `pending_setup` and shows its temporary password once. Names are a lowercase letter, then lowercase letters, digits, `.`, `_` or `-`, 32 characters at most |
| `user reset NAME [--expires DURATION]` | Issues a new temporary password and deletes the password, the authenticator and the recovery codes. It covers a lost password and a lost authenticator |
| `user set-role NAME ROLE` | Changes the role to `admin` or `user` |
| `user disable NAME`, `user enable NAME` | Blocks or allows sign-in |
| `user remove NAME` | Deletes the account; alias `rm` |
| `user list` | NAME, ROLE, STATE, DISABLED, LAST SIGN-IN and TEMP EXPIRES (UTC); alias `ls` |

- **Roles.** `admin` changes variables, manages runners and reads the audit log. `user` is read-only: it sees variable names, metadata and plain values, and its own account page. Secured values are never shown to anyone. `--role editor` and `--role viewer` are refused with a message that names `user` and `admin` (ADR 0025).
- **Upgrading from a version with `editor` and `viewer`.** Take a backup first (section 9). The new version merges both roles into `user` in two steps: starting `serve` migrates the database, and the first `unseal` (or `recover` of a sealed store) converts each account, ends its sessions and writes one `user.role.merge` entry per account (actor `container`). The answer of `unseal` names the former editors, who can no longer change variables; promote the ones that must with `serafd user set-role NAME admin`. An account that could not be converted says so and cannot sign in until `serafd user reset NAME`. If no enabled admin is left, the answer warns. Restoring an older backup converts its accounts again at the next unseal.
- **Through the daemon only.** The commands talk to the running `serafd serve` over its control socket and never open the database, because the daemon holds it and keeps the UI's sessions in memory. They do not unseal: a sealed or uninitialized store gives exit 4 and says to unseal (or init) first, then to run the command again. Work with a build that has the `ui` feature; one that has not exits 2 and names the feature. `serve` does not need `--ui` for these commands.
- **The temporary password** is 24 characters in six groups of four. It goes to standard output, alone on its line; everything else, including the advice below, goes to standard error. It is never logged or audited and cannot be shown again: if it is lost or expires, run `user reset`. `--expires` takes `5m` to `24h` (`Ns`, `Nm` or `Nh`) and defaults to 24 hours. Capture it without a terminal log, for example `PASSWORD="$(docker exec serafd /serafd user add alice --role admin)"`, and give it to the person over a separate, secure channel.
- **Handing over.** The person opens the UI with `seraf ui --host <tunnel account>@<host>` and signs in with the name and the temporary password. It works once: the first sign-in sets a new password, an authenticator and ten recovery codes. An account whose setup was abandoned needs `user reset`.
- **Sessions end** with every `reset`, `set-role`, `disable` and `remove`: the user is signed out at their next request.
- **`disable` is not enough for a compromised account.** The disabled flag is not covered by the credential encryption, so someone who can write the volume could clear it. Use `user reset` or `user remove`.
- **Memory.** With the `ui` feature, every `serve` start runs one Argon2 hash (64 MiB, briefly), even without `--ui`. Keep that in mind under a tight memory limit.
- **The last admin.** A `user remove`, `user disable` or `user set-role` that leaves no enabled admin still succeeds, and prints a warning on standard error: recover with `serafd user add NAME --role admin`.
- **Audit.** Each change is written to the audit log in its own transaction with the actor `container` and the action `user.add`, `user.reset`, `user.role`, `user.disable`, `user.enable` or `user.remove`. Only the name and, for `add` and `set-role`, the role are recorded, never a password.
- **Errors.** An unknown name exits 1 and points to `serafd user list`; adding a name that exists exits 1 and points to `serafd user reset NAME`; a hash that is already running exits 1 and says to try again in a few seconds.
