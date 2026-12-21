# 29. Remember a refused older copy across seal and restart

- Status: Accepted (amends [ADR 0019](0019-runner-api-and-identities.md) and [ADR 0023](0023-ca-rotation-and-replace.md))
- Date: 2026-12-20

## Context

Someone who can write to the data volume can put back a complete older copy of the access data. It verifies on its own, so the rows and the set MAC match. It can bring back a revoked identity or a removed rule.

A running server can notice this: the data is not what it verified last. It then refuses the data, closes the runner API, and `serafd access verify` says so (ADR 0019). But this finding lived only in memory. After a seal, a restart, a crash or a reboot, the older copy verified again and the server used it. An operator who "just restarted" cleared the finding by reflex.

Decisions taken with the design (2026-12-20):
1. The right data is back: `access accept` is still required.
2. `access reset` with an unusable file also deletes the CAs.
3. `access accept` is allowed with an unusable file.
4. A new audit action `access.refused`.
5. The job-token removal command writes the same file. This comes later, with that command, not in this ADR.
6. A high-water mark on every change is rejected for now.

Existing constraints:
- The database is the thing that can be swapped. A marker inside it can be swapped away too.
- Nothing on the volume can prove freshness (ADR 0015, ADR 0019).
- There is no new migration, command, dependency or exit code in this change.

## Decision

When the running server finds that the database is not what it verified last, it writes a small file beside the database: `seraf.db-access-refused`.

- **The presence of the file means "refused".** Its content, authenticated with the access key, adds facts: the generation verified last, the set MAC, and the row MAC of each CA.
- At unseal, a present file puts the access data in the failed state, even if the database verifies.
- Only `access accept`, `access reset`, `restore` and `init` remove the file.
- **The server compares its access data with the file, not with its cache** (see "Reading the file"). Without that it would rarely notice an older copy at all.
- **Why presence decides.** Every partial failure then falls on the safe side. An empty, cut-off, foreign or damaged file still refuses.

### The file

Path: the database file plus `-access-refused`. Mode 0600, at most 4 KiB. It holds no key, no token verifier and no name.

```
seraf-access-refused 1
master-key 2
noticed-at 1766188800
verified-generation 15
verified-set-mac <64 hex>
verified-ca 1 <64 hex row MAC>      (one line per CA)
mac <64 hex>
```

Rules:
- `mac` uses the existing access key, with the new label `seraf/access-refusal`, over all bytes before the `mac` line.
- Reading: the file is opened without following symlinks and without blocking, and must be a regular file. Then the size cap, the master key number, the MAC and a strict parse are checked.
- Only "not found" means absent. Any other result is **unusable**, and unusable still refuses.
- A future version 2 file read by an older build is unusable, so it fails closed.

## Reading the file

The database is open in exclusive mode, so SQLite never checks whether its file changed. It rereads only pages that left its cache (2 MB), and the access data tends to stay there. In tests, an older file written over the open one went unnoticed on every try, also with a 15 MB database that was read completely. `access verify` and `backup` then confirmed the cache, not the file.

Before each comparison the server now folds the write-ahead log into the database, drops SQLite's cache and reads the access data from the file. It also checks that a restart would read the same files:

- `seraf.db` and `seraf.db-wal` are still the files it opened (device and inode, without following links). If one was replaced, moved, deleted or turned into a link, the data is refused, because what the server writes no longer reaches that path.
- There is no `seraf.db-journal`. The server never makes one while it runs, but the next start would play it back into the database. One that is left over from before the start is removed at the start, after SQLite has played back what counts.
- A log or file that was cut off counts as damage, not as a passing I/O error.

**A database path that is a symbolic link is not opened.** The saved refusal lies beside the real file, so a link could hide it, and it could be pointed at an older copy later. This is new: until now a link worked. A link in a folder of the path still works: the server follows it again at each check, and saves the refusal where a restart looks for it.

| When | What is checked |
|---|---|
| `access verify`, `status`, `backup`, `rekey` | Contents and file identity. The health check of the container image asks for the status every 30 seconds, so there this happens by itself |
| Seal, and a clean shutdown (`docker stop`) | Contents and file identity: the last moment before a restart may read the file |
| A change to the access data | File identity. Contents: generation and set MAC, as before, from the cache |
| Other changes by an operator (passphrase, recovery key, accounts, webhook, variables, notes) | File identity: a change that a restart would lose is refused. Disabling, removing or resetting an account still ends its sessions |
| A runner's read, `unseal` | Nothing new |

- **The server never opens the database path a second time.** Closing such a handle would drop the process's lock on the file. It only asks for the file's identity.
- **A mix of old and new pages** (the server wrote cached pages into a swapped file) fails the set MAC or cannot be read. Both refuse. An error that says nothing about the data, such as a failing disk, is reported and does not refuse.
- **A replaced file blocks `accept` and `reset`.** They would write into the old file and delete the finding that guards the new one. The next step is a backup into a new volume. `backup` still works, because the open file may be the last one with the right data; its access data is compared with the data verified last. The write-ahead log is folded in at once and again as the last step of a seal: a log that is left would be played into the other file at the next start and damage it. If the server is killed in between, that can still happen, so the text says not to restart on that volume.
- **Cost** of one comparison, measured on a laptop: 0.3 ms with 20 identities and 3 ms with 2,000, also with a 410 MB database. The next change took 0.05 ms longer.

## Behaviour

### Saving

All detection runs under the connection lock, so it is serialized.

1. The server sets the failed state first, then saves the file, then logs, then writes one best-effort audit row.
2. The save opens the file without truncating, requires a regular file with one link, then empties it, writes, and syncs the file and the directory. It never unlinks. On a full disk the empty file usually still gets created, and that is enough to refuse.
3. If a step fails, the failed state keeps the bytes and the error. The save is retried at `access verify` and at `seal`, and also if the file was deleted or changed. An unusable file that was deleted while the server runs is made again with what it held. A runner call never triggers a retry.
4. The detection in `rekey` moves out of the transaction into the error path of the command, as it already is for backup. Inside the transaction it would be rolled back.

No denial of service comes from this. A runner call can trip over a mismatch but cannot cause one. The save happens once per change from Ready to Failed, and only an operator leads back to Ready.

A failure found at unseal is not saved. A broken database fails again by itself, and a read error that passes later must not become sticky.

### Unseal

The server reads the file after loading the access data. If it is present, the state is Failed with "refused", and no "access data verified" log line is written. The unseal answer says that the runner API stays closed and what to run. The exit code stays 0.

### Verify

`access verify` retries a failed save and adds the saved facts to the report: when the finding was made and which generation was verified last. If the file is unusable, it says why. After a restart the list of differences is gone. Only whether the whole set and each CA match can be told.

### Accept

- Without a snapshot (after a restart), `accept` compares the CA row MACs with the file and refuses CA rows that changed.
- The new generation is above the one in the file too, so a generation is never repeated.
- Order: commit first, then delete the file, then the state becomes Ready. If the delete fails, the command prints a warning, and `access verify`, `access reset` and `seal` try again while the accepted data is in use.
- With an unusable file, `accept` still works, but it cannot check the CAs and cannot rule out that a generation is used twice, and the audit entry says that the finding could not be used.
- If the data has a higher generation than the file, the server stopped while `accept` or `reset` was finishing. The text says to run `accept`.

### Reset

`access reset` needed a fix, because it assumed the old data was only in doubt while the server held a snapshot. With no snapshot and a matching set MAC it kept every lifecycle row. After a restart with an older copy, that would turn disabled variables on again. While a file is present, the rule is now:
- Lifecycle rows are kept only if the data is exactly the verified generation and set MAC. Otherwise all lifecycle rows are disabled, as after a failed set MAC.
- CAs whose row MAC is not in the file are deleted. If the file is unusable, all CAs are deleted, and the operator runs `serafd ca init`.
- Data that failed its check at unseal and verifies later was changed in between, so it does not prove its lifecycle rows either, with or without a file.
- A lifecycle row that the older copy does not have cannot be noticed without verified data. `reset` then says so and asks the operator to check every variable before the machines enroll again.
- Without a usable file and without verified data, a CA whose row passes its check is kept after a failed unseal, because a reset after a normal restore must keep it. It can still be from an older copy, so `reset` asks the operator to check the pin.
- Same order as `accept`: commit, then delete the file.

### Init and restore

- `init` deletes a leftover file before its transaction, and logs a warning.
- `restore` deletes a leftover file before the rename. The target is empty, and restore forces its own review anyway.
- A restore into a new volume has no file and the normal review.

### Rekey

The file records the master key number. After a `rekey`, an older database belongs to another master key. The file then says so with its own text: do not accept it, restore a backup made after the rekey. `rekey` while failed is refused, as before.

### Job tokens (ADR 0027)

Proof of rows must follow the same rule. With a file present, a stored set proves rows only if it equals the verified generation and set MAC. Otherwise the result is "unproven", and restore evidence never counts. This ADR lands first; the job-token branch is rebased onto it. The job-token removal command writes this file later, with that command.

### Messages

The texts (unseal answer, `verify`, next steps, log lines, audit entries) are fixed in the design that the user approved, and the code holds them. In short:
- Each next step names what to run and what it costs: `access reset` (every machine enrolls again), or `access accept` only if the differences can be explained, with the runners blocked first and a revoke afterwards.
- If the finding could not be saved, the text says not to seal or restart.
- An unusable file says why (damaged, other master key, unreadable).
- The log names only the generation verified last, because the runbook takes the highest logged generation with `grep`.
- New audit action `access.refused`, actor `system`, outcome `error`.

## Scenarios

| Scenario | Outcome |
|---|---|
| Seal and unseal, restart, or reboot after detection | Still refused |
| `unseal --recovery`, passphrase change, recovery rotate | Same master key: still refused, facts readable |
| `rekey` while failed | Refused, as before |
| Older database from before a rekey | Refused; the file belongs to another master key; own text |
| Crash between detection and creating the file | Detection lost (milliseconds) |
| Crash or full disk while writing | Refused, facts missing |
| File cannot be created | Refused in memory; texts say not to restart; retried |
| Several requests detect at once | One file, one audit row |
| Crash after accept's commit, before the delete | Refused once more; accept again |
| Crash after reset's commit, before the delete | Refused once more; accept, or reset again if CAs were dropped |
| The right data is back | Still refused; one `accept` ends it |
| `backup` while failed, unsealed | Refused, as before |
| `backup` while failed, sealed | "As stored"; its restore forces a review |
| `restore` into a new volume | No file, normal review |
| `restore` where the operator deleted the database | File removed, normal review |
| `init` on such a volume | File removed |
| Upgrade from a version without this file | No file, no change. A finding held only in memory is lost at the upgrade restart |
| Downgrade to a version without this file | That version ignores the file. Upgrading again on that volume refuses once; then `accept` |
| Volume snapshot from before the detection | No file; accepted as before; compare generations |
| Volume snapshot from after it | Still refused |
| Only `seraf.db` rolled back by hand | Refused; `accept` if the CAs are equal, else restore a backup or `reset` |

## What the file cannot prevent

The file keeps a finding. It does not make findings more likely, and it is no proof of freshness.

It does **not** help when:
- **The file is deleted while the server is stopped, or after it stopped.** Nobody is there to write it back. The server then starts with no finding. (If the file is deleted or changed while the server runs, `access verify` and `seal` write it back, also on `docker stop`. If the server is killed before that, for example by a power loss, nothing writes it back.)
- **The whole volume is replaced.** The volume put in its place has no file.
- **The data is swapped while the server is stopped, or before the server notices.** There is nothing to compare with, and nothing was saved.

Also:
- **Detection happens only at the moments listed in "Reading the file".** Between them a swap is not noticed. If the server is killed (SIGKILL, out of memory, power loss) after a swap and before the next comparison, the next start uses the older copy.
- **Only the access data is compared.** An older copy of the variables with the same access data is not noticed.
- **Someone who can swap the file can also swap it after the last comparison**, when the server has stopped.
- **Proof needs something outside the volume.** Anyone who can write to the volume can write to the file. A TPM or KMS counter, or a remote log, would be such an anchor. That is out of scope. The cheap substitute is to send the container log off the host and compare generations (see `docs/operations.md`, section 9).
- A raw copy of only `seraf.db` to another volume loses the finding.
- After a restart the differences cannot be listed, only whether the whole set and each CA match.
- A failure found at unseal is not saved. If an attacker then swaps in a complete older copy, the next restart accepts it.
- With an unusable file, `accept` cannot check the CAs.
- In a rare case (the refusal could not be built and the CAs differ as well) `access verify` can still name `access accept`, which then refuses; nothing is accepted.
- The master key number in the file is read before its MAC can be checked, so a planted file can claim another key. The text therefore says what the file claims and what to do if it is wrong.
- An older genuine file can be put back together with its older data. The text asks to compare the generation with the log.
- The job-token removal can still be undone by a restart until its command writes this file.

## Alternatives

- **A marker in the database** (for example a special set MAC, with no migration). Rejected:
  - The database is the thing that was swapped, so copying the old file in again erases the marker.
  - The write would go through SQLite's cache into a file that may be a mix of old and new pages.
  - In the `rekey` path it would be rolled back.
  - Its one advantage is that it travels with a raw copy of `seraf.db`.
- **A high-water mark on every change.** Rejected for now. It adds a file write to every renewal and raises an alarm on hand-copied databases. An attacker copies both files together.
- **The audit log as evidence.** Rejected. It has no hash chain and no MACs, so it is not proof.

What would change this: evidence that real swaps replace only `seraf.db` while the server is stopped (then the high-water mark), or that operators move raw `seraf.db` files between hosts (then the database marker).

ADR 0023 rejected a stored CA digest, because an old copy carries its old digest too. That does not apply to a file that is written only at detection, so it is not a digest kept with the data. See the amendment in ADR 0023.

## Consequences

- A seal or a restart no longer clears a refusal. One command ends it: `access accept` or `access reset`.
- One more file must stay with the database. Back up and move the volume, not only `seraf.db`.
- `access reset` after a restart now disables older lifecycle rows and deletes CAs that are not in the file. This closes a gap where it re-enabled disabled variables.
- No migration, no new command, no new dependency, no new exit code.
- Operators must not delete the file. `docs/operations.md` says so (sections 9 and 12).

## Tests

- A big database whose file is overwritten, half overwritten, replaced, deleted or filled with garbage while the server runs, and a replaced write-ahead log: each is refused, saved, and still refused after a restart.
- Older copy, then reopen and unseal: refused. Repeated for detection through a change, `verify`, `backup` and `rekey`.
- Each scenario row that involves a file, and crash points before create, after create, after write, after the commit of `accept`, and after the commit of `reset`.
- The file replaced by an empty file, each single byte flipped, more than 4 KiB, a symlink, a dangling symlink, a FIFO (must not hang) and a directory: all refused, no panic.
- No file for a failure at unseal, a normal restore, or a healthy change.
- Many parallel calls after a swap: one file, one audit row.
- The file holds no key, token verifier or name. The format and MAC are pinned with a fixed vector, and the parser joins the `store_blob` fuzz target.

## Amended 2026-12-20, with the job-token tables (ADR 0027)

### Why

With job-token rows (issuers, repository mappings, trust policies), the stored data proves them only if it is the data in the saved refusal (see "Job tokens"). `access accept` writes the new data and then deletes the file. If the server stops in between, the stored data is the accepted data, but the file still names the generation verified before. After the restart nothing proves the rows, and a second `accept` is refused. The same happens if the server stops after the file is written and before the commit while an older copy is stored.

### Format version 2

The file gets a second version, `seraf-access-refused 2`. It has the same lines as version 1 and, after the `verified-ca` lines and before `mac`, one or two entries. Each entry is two lines:

```
accepting-generation 16
accepting-set-mac <64 hex>
```

- The entries are strictly ascending by generation. Version 1 with an entry, and version 2 without one, are damaged. A file has one text for its set of facts. The MAC covers all bytes before the `mac` line, as before.
- A finding without entries is still written as version 1, byte for byte as before. An older build reads version 2 as unusable and keeps refusing.
- The entries say only which stored data proves the job-token rows. Nothing else reads them: not the check "is this the verified data", not the comparison of the CAs, not the rule of `reset` that keeps lifecycle rows.

### Order of the steps in `accept`

With job-token rows in the data and a usable finding (saved, or unsaved with the verified copy in memory):

1. All checks are done, and the new generation and set MAC are computed inside the transaction.
2. The file is replaced, never truncated: the new bytes go to a new file beside it, `seraf.db-access-refused.new` (a leftover of that name is removed first, a symbolic link there is removed itself and not followed, and a directory there makes `accept` fail with an error that names the path). The new file is created exclusively, without following links, with mode 0600. It is written and synced, renamed over the refusal file, and then the directory is synced. If a step before the rename fails, the new file is removed, the old file is as it was, and `accept` fails with the store error. If the directory sync fails after the rename, `accept` fails too, and the note holds the bytes that are at the path. If there is no refusal file yet (an unsaved finding), the same steps create it. The `.new` file is never read and never counts as a refusal. It is removed wherever the refusal file is removed (`accept`, `reset`, `init`, `restore`). Detection still writes in place, because there the presence of the file must come first.
3. The saved bytes become the note in memory, so that the write-back at `verify` or seal does not lose the entries if the commit fails or its result is not known.
4. The transaction commits.
5. The file is deleted, as before.

Without job-token rows, or with a file that cannot be used, `accept` writes nothing new.

### The two entries

1. The data stored now, unless it is the data of the finding itself, and only if its stored set MAC matches its stored rows. An entry makes the rows of that data count as current. A generation and set MAC that do not match the stored rows prove nothing about them: the integrity row may have been written back alone from an older copy, and naming it would let those rows count after a restart. `accept` has just checked this from the database alone.
2. The data about to be accepted.

Older entries are dropped. At every crash point, also in a second or third `accept`, the stored data is therefore the finding or an entry, and the next `accept` can prove the rows. The exception is an `accept` that stops before its commit while the stored set does not match the stored rows, for example after a removal of job-token rows, or when a row of another table failed its check. Then entry 1 is not written, and after a restart the job-token rows are in doubt: they are removed, or `access reset` is run.

### Proof

The stored set proves the job-token rows if it verifies and its generation and set MAC are those of the finding or of one entry. A file without the entry that matches (for example an older file that was put back) proves nothing: the rows stay in doubt. Restore evidence still never counts while a file is present.

Data that failed its check at unseal, with no file, proves no rows once the whole set verifies: it was changed after the check failed. If a row still fails its own check, the stored set proves the others, as before.

### What the entries do not change

An older genuine file put back together with the data it names makes the rows count as current. That is the known limit: nothing on the volume can prove freshness, and the entries do not change it.

Two more cases leave rows in doubt, or limited as before. If the file could not be deleted after `accept`, and the data is changed afterwards and the server restarted, the stored data is no longer the one the file names, so the rows are in doubt. For data that failed its check at unseal where one job-token row still fails its own check, the stored set still proves the other rows: this is the same limit as a swap of the data while the server is stopped.

### Scenario table

| Scenario | Outcome |
|---|---|
| Crash after accept's commit, before the delete (with job-token rows) | Refused once more; the file names the accepted data, so a second `accept` works and keeps the rows. Without job-token rows: as before |
| Crash after the file with the entries is written, before the commit | Refused; the stored data is named by the file; a second `accept` works. Not if the stored set does not match the stored rows, for example after a removal: the job-token rows are then in doubt (remove them or `reset`) |
| `accept` cannot write the new file, or a crash or full disk interrupts it | The old file is whole and as it was, or the new one is; `accept` fails, nothing is accepted; a second `accept` works |

### Advice

With a refusal present and no row failing its check, `access verify` puts one sentence in front of the refusal's own text when job-token rows are not proven current: they must be removed before `accept` takes the data. If a row fails its check, `verify` says only that the rows must be removed and `verify` run again; the refusal's text follows then. After job-token rows were removed from refused data the set cannot match; `verify` then says so, names the generation verified last and gives the same two ways on (`reset`, or `accept` only if the operator knows why the data is older). The texts for a file that cannot be used also appear then.

### Consequence

With a file that cannot be used, nothing can prove the job-token rows, so `access accept` works only after they are removed. `access reset` does not need the file; it refuses, and changes nothing, only for the reasons that hold for every reset: a damaged database file, or more lifecycle rows to keep than its limit (ADR 0024). Without job-token rows, `accept` and `reset` stay possible as before.
### 2026-12-20: reset and accept with rows that cannot be read

`access reset` deletes every row of every access table, whatever it holds, and writes back only the CA rows and lifecycle rows that the rules above keep, with new row checks and a generation above every generation known (the database's when it can be read and is below 2^53, the one in memory, the one verified last and the one in the file). If the old generation cannot be read and nothing else gives one, counting starts again at 1 and the answer says so. Foreign-key checks are off for the delete and on again afterwards, also when it fails. A CA row is kept only if its check passes and: it equals the verified copy, or it is in the saved refusal; with a saved refusal that cannot be used none is kept. A CA row that cannot be read counts as failed. `access accept` refuses data above the row limit and data with rows that cannot be read (also the row with the generation), and says to reset or restore.
