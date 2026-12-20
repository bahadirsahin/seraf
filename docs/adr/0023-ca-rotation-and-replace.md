# 23. CA rotation and `ca replace`

- Status: Accepted (amends [ADR 0018](0018-internal-ca-and-runner-enrollment.md), [ADR 0019](0019-runner-api-and-identities.md) and [ADR 0022](0022-master-key-rotation-backup-and-restore.md))
- Date: 2026-12-17

## Context

ADR 0018 says the CA must be rotated before v1.0.0, and it does not say how. ADR 0022 left a gap: `serafd rekey` does not change the CA key. After a leak of a credential together with a database copy, the CA key is exposed too.

Looking at the code showed that this gap is wider than ADR 0022 says. **Serials are not secret.** The `certificates` table and the audit log are in every copy of the database. A holder of the CA key and a copy can mint a certificate with a recorded serial, identity and `not_after`. The server accepts it (`authenticate`). They can then read live values within that identity's rules, and win the renewal race to take the identity over. Rekey keeps the CA and the records, so it does not stop this. After a leak with a database copy, `serafd ca replace` is **required**.

What the code already gives us:
- `certificate_authorities` has `state IN (1,2,3)` (active, next, retired) and a unique index for one active CA. `certificates.ca_id` is a foreign key. `foreign_keys=ON` and `secure_delete=ON`.
- `api/pki.rs::load` builds one list, `CaSet.trust` (active + next). It is used both as the roots for client certificates and as the bundle in `Enroll` and `Renew`. A retired CA is trusted for nothing.
- The `seraf` CLI is nearly ready for a rollover. `Anchor::OneOf` accepts a renewal bundle only if it keeps at least one CA that is already trusted. `ca.pem` is replaced, not added to. Message C11 already says "if the server's CA was replaced, enroll again".
- The listener loads the CAs once per cycle. Only key-change requests (init, unseal, seal, recover) restart it, so a CA change must restart the cycle too.

Attackers considered:
- **Someone with a leaked CA key (and a database copy).** Replace is the remedy.
- **A network attacker during a rollover, without the CA key.** They must not add, remove or swap a CA.
- **Someone who can write to the database.** They must not add a CA, change a CA state or swap a key.
- **A caller on the control socket.** They must not learn any CA key.
- **An operator mistake.** An early activation or an accidental replace must be hard.

Out of scope, as in ADR 0015 and ADR 0022: the memory of the daemon, and anyone who is already root on the host.

## Decision

Two paths. A **planned rollover** (`ca rotate`, then `ca activate`) is for the normal CA lifetime. An **emergency replace** (`ca replace`) is for a leak. The two paths were decided with the user on 2026-12-17: replace is built first, and its trust is given out of band, not through `Renew`.

### 1. Planned rollover

Commands: `serafd ca rotate` creates the `next` CA. `serafd ca activate` promotes it. The retired CA is deleted automatically.

| Phase | CA rows | Server cert from | Client certs trusted (roots) | Bundle in Enroll/Renew | Pin from `token create` |
|---|---|---|---|---|---|
| 0 normal | A active | A | A | [A] | A |
| 1 after rotate | A active, B next | A | A | [A, B] | A |
| 2 after activate | B active, A retired (cert only) | B | B, A | [B] | B |
| 3 after deletion | B active | B | B | [B] | B |

- **Only the active CA signs.** The store refuses a certificate record whose `ca_id` is not the active CA. A request in flight across activate fails its transaction, and the client's next run renews again.
- **`next` is not trusted for client certificates**, because it has signed nothing. This narrows ADR 0019's "active or next" to "active or retired". The roots are always the CAs that may have signed a certificate that still works.
- **The bundle is active + next. Retired is never in it.** Runners drop the old CA at their first renewal after activation.
- **Activation is an operator command, refused until ready.** Ready means: no certificate that the server would still accept was issued before the rotate commit time + 1 h. The store takes this time itself, not from a value that serafd supplies. Readiness is checked again inside the activate transaction, at commit time. "Accept" uses the existing `evaluate` (`ops.rs`): an active identity; the current certificate, or the previous one in grace or with an unused successor; and `not_after > now`.
  - Every certificate issued after rotate came with [A, B], so every machine that can still connect trusts B. Normal renewals make the store ready about 20 days after rotate. The worst case is one certificate lifetime + 1 h.
  - The 1 h margin covers requests on the old listener cycle (30 s request timeout, 5 s shutdown grace, plus blocking store work that may finish after the cut).
  - There is no `--force`. The plan lists the identities that block and the latest ready date. The operator can revoke a stale identity (it then no longer blocks) and enroll it again later. `seraf renew --force` on the machines makes the store ready sooner.
- **Who activates.** The operator, with `serafd ca activate`. The enrollment pin changes at that moment, so the operator should choose it. A forgotten activation harms nothing. A daily timer that runs `serafd ca activate --yes` gives hands-off operation. Automatic activation as soon as the store is ready was considered and rejected: the pin would change without warning, and a background task would write access data for the first time.
- **Activate, in one transaction:**
  - A becomes retired, and **A's `key_blob` is replaced by an empty blob**. The key is destroyed; a retired CA never signs.
  - B becomes active.
  - Generation + 1, and the audit gets `ca.activate`.
  - After the commit: a WAL checkpoint (TRUNCATE), and a listener cycle restart gives a new server certificate from B.
  - With the key gone, a copy taken after activation holds no retired-CA key, and `secure_delete` overwrites the old bytes.
- **The issuer must match the record.** `authenticate` checks that the presented leaf was issued by the CA named in the record's `ca_id` (it compares the issuer and the authority key identifier with that CA row's certificate). An A-signed certificate that carries a record serial of B is refused. So a retired CA cannot vouch for identities that it never issued.
- **The retired CA leaves the roots early.** It leaves the listener's roots as soon as no record that `evaluate` would still accept names it. That is at most one certificate lifetime after activation.
- **Deleting the retired CA.** The row is deleted at the first access-data change after no certificate record names it. Records are pruned 7 days after expiry, so this is about 37 days after activation. The `ca.delete` audit entry is written in the same transaction.
- **The listener restarts on every CA change.** Any change to the CA rows or the trust set restarts the listener cycle: rotate, activate, replace, a retired CA leaving the roots, retired-CA deletion, and also `access accept` and `access reset`. The cycle compares a CA-set epoch (the ids and states) to know when to restart.
- **Unused enrollment tokens are kept at activation.** Only their pin changed. The plan lists them with "give their holders the new pin".
- **Pin story:**
  - A runner uses the pin only at `seraf enroll`. After that it trusts `ca.pem`.
  - B is accepted because it arrives in a `Renew` answer over TLS 1.3, where the server was verified against the current `ca.pem` and the runner proved its own key.
  - The CLI also requires `OneOf` (a CA that is already trusted is kept), that the new certificate verifies against the bundle, and that every entry parses as a seraf CA (`CaCertificate::from_der`).
  - Without a trusted CA key, a network attacker cannot add or remove a CA. A holder of A's key can. This is why a leak calls for replace, not rotate.
  - The enrollment pin changes at activation. `token create` prints the current pin, and `ca show` prints both pins in phase 1. Scripts that hard-code a pin must be updated at activation.
- **Listener.** Rotate, activate and replace restart the cycle like unseal: the CAs are reloaded, a fresh server key is made, connections are cut after the existing shutdown grace, and clients retry. This reuses `poke(true)`. There is no hot swap.
- **CLI crash case.** A crash between writing `ca.pem` and `credentials.pem` in a phase-2 renewal leaves `ca.pem` = [B] with a certificate signed by A. It still works, because A is in the roots. The comment in `renew.rs` that claims "a CA of the new bundle still verifies" the old certificate must be fixed.
- **Operator note.** Config management that rewrites `ca.pem` breaks phase 2, as hard-coded pins do. Do not manage `ca.pem` by hand or by tool.
- **Timing.** The CA lasts 10 years, and status warns a year ahead. The warning text becomes "run `serafd ca rotate`". Start at least 60 days before expiry, because client certificates are capped at the CA's end date.

### 2. Emergency `serafd ca replace`

One IMMEDIATE transaction, through the access change path:
1. Refused unless the store is unsealed and the access data is verified (never launder tampered rows). At least one CA row must exist, else the message says "run `serafd ca init`". It works when the active CA is damaged, because it never decrypts the old keys.
2. A new CA (P-384, ADR 0018 profile) is generated before any lock is taken. Its `ca_id` is max(all existing ids) + 1.
3. Every CA row is deleted (active, next and retired), with its key. They are distrusted at once, not retired.
4. Every certificate record is deleted (the foreign key requires it). Every certificate becomes invalid.
5. `active` identities become `pending` (they must enroll again). `revoked` and `pending` identities stay as they are. Rules are kept.
6. Every unused enrollment token is deleted. Used token rows are kept.
7. The new CA is inserted as active. Generation + 1, and the set MAC is recomputed. One `ca.replace` audit entry names the old ids and pins, the new id and pin, and the counts. It never holds key material.
8. After the commit: WAL checkpoint TRUNCATE, `ca::refresh`, and a listener cycle. Old runners fail the TLS handshake (C11). In-flight `Enroll` and `Renew` fail their transaction (the CA id is gone).

Next steps for the operator (trust is given out of band):
- **After a leak, run `serafd rekey` first, then `serafd ca replace`.** Then the new CA key never exists under the leaked master key.
- Take a new backup and delete older ones. **A backup from before the replace brings back the leaked CA.**
- Rotate secrets at their source and run `user reset` (ADR 0022).
- For each identity: run `serafd token create NAME`, then give the holder the token and the **new pin** over a trusted channel. `seraf enroll --ca-pin NEW` overwrites the files; no unenroll is needed.
- Until a machine enrolls again, it still trusts the old CA. On machines that cannot enroll again soon, delete the seraf config directory, so jobs fail instead of trusting a server that may be fake.

This closes ADR 0022's gap. After rekey and replace, a leaked copy gives an old master key that opens no later copy, and an old CA key that neither the server nor any re-enrolled runner trusts. The recorded serials are gone, so minted certificates stop working at once.

### 3. Storage and invariants

- **No migration**, no proto change and no API-revision change. The states, the CHECK, the active index and `certificates.ca_id` exist. An empty `key_blob` satisfies `BLOB NOT NULL`.
- The invariants are enforced in the change path, and most are checked when the CAs are loaded. If one is broken, the listener stays closed as "CA damaged", and the message names `ca replace` or a restore:
  - at most one active CA (also the index), at most one next and at most one retired, so at most 3 rows;
  - if any CA row exists, one of them is active;
  - retired if and only if the `key_blob` is empty; active and next hold an ADR 0015 v1 value with context `lp8("ca-key") | ca_id`;
  - new certificate records name the active CA;
  - rotate is refused while a next or a retired CA exists (amended 2026-12-18: a retired CA that no record names is deleted by the rotate);
  - a reused id is caught by the set MAC. `ca replace` still uses max(all ids) + 1. `access reset` followed by `ca init` may restart at 1. This is harmless, because the row MAC covers the key blob.
- Sealing is unchanged. Rekey re-seals the active and next CA and skips empty retired blobs. The rekey plan counts those as "no key".
- Loading the CAs decrypts only the active and next keys. The retired roots come from the certificates alone, so loading works with an empty retired blob.
- `access accept` refuses CA rows that fail their MAC and, while the daemon holds the last verified copy, CA rows that differ from it. After a restart, a CA row with a valid MAC from an older copy under the same master key is not refused automatically: `access verify` lists every CA with its pin for review. A persisted CA-set digest was considered and rejected: a copy under the same key can carry an old digest too, and the set MAC already covers the whole set.
- A `next` CA can only be abandoned with `ca replace`.
- Every CA change is an ordinary access change: row MACs, the set MAC, generation + 1 and the audit entry, all in the same transaction.

### 4. Control protocol v7

The opcode numbers are assigned when this is implemented. Opcode 32 stays reserved.
- `CA_PLAN` (payload: the action, one of rotate, activate, replace). It answers with a `CaPlanRecord`: the CAs (id, state, pin, expiry), readiness and blockers, the tokens affected, the identities that must enroll again, and the generation. It holds no secrets.
- `CA_ROTATE`, `CA_ACTIVATE` and `CA_REPLACE` each carry the CA ids that the plan showed. They are refused with "the CAs changed since the plan" on a mismatch. The check uses ids, not the generation, because renewals bump the generation.
- `CA_SHOW` and the CA part of `STATUS` become a list of up to 3 CAs.

### 5. Operator surface

- `serafd ca rotate [--yes]`: shows the plan, then `[y/N]`.
- `serafd ca activate [--yes]`: shows the plan, then `[y/N]`. `--yes` allows a daily timer.
- `serafd ca replace`: shows the plan, then `Continue? Type yes:`. It needs a terminal and has no `--yes` (as for rekey). It asks for no passphrase: it opens nothing and reveals no key, and a socket caller can only disrupt, which `access reset` already allows. The plan begins: "If a copy of the database leaked with a passphrase or recovery key, cancel and run `serafd rekey` first."
- `status`, `ca show` and the unseal log show one line per CA, from cached state plus the records, never decrypting:
  - `ca: active  ca 1 sha256:… expires 2036-12-16 UTC`
  - `ca: next    ca 2 sha256:… ready to activate (run serafd ca activate)`, or `… ready by DATE at the latest (N identities use older certificates)`
  - `ca: retired ca 1 sha256:… no longer signs; trusted for its certificates until DATE; deleted after DATE`
- `ca init` with CA rows but no active one says: "run `serafd ca replace`". `CaError::Damaged` also names `ca replace`.
- `access verify` lists each CA row with its pin, so a restored backup from before a replace can be recognised.
- The `seraf` pin mismatch text adds: "or the CA was rotated after this pin was given: ask the operator for the current pin (`serafd ca show`)".

Every refusal says what to do next:

| Situation | Message ends with | Exit |
|---|---|---|
| Daemon not running | the existing text | 4 |
| Sealed / not initialized | run `serafd unseal` (or `serafd init`), then the command again | 1 |
| Access data not verified | run `serafd access verify`, then `access accept` or `access reset`, then the command again | 1 |
| No CA | run `serafd ca init` | 1 |
| rotate: rollover in progress | run `serafd ca activate` when `serafd status` says ready | 1 |
| rotate: retired CA still present | run `serafd ca rotate` again after DATE | 1 |
| rotate or activate: active CA damaged | run `serafd ca replace`, or restore a backup | 1 |
| activate: no next CA | start one with `serafd ca rotate` | 1 |
| activate: not ready | wait until DATE, or revoke the listed identities with `serafd identity revoke NAME` and enroll them again after activation | 1 |
| CAs changed since the plan | run the command again | 1 |
| Declined, or no terminal | nothing was changed: run it again in `docker exec -it` and confirm | 1 |
| Connection lost after sending | run `serafd ca show`. rotate: it finished if a next CA with the planned id is listed. activate: it finished if the next CA is now active. replace: it finished if there is a single active CA with an id above the old ones | 1 |
| Success | rotate: runners pick it up at their next renewal; activate is possible from DATE. activate: the new enrollment pin is P; update provisioning. replace: the steps in section 2 and the identities to enroll again | 0 |

### Audit

New actions: `ca.rotate`, `ca.activate`, `ca.delete` and `ca.replace`. Their details are fixed texts with ids, pins, counts and the generation. No UI actions in M5; later the UI may show the CA states read-only.

### Threats

| Attacker | Prevented | Not prevented |
|---|---|---|
| Holder of a leaked CA key (copy + credential) | After rekey and replace: the server trusting old-CA certificates; minted certificates with recorded serials (the records are deleted); re-enrolled runners trusting the old CA; reading the new CA key from the leaked copy | Before replace: reading live values as any identity in the copy, and taking identities over by renewing first. After it: posing as the server to machines that have not enrolled again (forged values, seeing the names they ask for); use against a backup restored from before the replace. `rotate` is no defence: with A's key they can intercept a `Renew` and add their own CA to a bundle |
| Network attacker during a rollover (no CA key) | Adding, removing or swapping CAs in a bundle (TLS 1.3, server verified against `ca.pem`, `OneOf` and the chain check); replay; MITM at enrollment (the pin) | Blocking renewals, which delays readiness until expiry (denial of service only). A malicious enrolled runner can delay readiness by up to one certificate lifetime (denial of service; remedy: revoke it) |
| Database write access (stopped or running) | Adding a CA, changing a CA state (reviving a retired or replaced CA, promoting their own), swapping key blobs, inserting an empty-key retired row: row MACs, the set MAC, and the key blob bound to `ca_id`; `access accept` refuses CA rows that fail their MAC and, while the daemon holds the last verified copy, CA rows that differ from it; after a restart a valid-MAC CA row from an older copy under the same key is not refused automatically, and `access verify` lists every CA with its pin for review. A rollback of the CA table only: the set MAC fails and a review is forced | A full rollback to a copy from before the replace, or to a phase-1 copy after activation, which brings back A's destroyed key (same as the existing rollback limit). It is loud: re-enrolled runners fail C11, and `access verify` and `status` show the old pin and a lower generation. Deleting every CA (the API closes) |
| Control-socket caller | Learning any CA key (none is ever sent) | Disrupting with replace or activate (already possible with `access reset`) |
| Operator mistake | Early activation (readiness check); accidental replace (plan, typed yes, ids checked); destroying the active key outside replace | |

### Tests

- **Store:** refusals for each invariant (a second next, rotate with a retired CA present, activate without a next, a record naming a non-active CA); rotate writes the row with its key context, generation + 1 and audit, and verifies after a reopen; the readiness boundary (`+1 h − 1` blocks, `+1 h` does not), including a previous certificate in grace, a previous certificate with an unused successor, and revoked, replaced and expired certificates; activate is atomic under a fault at each step, the retired blob is empty, and the old key bytes are absent from the database and the WAL after the checkpoint; the retired CA is deleted only after its last record is pruned, with `ca.delete`; replace changes rows, records, identity states and tokens as above, with id > old ids, generation + 1 and one audit entry without secrets, and is refused unless verified or on an id mismatch, with the old key ciphertext absent from the database and the WAL; rekey re-seals next and skips retired; `access reset` keeps the CAs that pass their check; tamper cases (retired to active edit, a CA row spliced from a copy from before a replace, CA 2's blob moved into CA 3, an inserted empty-key retired row).
- **serafd:** the `CaSet` split (bundle = active + next, roots = active + retired, server certificate from active); the cycle restarts on rotate, activate and replace; handshakes (phase 1 refuses a certificate from next, phase 2 accepts a retired-CA certificate with its record, after replace an old-CA certificate is refused at TLS); in-flight `Enroll` and `Renew` across activate and across replace; `token create` prints the new pin after activation; status and `ca show` with 1, 2 and 3 CAs without decrypting; v7 round trips and limits, and a v6 client refused; the message catalogue (a next step in every text, no PEM or PKCS#8 marker).
- **More tests:** a renewal or enrollment on the old cycle after rotate commits, with bundle [A], blocks readiness; the issuer and record binding; the retired CA leaves the roots; `access accept` refuses CA-row changes; `pki::load` and `ca::refresh` work with an empty retired blob; after rekey then replace, the old credentials open no CA key in a later copy; a restored backup from before a replace shows the old pin in `access verify` and `status`, and re-enrolled runners get C11; a stale identity blocks activation until it is revoked.
- **Process tests with a controlled clock:** the full rollover (enroll, rotate, renew [A, B], activate refused then allowed, still working, renew [B], retired deleted; a runner that never renews blocks until it expires, then gets C11); replace (an old runner gets C11, the old pin fails before the token is spent, the new pin works).
- **seraf CLI:** the bundle sequence [A], [A, B], [B] is accepted; a bundle with no trusted CA is refused; a crash between `ca.pem` and `credentials.pem` in phase 2 still works; the pin-mismatch and C11 texts.

## Alternatives considered

- **Cross-signing.** It needs intermediate CAs. The pathLen 0 limit and the fixed profile of ADR 0018 rule it out.
- **Re-issuing the CA certificate with the same key.** It keeps the pin but rotates nothing. Maybe later, for expiry only.
- **Delivering the trust for a replace through `Renew`.** Ruled out: a leaked CA key lets an attacker intercept `Renew`, so the trust must come out of band.
- **Binding each certificate record to the key** (store the SHA-256 of the SPKI and compare it in `authenticate`). It would shrink the harm of a leaked CA key to server impersonation. It is deferred because it needs a migration. It is recorded as a follow-up, recommended before v1.0.0. Replace stays required either way.
- **Automatic activation.** See "Who activates" in section 1.
- **`activate --force`.** Not now. It would let an operator cut off machines by mistake. Revoking the listed identities is the explicit way.
- **Hot swap of the CAs in the listener.** A cycle restart reuses `poke(true)` and needs no new code path.
- **Retire the old CAs on replace instead of deleting them.** They must be distrusted at once.

## Consequences

- ADR 0022's CA key gap is closed: after any leak with a database copy, run `serafd rekey`, then `serafd ca replace`. Rekey alone is not enough.
- A rollover takes up to about 30 days to activation, plus about 37 days until the retired row is deleted. Enrolled machines need no action. The retired CA leaves the roots as soon as no accepted record names it, and its row is deleted after the records are pruned.
- A replace is immediate, but every machine must enroll again with a new token and the new pin.
- Backups from before a replace bring back the leaked CA. Delete them.
- The enrollment pin changes at activation and at replace. Scripts that hard-code a pin must be updated.
- A retired CA's key is destroyed at activation, so a later copy never holds it.
- No migration, no proto change and no API-revision change. The control protocol goes to v7.
- Follow-ups, in this PR order (replace first, so it can land alone if M5 runs short):
  0. `docs/adr-0023-ca-rotation`: this ADR.
  1. `feat/store-ca-replace` (seraf-store).
  2. `feat/serafd-ca-replace` (serafd): the `CaSet` split, the cycle on CA changes, v7 `CA_PLAN` and `CA_REPLACE`, the command, multi-CA status and show, the messages and a process test.
  3. `feat/store-ca-rollover` (seraf-store): rotate, activate, readiness, key destruction and retired pruning.
  4. `feat/serafd-ca-rollover` (serafd): `CA_ROTATE` and `CA_ACTIVATE`, in the same v7 if no release falls between PRs 2 and 4, else v8.
  5. `feat/cli-ca-rollover` (seraf): texts, the `renew.rs` comment and client tests.
  6. `docs/ca-rotation-runbooks`: runbooks, the ADR 0018 and 0019 amendments, and the CHANGELOG.
- Follow-up, recommended before v1.0.0: bind each certificate record to the key (see Alternatives considered). It needs a migration.
- What would change this: fleets with machines offline longer than a certificate lifetime that must not enroll again would need `activate --force` listing who breaks. A need for faster rollovers would need an optional "renew early" hint (an additive proto field).

## Amendments

These land with the implementation PRs (the last one for 0018 and 0019).
- **ADR 0018:** rotation is decided in this ADR. "Retired" means the CA no longer signs, its key is destroyed, it is trusted for the certificates it issued, and it is deleted after their records. Correct the stolen-key line: a copy reveals the serials, so a CA-key holder can pose as recorded identities until `ca replace`.
- **ADR 0019:** the server trusts client certificates from active + retired CAs (not next). The bundle is active + next. `pending` also covers identities that must enroll again after a replace. Control protocol v7 adds the CA commands and the four audit actions.
- **ADR 0022:** the CA key gap is closed by `serafd ca replace`, run right after `serafd rekey` after any leak with a database copy. Rekey alone leaves runner certificates minted with the leaked CA key working. Backups from before a replace bring back the old CA: delete them. The next steps of the rekey outcome name `ca replace`. This ADR adds only a pointer to ADR 0022 now.

### 2026-12-18

- **Rotate and a retired CA.** Rotate is refused while a next CA exists, or while a retired CA that a certificate record still names exists. A retired CA that no record names any more is deleted by the rotate itself, in the same transaction (`ca.delete`, then `ca.rotate`, with the same generation), so a rotate is never blocked waiting for an unrelated access change. The rotate plan says which CA it deletes.
- **Only a rotate makes a next CA.** The store takes the next CA's creation time, the start of the readiness count, itself; no other call can create a next CA.
- **Control protocol v8, not v7.** Section 4 is titled "Control protocol v7". The v7 that shipped in v0.2.0 has `CA_PLAN` (36) and `CA_REPLACE` (37). Rotate and activate came in a later release, so they are in protocol v8: `CA_ROTATE` is opcode 38 and `CA_ACTIVATE` is opcode 39 (`VERSION` is 8 in `crates/serafd/src/control/protocol.rs`). The Consequences line "The control protocol goes to v7" therefore means v7 for replace and v8 for the whole feature. Follow-up 4 took the "else v8" branch. A v7 client is refused by a v8 daemon.

### 2026-12-20

- **A saved refusal and the rejected CA digest ([ADR 0029](0029-remember-a-refused-older-copy.md)).** The sentence that rejected a persisted CA-set digest (a copy under the same key can carry an old digest too) does not apply to the refusal file of ADR 0029. That file is written only when the running server detects a change, not with every change, so an old copy cannot carry it. It holds the row MACs of the CAs verified last. After a restart with the file present, `access accept` refuses CA rows that differ from it, and `access reset` deletes CAs whose row MAC is not in it (all CAs if the file is unusable). Without a file, the text above is unchanged.
