# 24. Variable expiry, enable/disable and expiry notifications

- Status: Accepted (amends [ADR 0015](0015-encrypted-store-key-hierarchy-and-database-layout.md), [ADR 0016](0016-recovery-key-for-the-encrypted-store.md), [ADR 0019](0019-runner-api-and-identities.md), [ADR 0020](0020-admin-ui-and-operator-authentication.md), [ADR 0022](0022-master-key-rotation-backup-and-restore.md) and [ADR 0025](0025-merge-editor-and-viewer-into-one-user-role.md))
- Date: 2026-12-18

## Context

A credential should not be served forever. An admin needs to:
- stop serving a variable for a while without deleting its value;
- give a variable an end date;
- hear in time that the end date is near.

Decided by the user:
- **Expiry per variable:** none, 30, 90 or 365 days, or a custom future date and time.
- **Enable/disable:** one switch per variable.
- **Runner fetches:** a disabled or expired variable is indistinguishable from "not found": same status, message and timing class. The audit log records the real reason.
- **Notifications:** reminders a chosen number of days before the expiry. They appear as an admin UI banner and filter, in a CLI listing of expiring variables, and as a signed JSON webhook to one configured URL. No SMTP.
- **Roles:** only Admin and User (ADR 0025). Only Admin changes variables, expiry, enabled and the webhook.
- **Scopes:** a disabled or expired definition hides the name at its own scope and at every broader one. The answer is "not found", with no fallback.
- **Webhook events:** reminders (`variable.expiring`) and one `variable.expired` event when the expiry passes.
- **Reminder days:** only the presets 30, 14, 7, 3 and 1.
- **Command names:** `seraf ls --expiring` on the runner side and `serafd var ls --expiring` on the admin side. There is no `seraf var list`.
- **Not in this release:** see "Later (not in 0.3.0)".

Existing constraints:
- Variables are encrypted with a context that binds scope, ids, names, `secured` and version (ADR 0015). Their rows carry no MAC.
- The rows that decide who reads what are MAC-protected access data with a set MAC and a generation, checked at unseal and kept in memory (ADR 0019).
- Migrations run sealed and cannot use a key. After ADR 0025 they run with foreign keys off and check `foreign_key_check` before the commit.

Attackers considered, in addition to those of ADRs 0015, 0019, 0020 and 0022:
- **A job on a runner, or an enrolled identity, probing names.** It may try to learn that a credential exists but is switched off or expired.
- **Someone who can write the volume, without the master key.** They may try to re-enable a variable, extend or remove an expiry, or redirect or forge notifications.
- **A stolen admin or user UI session.**
- **The webhook receiver, its DNS, and the network on the way to it.**
- **Readers of logs and of the audit log.**

Root on the host, which also controls the clock, stays out of scope (SECURITY.md).

## Decision

### Lifecycle of a variable

Every variable has three lifecycle settings:
- **Enabled.** A new variable is enabled unless created disabled.
- **Expiry.** None, or a time in UTC:
  - the presets 30, 90 and 365 days are counted from the moment of saving on the server, with the seconds dropped;
  - a custom time is a UTC date and time to the minute in the UI, or an RFC 3339 time ending in `Z` on the command line;
  - a new or changed expiry must be later than now, and at most 10 years ahead.
- **Reminders.** Any subset of 30, 14, 7, 3 and 1 days before the expiry.
  - Reminders need an expiry.
  - When an expiry is set for the first time without a choice, the default is 30, 7 and 1.
  - Changing an expiry keeps the chosen reminders.

A variable is **served** when it is enabled and has no expiry or `now < expires_at`. At `expires_at` exactly, it is expired. Otherwise it is **withheld**, with the reason `disabled` (which wins) or `expired`.

Rules for changes:
- **An unchanged expiry is kept, even if it has passed.** Changing the value of an expired variable does not force a new date. The check "must be in the future" applies only to a new or changed expiry.
- **Enabling an expired variable is allowed, but it stays withheld.** The answer says so and names the next step: set a new expiry.
- **A lifecycle change creates no value version and does not touch `updated_at`.** Runners cannot correlate it with a value change.
- **Reminders are skipped while a variable is disabled.**

### Time

- **Expiry uses serafd's wall clock only:** the host's clock, seen through the container.
  - A runner's clock is never used.
  - A browser's clock is never used either: presets are computed on the server, and a custom date is read as UTC on the server.
  - Error messages show the server's time ("now: 2026-12-18 10:30 UTC").
- **Clock jumps are detected.**
  - The scheduler compares wall-clock progress with the monotonic clock at every tick. If they differ by more than 2 minutes, it logs a warning that names the jump and the next step (check time synchronisation on the host). `serafd status` shows it until the next unseal.
  - At unseal, a wall clock more than 5 minutes behind the newest audit entry adds the same warning to the unseal answer.
- **A jump is not corrected.** A clock set back serves recently expired values again, and a clock set forward withholds values early. A sticky "time floor" was rejected: a single forward jump would withhold every value until restart. Controlling the clock means root on the host, which is out of scope.

### Storage and integrity

The lifecycle lives in a new table, `variable_lifecycle` (the SQL is in migration 0006):
- **Rows exist only for a non-default state:** disabled, or with an expiry. A variable without a row is enabled and never expires.
  - Existing databases therefore need no conversion and no step at unseal.
  - Migration 0006 adds an empty table.
- **Rows name the variable by scope, repository slug, environment name and variable name,** like `access_rules`. These are the names its value's encryption context binds. A row does not refer to the variable's row id: a writer who swaps row ids cannot move a lifecycle row with them.
- **The table is access data: table 7 of the row and set MACs of ADR 0019.**
  - It uses the same access key.
  - At unseal it is checked with the other six tables and kept in the verified copy in memory. The fetch path decides from that copy.
  - A change goes through the access change path. In one transaction it writes the rows, generation + 1, the set MAC and the audit entry (actor as given). It is refused unless the access data is verified and the database still matches the copy.
  - Empty tables contribute nothing to the set MAC (ADR 0019), so adding table 7 changes no existing MAC.
  - Expired lifecycle rows are never pruned: they withhold.

**What a volume writer can and cannot do**

| Change | Result |
|---|---|
| Edit `enabled`, `expires_at` or reminders in a row | Row MAC fails, so the access check fails and the runner API closes (`access-integrity`) |
| Insert a row, move one to another name or scope | Row MAC fails, same result |
| Delete a row: re-enables a disabled variable or removes its expiry | Set MAC fails, same result |
| Replace a row by an older copy of itself | Set MAC (with the generation) fails, same result |
| Roll back all access data, set MAC included, to an older copy | **Not detected**, as ADR 0019 accepts; it shows as a lower generation in the log |
| Delete the variable row at a more specific scope to unmask a broader one | No effect: a lifecycle row withholds its name whether or not its variable row still exists (see "Scopes") |
| Delete a variable | Not prevented, as ADR 0015 accepts |

**Why not in the value's encryption context, or as columns on `variables`**
- *In the encryption context:* every enable, disable or expiry change would re-encrypt every version. The context format would need a new version, and old blobs would have to stay readable. There would still be no check in memory.
- *As MAC'd columns on `variables`:* existing rows have no MAC. Adopting them at the first unseal opens a trust-on-first-use gap, because a writer could plant the rows to be adopted. A per-row MAC also cannot detect a deleted or replayed row.

**Recovery (`serafd access verify`, `accept`, `reset`)**
- **`verify`** lists failing lifecycle rows by variable.
- **`accept`** takes them as reviewed, as for other tables.
- **`reset`** keeps lifecycle rows that pass their row MAC. A row that fails becomes a disabled row (fail closed) if a variable with its name is stored at its scope or at a broader one that would be served in its place; with no such variable the row is deleted, after the tables a variable is looked up in pass `integrity_check`. The answer lists every kept and every disabled row, and says that a deleted row cannot be detected, so the Disabled and Expiring lists need a review.

**Writes that touch lifecycle**
- Creating a variable sets its lifecycle (and removes any stale row) in the same transaction as the value.
- Deleting a variable removes its lifecycle row and its notices in the same transaction.
- While the access data has failed its check, creating, deleting, enabling, disabling and changing expiry are refused with the access-integrity message. Updating the value of an existing variable still works.
- Nothing is lost by refusing: the runner API is closed anyway until the check passes.

### Scopes: a withheld definition masks

**Rule.** For a name N in a context, walk the scopes from the most specific (environment, repository, then global if the identity's rules include it). At each scope:
- if a lifecycle row for N withholds it, N is not found in this context;
- else, if N is defined at this scope, that definition wins and is served;
- else, go on to the next scope.

The same rule applies to `GetVariable` (with or without a version), `ListVariables` (with or without names) and `ListVariableNames`.

**Why mask and not fall back**
- **It is what the decided rule says.** A disabled variable must give "not found". Under fallback, a fetch of N would return the repository or global value instead. The confirmation screen says "Jobs that need it will fail". That is true only with masking.
- **Fallback is unsafe at an automatic expiry.** Say production's `S3_BUCKET` expires. Production jobs would silently get the global development bucket and could write production data where more people can read it. ADR 0019 already refuses hidden fallbacks: a secured winner that is left out hides the name.
- **The cost is a small cross-context leak.** An identity that may read both the environment and the repository context can see N in one and not in the other. It learns that a more specific definition is withheld, but not whether it is disabled or expired, nor its value. Within any one context the answer is exactly "not found".
- **Orphan rows also mask.** The rule masks whether or not the variable row exists, so a volume writer cannot unmask a broader value by deleting the specific variable.

### The runner fetch path

**Where.** In `seraf-store`'s read methods for principals (`read_variable`, `read_variables`, `read_variable_names`): after the context decision and with the same verified snapshot and the same `now`.

**Order**
1. One SQL query reads the metadata of the candidates: scope, ids, `secured` and version. It does not read the value column.
2. The lifecycle check runs in memory: one to three map lookups.
3. Only for a served winner: read the value, decrypt it, and write the `variable.read` audit entry for secured values before sending (unchanged).

**Same answer.** The store returns `None`, or leaves the name out, exactly as for a missing name. The handler chooses `VariableNotFound` or `VersionNotFound` from the request alone, so the gRPC code (`NOT_FOUND`), the `seraf-reason` (`not-found`) and the message are the same byte for byte. Further:
- `ListVariables` leaves withheld names out, also when they were asked for by name. `seraf run --only` then exits 2 as for a missing name.
- The answer-size limits count only served values.
- `ListVariableNames` leaves them out.

**Same work class.** For a missing, a disabled and an expired name the request does the same:
- the same SQL statements;
- no value read, no decryption;
- no database write, no log line;
- nothing proportional to the value's size.

What remains is reading one small metadata row, which is within the variation between different missing names. This is a work class, not constant time. It is enforced by structural tests that count value reads, decryptions, audit writes and log lines on each path, not by timing measurements.

**Audit of withheld names**
- Action `variable.withheld`, outcome `denied`, actor `identity:NAME`. Detail: the context, the name and the scope of the lifecycle row, `reason=disabled` or `reason=expired expired_at=…`, the peer and the serial. `subject` names the variable.
- Written only for names the caller asked for explicitly: the name of `GetVariable`, and the names of `ListVariables`. Not for "all names" listings, and not for `ListVariableNames`, which ask for nothing specific and would flood the log.
- Each entry first goes into a queue in memory, at most 1024 entries, then into the database:
  - The queue is flushed every 10 seconds, before a seal and at shutdown.
  - The flush also writes the container log line.
  - At most one entry per identity, variable and reason per minute. The container log keeps a count.
  - Overflow is counted and logged.
- **Why deferred.** A synchronous commit (an fsync) would make the withheld path measurably slower than "not found", which is a timing oracle. Losing up to 10 seconds of refusal entries in a crash is accepted: nothing was disclosed. Disclosures keep ADR 0019's rule: a secured value is sent only after its entry has been committed.

### Expiry metadata for runners

- **What is sent.** `VariableInfo` gets `optional int64 expires_at = 6`, set only for served variables that have an expiry. `ListVariableNamesResponse` gets `bool reports_expiry = 2`, true from this release on.
  - Withheld variables are never listed.
  - `enabled` and reminders are never sent.
  - `GetVariable` and `ListVariables` do not change.
- **Why this is safe.** It goes only to identities that may already read the value. It tells them when the server will stop serving it, which they would see anyway when it stops. After the fact they can tell "expired" from "deleted"; they learn nothing about disabled or expired variables they have not seen.
- **`seraf ls`**:
  - it gains an `EXPIRES (UTC)` column, and the JSON key `expires_at` (Unix seconds or `null`);
  - `seraf ls --expiring [--within DAYS]` (default 30, 1 to 365) lists only served variables that expire within the window;
  - against a server that does not report expiry, it exits 5 and names the upgrade.
- The API revision stays 1: the change is additive. Old clients ignore the new fields.

### Notifications

**Channels**
1. **Admin UI.**
   - The Variables page shows a banner and the filters All, Expiring soon (enabled, not expired, expires within 30 days), Expired and Disabled. Both roles see them.
   - The variable page shows each reminder as pending, sent or skipped.
2. **Command lines.**
   - `serafd var ls --expiring [--within DAYS]` in the container: everything.
   - `seraf ls --expiring`: what one identity may read in one context.
3. **Container log.** One `info` line per reminder that is due, with the next step (set a new value and expiry).
4. **Webhook** (below).

**Scheduler**
- serafd runs a `notify` thread with its own current-thread runtime, like the UI. A slow receiver cannot delay runner calls.
- It ticks every 60 seconds. It is also woken at unseal and by a webhook change or test. The withheld-audit queue is flushed on its own 10-second timer.
- A tick does nothing unless the store is unsealed and the access data is verified. Otherwise the lifecycle is unknown and the webhook secret cannot be opened.
- **Planning.** In one `IMMEDIATE` transaction, for each lifecycle row with an expiry:
  - it works out which notices are due: reminder d is due at `expires_at − d × 86400`, and the expiry notice (d = 0) at `expires_at`;
  - each due notice without a `variable_notices` row gets one, with its audit entry (actor `system`), in that transaction.
- **Delivery** runs after the commit, one request at a time, at most 50 per tick.
- **Rules**
  - *Past when set:* when an expiry is set or changed, reminders already past are recorded as skipped with `reason=past`, in the same transaction. The UI shows "skipped, already past when the expiry was set".
  - *Catch-up:* if several notices for one variable are due at once (serafd was sealed or down), only the newest is sent; the older ones are skipped with `reason=missed`. If the expiry has passed, only the expiry notice is sent.
  - *Disabled:* due notices are skipped with `reason=disabled`. The expiry notice is still recorded, so the audit and the history show it, but it is not delivered.
  - *Supersede:* a newer due notice for the same variable ends the retries of an older pending one (`superseded`).
  - *Change:* changing the expiry, disabling or deleting removes that variable's notices for other expiry times, in the same transaction.
- **Restart and dedup.** Notices and their audit entries commit together, so a restart neither resends nor misses one.
  - Delivery is at least once. A crash after the receiver answered but before the result was saved resends with the same `webhook-id`, which receivers drop as a duplicate.
- **While sealed:** nothing is evaluated, recorded or sent. The first tick after unseal catches up as above.
- The UI banner and the CLI listings are computed live from the verified copy. They need no notice rows and work without a webhook.

### Webhook

**Configuration**
- **One URL,** an **enabled** switch, an **allow internal targets** flag, and a **signing secret.**
- **Stored together as one encrypted value** in the table `webhook`, with ADR 0015's format and the context `lp8("webhook-config")`.
  - The URL is encrypted too: webhook URLs often carry a token in their path or query.
  - A volume writer cannot change the URL, the flags or the secret. They can delete the row, or roll it back to an older copy.
- **Allow internal targets** can be set only from the container: `serafd webhook set URL --allow-internal`.
  - The UI shows it, read-only.
  - Changing the URL in the UI clears it. A stolen UI session therefore cannot point the webhook into an internal network.

**The signing secret**
- 32 bytes from the OS random number generator, written `whsec_` + base64 (the Standard Webhooks format).
- It is created with the first URL and replaced by "rotate".
- **Shown once.** In the UI it is only in the response to the POST that created it (`Cache-Control: no-store`), never in a URL, a redirect, a GET page, a log or the audit. On the command line it is printed alone on standard output, from zeroizing memory, with the advice on standard error, as `token create` does. It travels in the control answer's body, never in its message.
- **Key id.** The first 8 hex characters of `SHA-256("seraf-webhook-key-id\0" | secret)`. It is shown with the secret and in Settings, and sent in every request, so a receiver can tell which secret signed a message. It reveals nothing useful about the secret.
- **Rotation is immediate,** as the mockup says: the old secret stops working at once. Only one signature is sent.
- **Rekey** re-seals the config value under the new master key, with the same secret, so receivers are unaffected. **Backup** includes it. **Restore** brings back the backup's URL and secret; the restore answer says to check Settings and rotate the secret if it changed since the backup.

**The request**

    POST <path and query of the URL> HTTP/1.1
    Host: <host[:port] of the URL>
    Content-Type: application/json
    User-Agent: seraf/<release>
    webhook-id: evt_<26 Crockford base32 characters>
    webhook-timestamp: <Unix seconds, serafd's clock>
    webhook-signature: v1,<base64 HMAC-SHA256(secret, webhook-id + "." + webhook-timestamp + "." + body)>
    seraf-key-id: <8 hex characters>
    Connection: close

- `webhook-id` is the same on every retry. The timestamp and the signature are new on every attempt.
- The id is derived, not stored: the first 16 bytes of `BLAKE2b-256(lp8("seraf/webhook-event") | 0x01 | type | scope | lp8(repository) | lp8(environment) | lp8(name) | expires_at | days | lifecycle updated_at)`. A writer who resets a notice's state causes, at most, a resend with the same id. Test events get a random id.
- **Receivers must:**
  - verify the signature in constant time;
  - refuse a timestamp more than 5 minutes from their own clock;
  - drop a `webhook-id` they have seen in that window.
  - Standard Webhooks libraries in common languages do all three.

**The body** is at most 2 KiB, with fields in a fixed order:

    {"type":"variable.expiring","timestamp":"2026-12-23T12:00:04Z",
     "data":{"name":"DB_PASSWORD","scope":"repository","repository":"payments-service",
             "environment":null,"expires_at":"2026-12-30T12:00:00Z","days_before":7,
             "due_at":"2026-12-23T12:00:00Z"}}

- The types are `variable.expiring`, `variable.expired` (`data` without `days_before`) and `webhook.test` (`data` empty).
- **It contains** the name, scope, repository slug, environment name, expiry time, reminder day and due time. That is what is needed to act, and no more than a stolen volume shows in plaintext.
- **It never contains** a value, the `secured` flag, versions, actors, identities, rules, the server's address or anything about other variables.
- A later incompatible change gets new type names.

**Delivery**
- **HTTP/1.1 over its own connection,** one request per connection:
  - TLS 1.2 or 1.3 with rustls (aws-lc-rs), verified against the public web roots compiled in with `webpki-roots` and the URL's host name;
  - no client certificate, cookies or compression.
- **Timeouts:**
  - name resolution: 5 s;
  - connecting: 5 s per address, 10 s in total;
  - the whole request: 15 s.
- **Answer limits:** the status line and headers may take up to 16 KiB. At most 4 KiB of the body is read, then the connection is closed. The body is never stored, logged or shown.
- **Outcome:**
  - 2xx is delivered;
  - anything else, a timeout or a refused address is failed;
  - a 3xx is a failure, and its `Location` is not followed, stored or logged.
- **Retries:**
  - after 1 min, 5 min, 30 min, 2 h and 6 h, each ±10 % jitter: six attempts over about 8.5 hours;
  - `Retry-After` is honoured between 1 minute and 6 hours;
  - after the last attempt the notice is `failed`.
- **Failure state:**
  - Settings shows "Last delivery failed" with the time, the HTTP status or reason, and the next attempt (screen 18-failed);
  - `serafd webhook show` and `serafd status` show the same;
  - each failed attempt is a `warn` line in the container log, naming only the host.
- **History.** `webhook_deliveries` keeps the newest 200 attempts: time, event, subject such as "API_BASE_URL, 7 days", outcome, HTTP status and a fixed reason code.
- **Test.** "Send test" or `serafd webhook test` sends `webhook.test` at once, at most once every 10 seconds, and shows the result.
- **While sealed:** no deliveries and no tests. The secret cannot be opened.

**Address checks (SSRF)**
- **URL rules, checked at save and at every send:**
  - absolute; `https`, or `http` only with allow internal targets;
  - no user information (`user:pass@`) and no fragment;
  - at most 2048 bytes, ASCII only (punycode for international names);
  - the host is either a DNS name of letters, digits, hyphens and dots whose last label is not all digits, or a canonical IPv4 or bracketed IPv6 literal. Numeric host forms such as `2130706433` or `0x7f.1` are refused.
- **Resolve, check every address, pin.**
  - At every attempt the name is resolved once, and every address returned is classified.
  - If any address is blocked, nothing is sent (reason `blocked-address`, naming the host and the address).
  - Otherwise serafd connects only to those checked addresses, in order, and sends `Host` and TLS SNI for the name.
  - No second resolution happens, so a DNS answer that changes between check and connect (rebinding) cannot reach another address.
- **Always blocked, even with allow internal targets:**
  - **IPv4:** this network `0.0.0.0/8`; loopback `127.0.0.0/8`; link-local `169.254.0.0/16` (with the metadata address `169.254.169.254`); `192.0.0.0/24`; documentation `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`; benchmarking `198.18.0.0/15`; `192.88.99.0/24`; multicast `224.0.0.0/4`; reserved `240.0.0.0/4` (with broadcast); the metadata address `100.100.100.200`.
  - **IPv6:** `::/128`, `::1/128`, IPv4-compatible `::/96`, link-local `fe80::/10`, site-local `fec0::/10`, multicast `ff00::/8`, documentation `2001:db8::/32`, discard `100::/64`, `2001::/23`, 6to4 `2002::/16`, and the metadata address `fd00:ec2::254`.
  - **Embedded IPv4.** IPv4-mapped (`::ffff:0:0/96`) and NAT64 (`64:ff9b::/96`) addresses are judged by the IPv4 address inside them.
- **Blocked unless allow internal targets is set:** `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, shared address space `100.64.0.0/10`, unique local `fc00::/7` and local NAT64 `64:ff9b:1::/48`. Everything else is public and allowed.
- **No proxy.** serafd reads no proxy setting (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, upper or lower case). An environment variable must not be able to send signed requests elsewhere, or around the address checks. Its own client is built on hyper's HTTP/1 connection API and `tokio-rustls`, not on a client library that reads these variables or follows redirects by default.
- **Fixed requests.** The request method, headers and body are fixed: a stolen session cannot choose what is sent, only where (to a public address).

### Commands and control protocol

The control protocol goes to the next version (v8 unless something else takes it first); older clients are refused as before. Opcode numbers are assigned by the main session. Exit codes follow `var` and `identity`.

| Command | Does |
|---|---|
| `serafd var set SCOPE NAME [--expires 30d\|90d\|365d\|never\|TIME] [--remind 30,14,7,3,1\|none] [--disabled\|--enabled] [...existing flags]` | Sets the value, as today. Lifecycle flags change only what they name; a new variable without them is enabled with no expiry. `TIME` is RFC 3339 UTC, for example `2027-03-18T14:00Z` |
| `serafd var expire SCOPE NAME (--in 30d\|90d\|365d \| --at TIME \| --never) [--remind LIST\|none]` | Changes expiry and reminders without a new value |
| `serafd var enable SCOPE NAME`, `serafd var disable SCOPE NAME` | Switches it; no prompt, because the switch can be undone at once. `enable` on an expired variable says it is still withheld and names `var expire` |
| `serafd var ls [SCOPE] [--expiring [--within DAYS]] [--state enabled\|disabled\|expired\|expiring]` | Adds the columns STATE and EXPIRES (UTC). Rows whose access data is unverified are marked `(unverified)` |
| `serafd webhook show` | URL host, enabled, internal targets, key id, last delivery and the next retry. Never the secret, and the URL's path and query are masked |
| `serafd webhook set URL [--allow-internal]` | Sets the URL. The first time, it creates the secret and prints it once |
| `serafd webhook enable`, `serafd webhook disable` | Switches delivery |
| `serafd webhook rotate-secret` | New secret and key id, printed once; the old one stops working at once |
| `serafd webhook test` | Sends `webhook.test` and prints the outcome |
| `serafd webhook clear [--yes]` | Deletes the configuration and the secret; history and notices stay |
| `seraf ls [--json] [--expiring [--within DAYS]]` | The runner side, as described above |

`serafd status` adds three lines:
- `variables: 3 expiring within 30 days, 1 expired, 1 disabled`;
- the webhook state, including a failed last delivery;
- any clock warning.

### Admin UI

The forms keep ADR 0020's mechanics:
- `hx-post` with the `X-CSRF-Token` header taken from `<body hx-headers>`;
- the Origin, `HX-Request` and `Sec-Fetch-Site` checks;
- `error_summary.html`, redirects with `?done=`;
- secrets only in a POST response.

Variables are addressed by `scope`, `repo`, `env` and `key` in the query (GET) or the form body (POST), never by a name in the path. Every route declares one permission (default deny); writes need an admin permission.

| Screen | Route | Permission |
|---|---|---|
| 15, m-13: edit or add, with the Lifetime section | `GET /variables/edit` (existing) | `VariablesWrite` |
| 15 save, 15-past-error | `POST /variables/set` (existing; adds `enabled`, `expiry`, `expiry_date`, `expiry_time`, `remind`) | `VariablesWrite` |
| 16, m-14: states, banner, filter | `GET /variables?…&state=all\|expiring\|expired\|disabled` (existing) | `VariablesRead` |
| 16: Enable in a row | `POST /variables/enable` | `VariablesWrite` |
| 17, m-15: variable page | `GET /variables/view` (new). History only with `AuditRead` | `VariablesRead` |
| 19, m-17: disable confirmation | `GET /variables/disable`, `POST /variables/disable` | `VariablesWrite` |
| 18, m-16: Settings | `GET /settings` | `Settings` (new, admin only) |
| 18: save URL and switch | `POST /settings/webhook`. The first save answers with the secret (18-secret-shown) | `Settings` |
| 18-secret-shown: rotate | `POST /settings/webhook/rotate` | `Settings` |
| 18: Send test | `POST /settings/webhook/test` (once every 10 s) | `Settings` |

- **The new permission.** `Permission` gains `Settings`, held by Admin only. This amends ADR 0025's list of five permission values.
  - Settings is not in a user's navigation.
  - A forged request from a user gets 403 and `ui.request.denied`, as ADR 0025 tests for every admin route.
- **History on the variable page.** It is a view of the audit log (`audit_log.subject`), so only admins see it. Users see the page without it.
- **Edit form.** It shows a stored expiry as a custom date. Saving with that date unchanged keeps it, even if it has passed (see "Rules for changes"). A changed date in the past gets: "The expiry must be in the future. 2026-12-10 09:00 UTC has already passed (now: 2026-12-18 10:30 UTC). Choose a later date, or No expiry."
- **The key of an existing variable stays read-only,** as today. Renaming would create another variable.
- **Badges:** Disabled, then Expired, then "Expires in N" (under 24 hours shown in hours), then Enabled.

### Audit

New actor `system`, for the scheduler. New column `audit_log.subject`, `variable:<scope>:<repository>:<environment>:<name>`, set on every variable action so the variable page can show its history exactly.

| Action | Actor | Recorded when |
|---|---|---|
| `variable.enable`, `variable.disable` | admin or `container` | the switch changes: `enabled expires=<unix\|none>` or `disabled expires=<unix\|none>`, the expiry in force after the change (then the generation) |
| `variable.expiry` | admin or `container` | expiry or reminders change: old → new |
| `variable.withheld` | `identity:NAME` | a runner asked for a withheld name (deferred, throttled; `denied`) |
| `variable.reminder` | `system` | a reminder is due: `days=<N> expires=<unix> outcome=<sent\|past\|missed\|disabled> webhook=<none\|pending>` |
| `variable.expired` | `system` | the first tick after the expiry: the same text with `days=0` |
| `webhook.set`, `webhook.enable`, `webhook.disable`, `webhook.clear` | admin or `container` | configuration changes: the scheme, host and port only, never the path or query |
| `webhook.rotate` | admin or `container` | a new secret: the key ids, never the secret |
| `webhook.test` | admin or `container` | a test and its outcome |
| `webhook.delivery` | `system` | a notice is delivered (`success`) or given up (`error`): `result=<delivered\|failed> attempts=<N> http=<code\|none> reason=<code\|none>`, the reason a fixed `a-z_` code |

Every change shares a transaction with its entry (ADR 0016). `variable.withheld` is the only deferred entry, for the reason given above.

### Threats

| Attacker | Asset | Prevented | Not prevented |
|---|---|---|---|
| A job on a runner, or an identity probing names | Whether a name exists but is disabled or expired | Telling a withheld name from a missing one in a context, with or without a version, in bulk and in the name list (same code, reason, message and work class); getting a broader value in its place (mask) | Inferring from two contexts it may read that a more specific definition withholds a name, without the state or reason; seeing a served variable's expiry, and after the fact telling "expired" from "deleted" |
| A writer of the volume, without the key | Lifecycle state, webhook settings | Re-enabling, extending or removing an expiry, removing reminders, moving or replaying a lifecycle row (any of these closes the runner API until review); unmasking by deleting a variable; changing the webhook URL, secret or internal flag; making serafd sign content of their choice (payloads are built from verified data only) | Rolling back all access data together; deleting variables; deleting or rolling back the webhook row; editing notices (a resend with the same id, or a suppressed reminder), the delivery history and the audit log |
| A stolen admin session | Variables, webhook | Allowing internal targets; reading the current secret; choosing what is sent; probing internal networks with "Send test" | Every lifecycle change; pointing reminders at a host it controls (names and expiry times leave); rotating the secret and forging messages to the receiver until the next rotation. All audited |
| A stolen user session | Everything | Any change (admin-only routes, forged requests refused and audited); Settings and History | Reading names, metadata, lifecycle state and plain values, as decided |
| The receiver or its DNS | serafd's network position, availability | Reaching internal, loopback, link-local or metadata addresses through DNS answers or rebinding; redirects; slow or huge answers (timeouts, caps, its own thread) | Learning names, scopes, repositories, environments and expiry times; refusing deliveries |
| The network to the receiver | Notices | With https: reading, changing, forging (HMAC), replay outside the window if the receiver checks | Blocking; with plain http (internal only): reading notices |
| Readers of logs and the audit log | Secrets | The webhook secret, the URL's path and query, values | Names, scopes, hosts |
| The host clock | Expiry decisions | Silent jumps: detected, logged and shown | A wrong clock serves or withholds accordingly (root on the host is out of scope) |

## Alternatives considered

- **Lifecycle in the value's encryption context.** Rejected: every switch re-encrypts every version, the context needs a new version, and there is no check in memory.
- **MAC'd columns on `variables`.** Rejected: adopting existing rows is a trust-on-first-use gap, and a row MAC cannot detect deletion or replay.
- **A separate set MAC for lifecycle.** Rejected: a second recovery procedure next to `access accept/reset`, for no stronger guarantee.
- **Fallback to a less specific definition.** Rejected, see "Scopes".
- **A synchronous audit entry for withheld fetches.** Rejected: an fsync on the withheld path is a timing oracle.
- **A monotonic "time floor".** Rejected: one forward jump would withhold everything until restart.
- **A stored outbox of payloads.** Rejected: a volume writer could plant rows that serafd would sign. Notices hold state only; the payload is built from verified data.
- **A client library that reads proxy variables and follows redirects by default.** Rejected: both must be off, and resolution must be pinned, which needs a custom connector anyway.
- **Two signatures during a rotation overlap.** Rejected for now: the approved screen says the old secret stops at once. The key id helps receivers switch.
- **Allowing internal targets from the UI.** Rejected: a stolen session could then reach the internal network.
- **SMTP.** Out, as decided.
- **A `seraf var list` command.** Rejected: the runner CLI has `ls`, and the admin list is `serafd var ls`. One name per command.
- **Expiry on `GetVariable` answers, so jobs warn.** Rejected: it would print expiry metadata into job logs that more people read. `seraf ls --expiring` covers the need.

## Consequences

- **Integrity.** Lifecycle changes raise the access generation. A failed access check also blocks creating, deleting and lifecycle changes until `accept` or `reset`.
- **Restore.** A restore brings back the lifecycle of the backup's time. The forced review of ADR 0022 covers it, and the restore answer says to disable again whatever was disabled since.
- **First outbound network use.** Deployments that want the webhook allow TCP 443 (or the URL's port) out of the container. Egress through a proxy is not supported (see "Later"). Internal receivers need `--allow-internal`, and a certificate from a public CA unless they use plain http.
- **Dependencies.** `webpki-roots` (CDLA-Permissive-2.0, already allowed in `deny.toml`), and hyper's `client` feature.
- **Protocols.** The control protocol version rises. The gRPC API changes additively.
- **Audit volume.** The audit log grows by reminders, deliveries and throttled withheld entries. Retention stays with ADR 0016's hash-chain work.
- **Mockup copy.** Several texts change; see "Mockup conflicts".
- **Release notes:**
  - disabled and expired variables give "not found" and mask broader definitions;
  - where to configure the webhook;
  - how receivers verify;
  - `--allow-internal`;
  - take a backup before upgrading: version 6 is refused by older serafd.

## Later (not in 0.3.0)

Decided by the user: these are not built in this release.
- **An egress proxy for webhook delivery.** Proxy variables stay ignored. If someone needs it, an explicit proxy option can come later and must keep every address check.
- **Webhook receivers with a private CA** (a CA file for the webhook). For now an internal receiver uses plain http with `--allow-internal`, or a certificate from a public CA.

## Mockup conflicts

The approved mockups 15 to 19 and m-13 to m-17 conflict with this ADR in the places below. Update the mockups first, then build the UI to follow these resolutions.

1. **Routes name the variable in the path.** The path has no scope, so with one name at several scopes an action could hit the wrong definition, and names would land in URLs and history. Use the fixed paths with `scope`, `repo`, `env` and `key` in the query or form body (`/variables/set`, `/variables/enable`, `/variables/disable`).
2. **Plain forms with a hidden `csrf_token` field.** ADR 0020 accepts only the `X-CSRF-Token` header sent by htmx. Use `hx-post`, as today.
3. **"Masked in runner logs" on the Secured hint.** Seraf cannot promise it. Keep today's text: "Write-only: can be replaced, never read back. A secured variable cannot be made plain again."
4. **"Exactly as if it did not exist."** Not exact under masking. Use: "Runners get "not found" for a disabled or expired variable, also where a broader scope defines the same name. Only this UI shows the real state." Screen 19's "Jobs that need it will fail" stays.
5. **History on screen 17** is a view of the audit log. Show it to admins only.
6. **Allow internal targets.** Screen 18 has no control for it, which is correct. Add a read-only line: "Internal targets: not allowed. To deliver to a private address, run `serafd webhook set URL --allow-internal` in the container." When allowed: "allowed (set in the container)". Changing the URL here turns it off.
7. **The URL field** shows the full URL, which may carry a token. This is acceptable for admins. Recent deliveries, the audit and the logs show the host only. The field has `autocomplete="off"` and `spellcheck="false"`.
8. **`seraf var list --expiring` does not exist.** The admin hint reads "In the container: `serafd var ls --expiring`". Docs name `seraf ls --expiring` for runners.
9. **History detail "Enabled: Runners can read it again" (17)** is false while the variable is still expired. Compute it: "Still expired: set a new expiry", or "Runners can read it again".
10. **The Key field** allows only uppercase and is editable when editing. Keep today's pattern, hint and read-only key.
11. **First-time secret.** Screen 18-secret-shown says "The old secret stopped working", which is wrong when the secret is first created. Add a variant without that sentence, and show the key id next to the secret ("Key id: 3f9a2c1e").
12. **Screen 18 additions:**
    - the key id;
    - one hint: "Requests carry webhook-id, webhook-timestamp and webhook-signature (Standard Webhooks, HMAC-SHA256) and seraf-key-id. Verify the signature, and refuse timestamps more than 5 minutes old.";
    - "Next attempt: 09:01 UTC (attempt 2 of 6)" under Last delivery when a retry is pending.
13. **"Expires in 24 days" for 23.9 days.** Round to the nearest whole day. Under 24 hours, show hours.

## Implementation plan

The work is split into these PRs. An Opus security review is required where marked.

| PR | Content | Opus security review |
|---|---|---|
| A1 | Migration 0006, lifecycle table in the access data, masking and metadata-first reads, withheld-audit queue | Yes |
| A2 | gRPC expiry metadata and `seraf ls --expiring` | Yes |
| A3 | Control protocol and the `serafd var` lifecycle commands | No |
| A4 | Notification scheduler (planning, dedup, catch-up; no delivery yet) | No |
| A5 | Webhook delivery, secret, address checks and `serafd webhook` commands | Yes |
| D1 | Admin UI for variable lifecycle | Yes |
| D2 | Admin UI Settings page and `Settings` permission | Yes |

Order: A1, then A2 and A4 with A3, then A5. D1 follows A1. D2 follows A5.

## Amendments

- 2026-12-18: `serafd webhook set -` reads the URL from standard input, and `serafd webhook set` with no URL on a terminal asks for it without echo; without a terminal it refuses and names `-`. This is the recommended form, because a URL given as an argument lands in the shell history and the process list. The argument form is kept.
- 2026-12-18: resolution 7 changes. The UI shows the webhook URL as origin + hidden path, like `serafd webhook show`; the URL field is write-only and an empty field keeps the saved URL.

### 2026-12-18

Where the shipped code differs from the text above. The code is the reference.

- **`var ls` filters.** `serafd var ls` has the options `--expiring [--within DAYS]`, `--expired` and `--disabled` (at most one of them), and no `--state`. `--within` takes 1 to 3650 days (default 30); `seraf ls --within` takes 1 to 365.
- **Scope is given as options.** Commands take `--global`, or `--repo REPO [--env ENV]`, not a positional `SCOPE`. `var ls` without one lists everything. `--env` needs `--repo`.
- **`var set` has no `--enabled`.** Only `--disabled` exists. Switching a variable on is `var enable`.
- **`serafd status` has no webhook line.** It has the `variables:` line and the clock line only. The webhook state is in `serafd webhook show` and in Settings.
- **`--quiet`.** `webhook set` and `webhook rotate-secret` take `--quiet`, which leaves the advice text out of standard error.
- **More always-blocked addresses.** The metadata address `168.63.129.16` is blocked too, even with allow internal targets.
- **`http://` is narrower.** It is allowed only with allow internal targets and only to internal addresses. `http://` to a public address is refused.
- **Reason codes in the audit use `_`.** The sender's codes (`blocked-address`, `http-status`) are written with underscores in `webhook.delivery` rows (`blocked_address`, `http_status`). The codes are `blocked_address`, `dns_failed`, `connect_failed`, `timeout`, `tls_failed`, `bad_response`, `http_status`, `redirect`, `url_invalid` and `internal`, or `none`. `webhook.delivery` is `result=<delivered|failed> attempts=<N> http=<code|none> reason=<code|none>`.
- **Audit details.** Only `variable.enable`, `variable.disable`, `variable.reminder`, `variable.expired` and `webhook.delivery` have fixed, machine-readable details (see the table above); tools may parse those. The others below are text for people and may change:
  - `variable.expiry`: `<old> -> <new>`, each as `enabled|disabled, expires <UTC time>|never, reminders <list> days before|none` (ASCII `->`).
  - `variable.withheld`: `reason=disabled` or `reason=expired expired_at=<UTC time> UTC`.
  - `webhook.set`: `url=<scheme, host, port>; internal targets allowed|not allowed`, plus `; secret created, key id <id>` for a first secret.
  - `webhook.rotate`: `key id <old> replaced by <new>`.
  - `webhook.test`: the outcome, then `; reason=<code>; http=<code>` when there is one.

## Amendments to other ADRs

ADRs 0015, 0016, 0019, 0020, 0022 and 0025 each get a short dated amendment line pointing here.
### 2026-12-20

- **`access reset` and the lifecycle rows.** The rows are read one at a time, so a table above its limit is read in the memory of the rows that are kept. A row whose key cannot be read, or names no possible variable, is not kept; a readable key whose row cannot be trusted becomes a disabled row. The answer says how many variables were disabled and lists every one of them, in pages if the list is long; only the list of unreadable rows that were removed is cut, with the number left out. A row that cannot be trusted is kept as a disabled row if a variable with its name is stored at its scope or at a broader one that would be served in its place (whether or not its value can be opened), and deleted if there is none; before a row is deleted for that reason, the tables a variable is looked up in must pass SQLite's `integrity_check`, or the reset is refused and changes nothing. At most 10,000 such rows are kept, and at most 20,000 lifecycle rows and kept CAs together are written back (the limit of ADR 0019). Above either limit `access reset` refuses and changes nothing, instead of dropping a row, because a variable without a row is enabled.
