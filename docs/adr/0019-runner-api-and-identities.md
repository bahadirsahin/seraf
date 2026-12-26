# 19. Runner API and identities

- Status: Accepted (amends [ADR 0003](0003-grpc-over-mutual-tls-for-the-runner-api.md), [ADR 0009](0009-runner-enrollment-with-one-time-tokens.md) and [ADR 0010](0010-a-cli-for-runners-secrets-stay-out-of-argv-and-files.md)); amended by [ADR 0022](0022-master-key-rotation-backup-and-restore.md) and [ADR 0027](0027-oidc-job-tokens.md)
- Date: 2026-12-16

## Context

ADR 0003 puts the runner API on gRPC over mutual TLS on port 8443, with `Enroll` as the only call allowed without a client certificate. ADR 0009 adds one-time enrollment tokens, keys generated on the runner and short-lived certificates. ADR 0010 defines the `seraf` CLI and its exit codes. ADR 0017 says that the repository and environment a job names are claims: they choose among what the caller was granted and never grant access.

ADR 0018 adds the internal CA in the `seraf-pki` crate: the CA key and how it is stored, the certificate profiles, CSR checks, enrollment tokens, and how a certificate names its identity. It also decided three things this ADR builds on: personal identities renew until the identity expires; a replaced certificate that is used again is refused and audited, without revoking the identity; and the rows that decide access are protected by a MAC, which is designed here.

M2 builds the runner path on top of ADR 0018. Some of its choices are expensive to change once machines are enrolled: how the server maps a certificate to an identity, how access is granted and revoked, the RPCs and their errors, and what the CLI writes to disk.

Attackers considered, in addition to those of ADRs 0015, 0016 and 0018:
- **A job on a runner.** It runs as the user that owns the runner's key. It can read the key and every value the runner may read, and it can name any repository and environment.
- **Someone with a copy of a runner's key and certificate**, or with a stolen laptop that holds a personal identity.
- **Someone on the network** between runners and the server. They can read, replay, change and drop traffic, and connect to 8443.
- **Someone who can write to the volume**, while serafd is stopped or running. ADR 0015 stops them from swapping values. They must also not be able to give themselves access: one added identity or rule would read values after the next unseal.
- **Someone who reads error messages and logs**, including an enrolled identity that probes for names it may not read.

Root on the server host or on a runner, and the memory of a running process, stay out of scope (SECURITY.md).

## Decision

### Boundary with ADR 0018

`seraf-pki` owns the CA key, certificate and pin, the certificate profiles, serial numbers, CSR checks, parsing a client certificate into an identity, checking a server against a pin, and the enrollment-token format and check. It never reads the clock and never touches the database.

This ADR owns every RPC, the identity records and their states, access rules, the records of issued certificates and tokens, revocation and renewal, the TLS settings of both ends, how all of this is stored and protected, the error messages, and the CLI.

`IdentityId`, `IdentityKind` and `IdentityName` move to `seraf-core`, and `seraf-pki` re-exports them. The store, the CLI and, in M6, OIDC use them without linking the CA code, and each form has one parser.

### Identities

An identity is something that reads variables. It has a random id (16 bytes, shown as a lowercase UUID), a kind, a unique name, a status and an optional expiry. The name has 1 to 64 characters from `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, and starts with a letter or digit. It is for people; no decision uses it. The kind is set when the identity is created and never changes:

| | `runner` | `personal` |
|---|---|---|
| For | a CI runner or another machine | one person's laptop |
| Certificate lifetime | 30 days | 7 days |
| Renewal | until revoked | until the identity expires, 30 days after enrollment; then enroll again |
| Protected environments | through rules that name them | only through rules marked `--allow-protected` |

The status is `pending` until the first enrollment, then `active`, or `revoked`. A new identity has no rules, so it can read nothing.

A request is made by a **principal**: an identity and the credential that proved it. In M2 the only credential is a client certificate. OIDC (M6) adds a verified job token that a trust policy maps to an identity. Its claims then also fix the request's context, and a request that names another context is refused. Bitbucket Pipelines tokens name repositories only by UUID, and GitHub Actions tokens also carry a numeric repository id; M6 adds a table that maps such external ids to repository slugs, protected like the other access data. The rules and their evaluation stay the same.

### From certificate to identity

A client certificate names its identity in exactly one URI, `seraf://identity/<kind>/<id>` (ADR 0018). The common name is the identity's name, for people.

On every request, after rustls has checked the chain, the validity period and the key usage, serafd parses the URI and the serial number with `seraf-pki` and looks the serial up. The request is refused unless:
- the record exists and belongs to the identity and kind the URI names;
- the identity is active and not expired;
- the certificate is current, or previous within the grace period below.

The check runs per request, not per connection, so a long-lived connection cannot outlast a revocation, and revocation needs no CRL.

A certificate that the CA signed but the server has no record of is refused and logged. That covers a certificate issued for a token that another request used first. It is also how a database restored to an older copy shows itself.

### Renewal

`Renew` is authenticated with the current certificate and carries a CSR for a new key; a CSR for the same key is refused. The new certificate becomes current and the old one becomes previous.

The previous certificate keeps working until one hour after the new one is first used, so jobs that loaded the old file just before a renewal can finish. If the new certificate is never used, because the response was lost, the previous one keeps working and may renew again, and the unused certificate is revoked. Any other use of a replaced certificate is refused with an audit entry (ADR 0018). The identity is not revoked automatically: the operator reads the entry and decides.

`seraf renew` renews when less than a third of the lifetime is left, around day 20 for a runner. A daily timer runs it, and `seraf` warns on standard error once renewal is due. An expired certificate cannot renew; the machine enrolls again.

### Enrollment

`serafd token create NAME` creates a one-time token for an existing identity (ADR 0018). It is valid for 15 minutes; `--ttl` allows 1 minute to 24 hours. A new token replaces an unused one. The command prints the token, its expiry and the CA pin.

`seraf enroll` generates the key on the machine and connects. Before it sends anything, it checks the server against the pin and the server name. Then it sends the token with a CSR. It reads the token from the terminal or standard input, never from arguments.

The server checks the token and has the CA issue the certificate. Then, in one transaction, it marks the token used, revokes the identity's earlier certificates, records the new one, makes the identity active and writes the audit entry. If another request used the token first, the certificate just issued is never recorded and does not work.

Enrolling again with a new token is how a revoked identity comes back, on the same machine or a new one. Its rules are kept.

### Access rules

Rules only allow; there are no deny rules. A rule is one of:
- `global`: global variables are visible;
- `repository R`: the repository R without an environment;
- `environment R/E`: the repository R with the environment E, and R without an environment.

R and E can be `*`, meaning any. On the command line `*` is a flag (`--any-repo`, `--any-env`), so a shell never expands it.

A request names a **context**: a repository, which is required, and an environment, which is optional. It is allowed when:
- with no environment: a repository rule matches R, or the repository part of an environment rule does;
- with environment E: an environment rule matches R and E, subject to protected environments (below).

A context that is not allowed is refused as a whole, before any variable is looked up. An allowed context is resolved as in ADR 0017, environment > repository > global, and global variables are included only for an identity with the `global` rule. Leaving out the least specific scope never changes which definition wins for another name, so no hidden fallback can appear.

An environment rule also allows the repository without an environment, because what is visible there is a subset of what is visible in the environment.

The context is the caller's claim (ADR 0017): it only chooses among the contexts its rules allow. Every job a runner runs can read anything the runner's rules allow. Use one identity per trust boundary, never one shared by repositories that must not read each other's values. OIDC in M6 binds the context to verified claims.

### Protected environments

`serafd env protect --repo R --env E` marks an environment as protected; production environments should be. Protection is stored by name, so an environment can be protected before it exists. New environments are not protected.

- A rule with `*` in it reaches a protected environment only if the rule is marked `--allow-protected`.
- For a runner, a rule that names R/E exactly reaches it.
- For a personal identity, a rule reaches it only if the rule is marked `--allow-protected`.

That is how personal identities stay out of production by default.

### API

Three services in `proto/seraf/v1`:
- `EnrollmentService.Enroll`, the only method accepted without a client certificate (ADR 0003). Every other path, unknown ones included, needs one.
- `VariableService`:
  - `GetVariable`: one name, optionally an older version of the winning definition;
  - `ListVariables`: values, optionally only some names, and secured values only when asked for;
  - `ListVariableNames`: names, scopes and versions; its message type has no value field.
- `IdentityService`:
  - `Renew`;
  - `GetStatus`: the caller's identity, certificate and rules, and the server's version;
  - `Unenroll`: the caller revokes its own certificates.

`Enroll` and `Renew` answers carry the issued certificate and, as a list, every CA certificate the client must trust. A CA rollover later then needs no protocol change.

Every request carries the client's release version and API revision in its metadata, and every response carries the server's. The API revision is an integer, 1 in M2, raised only by a change that breaks older clients. The server refuses clients below its minimum revision; the client refuses servers below its own. Release versions are shown and logged but never compared, so runners and the server can be upgraded at different times unless a release note says otherwise.

| Situation | Code | Reason | `seraf` exits |
|---|---|---|---|
| Variable or version not found in an allowed context | `NOT_FOUND` | `not-found` | 2 |
| Context not allowed | `PERMISSION_DENIED` | `context-denied` | 3 |
| Personal identity too close to its expiry to renew | `PERMISSION_DENIED` | `reenrollment-required` | 3 |
| No client certificate | `UNAUTHENTICATED` | `no-certificate` | 3 |
| Certificate the server has no record of | `UNAUTHENTICATED` | `unknown-certificate` | 3 |
| Identity or certificate revoked | `UNAUTHENTICATED` | `revoked` | 3 |
| Replaced certificate used after its grace period | `UNAUTHENTICATED` | `superseded` | 3 |
| Identity expired | `UNAUTHENTICATED` | `identity-expired` | 3 |
| Wrong, expired or used enrollment token | `UNAUTHENTICATED` | `enrollment-refused` | 3 |
| Malformed request; CSR refused; renewal with the same key | `INVALID_ARGUMENT` | `bad-request`, `csr-refused`, `same-key` | 1 |
| API revision too old | `FAILED_PRECONDITION` | `client-too-old` | 5 |
| Store sealed during the request | `UNAVAILABLE` | `sealed` | 4 |
| Enrollment rate limit | `RESOURCE_EXHAUSTED` | `rate-limited` | 4 |
| Answer too large | `RESOURCE_EXHAUSTED` | `too-large` | 1 |
| Job token malformed or not valid yet; signature, issuer or audience wrong (ADR 0027) | `UNAUTHENTICATED` | `bad-token` | 3 |
| Job token expired or too old (ADR 0027) | `UNAUTHENTICATED` | `token-expired` | 3 |
| No trust policy fits the job token, or the call is not open to job tokens (ADR 0027) | `PERMISSION_DENIED` | `no-trust` | 3 |
| Request names another repository or environment than the job token (ADR 0027) | `PERMISSION_DENIED` | `context-mismatch` | 3 |
| No current keys of the token's issuer (ADR 0027) | `UNAVAILABLE` | `issuer-unavailable` | 4 |
| Client certificate and job token together (ADR 0027) | `INVALID_ARGUMENT` | `two-credentials` | 1 |
| Access data failed its integrity check | `INTERNAL` | `access-integrity` | 1 |
| Any other internal error | `INTERNAL` | `internal` | 1 |

An expired client certificate never reaches gRPC: the TLS handshake refuses it, and `seraf` checks its own certificate before it connects.

Limits:
- A request is at most 64 KiB, a CSR at most 4 KiB, and a request asks for at most 256 names.
- A `ListVariables` answer carries at most 4 MiB of values.
- At most 128 connections, and 16 streams per connection.
- 10 seconds for the TLS handshake and 30 for a request.
- No compression.
- `Enroll` accepts 3 calls a minute from one source (an IPv4 address or an IPv6 /56), checked first, and 10 calls a minute in total.
- `Renew` accepts a burst of 3, then 6 calls an hour, for each identity.

Enrolled identities can still use up these limits; denial of service by them stays out of scope (SECURITY.md).

### Errors say what to do next

Every refusal or error that a person can see says what happened and what to do next, in one line: `server sealed: ask an operator to run serafd unseal`. This holds for `seraf` output, gRPC status messages, serafd's log and the serafd commands, the M1 commands included. The next step names a command that exists, or who to ask.

A message never contains a variable's value, an enrollment token or key material. It never tells a caller something its rules do not let it see:
- A context outside the caller's rules gets one answer. It is the same whether or not the repository, the environment or the variable exists, and the decision is made before any lookup.
- Inside an allowed context, "not found" is a normal answer.
- When the reason for a refusal is something the caller must not learn, for example that an environment is protected, the reason goes only to the server log and the audit log. There the operator who can fix it reads it.
- Enrollment failures get one answer for wrong, expired and used tokens (ADR 0018); the log says which.

gRPC errors carry a fixed reason in the `seraf-reason` trailer. `seraf` prints its own message for each reason, with steps that name its own commands, and the server's message for reasons it does not know. Internal errors carry a random error id, logged with the details, so an operator can find them while the client sees no details. The messages form one catalogue in the code, and tests check that every message has a next step and that none contains a value.

### TLS

Both ends use rustls with TLS 1.3 only, ALPN `h2`, no 0-RTT and no session resumption. aws-lc-rs is the one crypto provider for TLS and certificates in the workspace (ADR 0018). Key exchange offers X25519MLKEM768 first, a hybrid with the post-quantum ML-KEM, and X25519 as the fallback. Traffic recorded today stays protected if X25519 is broken later.

The CA and the server use ECDSA P-384, and the CA signs with SHA-384 (ADR 0018). A client key is P-384 by default. P-256 is also accepted, for keys held in a Secure Enclave or a TPM. Both ends verify only those algorithms:
- the server accepts client handshake signatures `ecdsa_secp384r1_sha384` and `ecdsa_secp256r1_sha256`, each only from a key on its own curve;
- certificate chains on both ends must be signed with ECDSA P-384 and SHA-384;
- the server signs its handshake with `ecdsa_secp384r1_sha384`, and clients accept nothing else.

Anything else fails the handshake. Fewer algorithms leave less code reachable before authentication, and nothing to downgrade to.

The server accepts a client certificate signed by an active or next CA, or none, so that `Enroll` works. Every other method requires one.

The server's key and certificate exist only in memory (ADR 0018). At every unseal, the CA issues a 30-day certificate covering the names given with `serafd serve --server-name` (DNS names or IP addresses; repeatable), plus localhost, 127.0.0.1 and ::1. serafd replaces it when a third of its lifetime is left. Clients check that the name they connect to is in it. Without `--server-name`, only clients on the same host can connect, and serafd warns at start.

serafd listens on `0.0.0.0:8443` (`--listen` changes it) only while it is unsealed and has a CA. At seal it stops listening and drops the key (ADR 0018). A runner cannot tell a sealed server from a stopped one: both give exit code 4, and the message names both causes.

### Integrity of the access data

The rows that decide who reads what are not secret, but anyone who can change them can give themselves access. A MAC protects them against someone who can write to the volume. This extends ADR 0015, which binds each value to its place. The protected rows are those of the CAs, identities, access rules, protected environments, certificate records and enrollment-token records.

**Key.** The access key is bytes 0–31 of BLAKE2b-512(key = master key, message = lp8("seraf/access-mac-key") | 0x01), the derivation of ADR 0016. It exists only while the store is unsealed. It is never stored and is used for nothing else.

**Row MAC.** Every protected row carries a MAC, keyed BLAKE2b with a 32-byte output:

    row_mac = BLAKE2b-256(key = access key,
                          lp8("seraf/access-row") | 0x01 | table (u8) | primary key
                          | every other column except the MAC and last_seen_at)

It binds the row to its table and its key. A row cannot be forged, edited, moved to another table or given another key.

**Set MAC.** A row MAC cannot tell that a row was deleted, or that a row was replaced by an older copy of itself, such as an identity from before its revocation. So one more MAC covers the whole set, with a counter:

    set_mac = BLAKE2b-256(key = access key,
                          lp8("seraf/access-set") | 0x01 | generation (u64)
                          | for each table with rows, in table order:
                            table (u8) | row count (u32) | its row MACs, sorted bytewise)

It is stored with the generation in a one-row table. Every change of the access data increases the generation and rewrites the set MAC in the same transaction.

**Use.** At unseal, serafd checks every row MAC and the set MAC and keeps the verified access data in memory. Every decision is made from that copy. A change is written to the database and the copy together. It is refused if the database's generation or set MAC no longer match the copy. Rows changed behind serafd's back while it runs therefore have no effect. The next unseal detects them, with one exception: a complete older copy passes the check (see "Limits"). While serafd runs, `serafd access verify` and an unsealed `serafd backup` detect what SQLite reads from the file. That can lag behind, because SQLite caches pages. A change detects only a changed generation or set MAC.

**Failure.** If a check fails, unseal still succeeds, so the operator can work. Then:
- the runner API answers every call with `access-integrity`;
- enrollment is refused, and so is every access command except the three below;
- `serafd status` reports the failure;
- the log names each failing row.

The operator runs `serafd access verify` to see what failed, then one of:
- `serafd access accept --generation N --fingerprint F`, after reviewing the data, accepts it as it is. `access verify` prints both values; the fingerprint is a MAC over the rows as stored, so `accept` takes exactly the data that was reviewed;
- `serafd access reset` deletes all identities, rules, protections, and certificate and token records. The CA and the variables are kept, and every machine enrolls again.

Both are audited. A row that fails is never used, and nothing gets a new MAC without an operator's command.

**Limits.** A complete rollback passes the check: all protected tables and the set MAC taken from the same older copy. It can bring back a revoked identity or a removed rule. Nothing on the volume can prove freshness, which is why ADR 0015 accepts rollbacks too. A rollback shows up in two places outside the volume:
- runners whose newer certificates the server no longer knows;
- a generation lower than the last one in the container log, where serafd logs it at every unseal and change.

A running server that notices a complete older copy refuses it, and `serafd access verify` reports it as not the data verified last. The refusal did not survive a restart; [ADR 0029](0029-remember-a-refused-older-copy.md) narrows this limit (see the amendment of 2026-12-20).

After restoring a backup, revoke again whatever was revoked since the backup was taken.

Deleting all access data, the CA included, is not prevented either. It closes the runner API until `serafd ca init`, and every machine enrolls again.

The audit log and an identity's last-seen time stay outside the MAC.

### Storage

One migration adds the tables `certificate_authorities`, `identities`, `access_rules`, `protected_environments`, `certificates`, `enrollment_tokens` and `access_integrity`. No existing table changes. Rules and protections store repository and environment names, not ids, so they can name what does not exist yet.

The CA's private key is stored as an encrypted value in the format of ADR 0015, with the context `lp8("ca-key") | ca_id (u32)`. Its certificate is stored in plain text. `serafd init` creates the CA in the same transaction as the keystore, and a store created before M2 gets one with `serafd ca init`. A missing CA is never created at unseal.

The enrollment-token key is bytes 0–31 of BLAKE2b-512(key = master key, message = lp8("seraf/enrollment-token-key") | 0x01) (ADR 0018). The store hands it to serafd only while unsealed.

Certificate and token records are deleted 7 days after they expire, at the next change of the access data.

### Audit

Actors:
- `container` for control-socket commands;
- `identity:NAME` for runner API calls;
- `anonymous` for enrollment attempts whose token the server does not know.

Entries from the runner API name the peer address and the certificate serial. Entries for access changes end with the new generation.

| Action | Recorded when |
|---|---|
| `ca.create` | a CA is created |
| `identity.create`, `identity.delete` | an identity is added or removed |
| `identity.revoke`, `identity.unenroll` | the operator revokes an identity, or it unenrolls itself |
| `identity.enroll` | a token is used; failed attempts are recorded as `denied` with the exact reason |
| `certificate.renew` | `Renew` issues a certificate |
| `certificate.reuse` | a replaced certificate is used or renewed after its grace period (`denied`) |
| `rule.add`, `rule.remove` | a rule changes |
| `token.create` | a token is created (its id, never the token) |
| `environment.protect`, `environment.unprotect` | protection changes |
| `variable.read` | an answer carries at least one secured value: the context, and each secured name with its scope and version |
| `access.denied` | a context is refused, with the exact reason |
| `access.accept`, `access.reset` | the operator recovers from an integrity failure |

A secured value is sent only after its audit entry has been committed. Answers with only plain values go to the container log, not the audit log. Every change shares a transaction with its entry, as in ADR 0016. `access.denied` and `certificate.reuse` are written at most once a minute per identity and reason; the container log has every refusal. For job tokens both logs get at most one line a minute per issuer or job identity and reason, and the number left out is recorded (ADR 0027).

### Administration in M2

The UI comes in M4. Until then operators use the control socket, protocol version 4:

| Command | Does |
|---|---|
| `serafd serve [--listen ADDR] [--server-name NAME ...]` | sets the runner API's address (default `0.0.0.0:8443`) and the names in its certificate |
| `serafd ca init`, `serafd ca show` | creates the CA in a store from before M2; shows the CA's pin and expiry |
| `serafd identity add NAME [--personal]` | creates a runner identity, or a personal one |
| `serafd identity ls` | lists identities with kind, status, enrollment time, certificate expiry and last seen |
| `serafd identity revoke NAME` | revokes it with all its certificates and its unused token; its rules stay |
| `serafd identity rm NAME` | deletes it with its rules, certificates and token |
| `serafd rule add NAME (--global \| (--repo SLUG \| --any-repo) [--env NAME \| --any-env] [--allow-protected])` | adds a rule |
| `serafd rule ls [NAME]`, `serafd rule rm NAME ...` | lists or removes rules |
| `serafd token create NAME [--ttl DURATION] [--quiet]` | prints a one-time token, its expiry, the CA pin and an example `seraf enroll` line |
| `serafd env protect\|unprotect --repo SLUG --env NAME`, `serafd env ls` | manages protected environments |
| `serafd access verify`, `serafd access accept --generation N --fingerprint F`, `serafd access reset` | recover from an integrity failure |

`serafd status` also shows the CA, whether the runner API is listening, and the state and generation of the access data.

### The `seraf` CLI

`seraf` is its own binary (ADR 0002) with the commands `enroll`, `get`, `run`, `export`, `ls`, `status`, `renew` and `unenroll`.

It finds the context as ADR 0017 says. Flags and `SERAF_REPO`/`SERAF_ENV` set each field separately. A detected platform preset and `client.toml` each give a whole context: a preset that finds no environment means no environment, not the one in `client.toml`. The GitHub Actions preset uses the part of `GITHUB_REPOSITORY` after the `/` as the slug.

Files. Run as root, `seraf enroll --owner USER` writes to `/etc/seraf/`, owned by USER, the account jobs run as. Otherwise it writes to `~/.config/seraf/`. `--config-dir` and `SERAF_CONFIG_DIR` point elsewhere. The directory has mode 0700.
- `client.toml`: the server's address and an optional default repository and environment. Nothing secret.
- `ca.pem`: the CA certificates from the last `Enroll` or `Renew` answer.
- `credentials.pem`: the private key and the certificate in one file, mode 0600, so that renewal replaces both with one atomic rename. `seraf` refuses it if another user owns it or others can read it.

`seraf enroll` generates a P-384 key unless `--key-type p256` is given. Before writing anything, it checks that:
- the CA it pinned is among the returned CA certificates;
- the certificate is for its key;
- the certificate verifies against them.

The key is not encrypted on disk. Runners are unattended; a laptop relies on disk encryption, the 7-day lifetime and revocation. Keeping the key away from jobs, with an agent or a hardware key store, is a later option; the server already accepts the P-256 keys such stores hold.

- `seraf get NAME [--version N]` writes the value to standard output exactly as stored. It refuses to write a secured value to a terminal unless `--reveal` is given.
- `seraf run [--only A,B] [--prefix P] -- CMD ...` fetches only the names it needs, puts them in the environment and replaces itself with CMD (`exec`).
  - Once CMD has started, the exit code is CMD's. If CMD cannot be started, it is 126 or 127.
  - It refuses names that change how the loader, shells and common language runtimes start. These are `PATH`, `IFS`, `BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `PROMPT_COMMAND`, and names starting with `LD_`, `DYLD_` or `SERAF_`; the 2026-12-17 amendment extends the list. The list cannot be complete.
  - With `--only`, a missing name exits 2.
- `seraf export [--format shell|json] [--include-secured] [--only ...] [--prefix P]` writes to standard output only; there is no option to write a file.
  - `shell` prints `export NAME='value'` lines for `eval` and refuses the names `run` refuses. `json` prints one object.
  - Secured values are left out unless `--include-secured` is given, and are never written to a terminal.
  - There is no dotenv format, because a dotenv file is a file.
- `seraf ls` lists names, scopes, versions and the secured flag. It never fetches values.
- `seraf status` shows:
  - the server, both versions and the identity;
  - the certificate's key type, expiry and renewal date;
  - the CA pins and the rules;
  - the context, with where each part came from.
- `seraf renew [--force]` renews as described above. `seraf unenroll` revokes the identity's certificates on the server and deletes the local files.

So ADR 0010 still holds: `seraf` never writes a value to a file or an argument. The documentation keeps recommending `seraf run`, pipes and process substitution.

Exit codes extend ADR 0010:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | any other error |
| 2 | not found |
| 3 | denied, not enrolled, or a certificate that is no longer valid |
| 4 | sealed, unreachable or rate-limited |
| 5 | incompatible versions |
| 64 | usage error (2 already means not found) |

Failures to connect are retried twice, after one second and after two. With a job token, a read call answered `issuer-unavailable` is retried once on a new connection after 1.5 to 2.5 seconds, within the same 30-second time limit. Nothing else is retried.

### Memory

Decrypted values stay in zeroizing types inside serafd until they are handed to the encoder. Generated messages that carry a value or a token (`Variable`, `EnrollRequest`) zeroize their strings when dropped and show neither in `Debug`. serafd holds an enrollment token's text only while it answers `token create`, in zeroizing buffers, and never logs it. The buffers of HTTP/2, TLS and gRPC are not zeroized; the memory of a running server is out of scope (ADR 0015).

`seraf` sets umask 077 and `RLIMIT_CORE` to 0 and, on Linux, makes itself non-dumpable, as serafd does. It keeps values in zeroizing buffers and writes them to the file descriptor directly, not through the buffered standard output. It does not lock memory: it lives for milliseconds, and runner hosts should run without swap.

### Threats

| Attacker | Prevented | Not prevented |
|---|---|---|
| A job on a runner | reading contexts outside the runner's rules; reaching protected environments through wildcards; writing anything | reading everything the runner's rules allow, under any claimed context; copying the runner's key |
| A copy of a runner's key | use after revocation; use more than an hour after the real holder's next renewal; a silent takeover: if the copy renews first, the real runner is refused and both sides are audited | reading within the identity's rules until then, up to about 20 days for a runner; keeping access after renewing first, if nobody reads the audit log |
| A stolen laptop | production by default; use more than 30 days after enrollment; use after revocation | reading within its rules until revoked |
| The network | reading or changing traffic; replay (TLS 1.3, no 0-RTT, single-use tokens, CSR proof of possession); posing as the server (pinned CA, server names, key usages); downgrades to other algorithms; later decryption by a quantum computer (hybrid key exchange) | blocking traffic |
| An identity probing names | listing or reading outside its contexts; telling a missing name from a forbidden one outside its rules; learning that an environment is protected | names and values inside its contexts |
| Anyone who can connect | every method but `Enroll` without a certificate; guessing tokens | using up connection and enrollment limits, which keeps jobs, enrollments and runners waiting or refused for as long as it goes on |
| A writer of the volume | adding or widening access; changing, deleting or replaying single rows of the access data, revocations and protections included; changes while serafd runs (ignored, then detected) | rolling all access data back together; deleting everything; editing the audit log |
| A reader of logs and errors | learning values, tokens or keys | learning identity names, contexts, serials and peer addresses |

### Code

- `seraf-core` gains the identity types and `Context`.
- `seraf-proto` generates its code at build time with `tonic` and `prost`, reading the `.proto` files with `protox`, so no `protoc` is needed.
- `seraf-store` gets an access module:
  - the tables, the MACs and the verified copy in memory;
  - rule evaluation, and the CA and token-key storage;
  - read methods that take a principal. Each one checks the rules, resolves the variables and writes the audit entry in one call. The runner API uses only these.
- `serafd` runs the runner API on a tokio runtime beside the existing control-socket threads, created after the signals are blocked. Store calls run on blocking threads. `seraf-pki` is used behind one adapter module.
- `seraf` becomes a library with a thin binary, as `serafd` is.

New dependencies:
- gRPC (ADR 0003): `tokio`, `tonic`, `tonic-prost` and `prost`;
- TLS: `rustls` and `tokio-rustls` with aws-lc-rs;
- `tower`, for limits and the authentication layer;
- `protox` and `tonic-prost-build` at build time;
- `toml` and `serde` in the CLI, for `client.toml`;
- `seraf-pki` and its dependencies (ADR 0018).

JSON and shell output are written by hand into zeroizing buffers.

## Consequences

- Runners and laptops authenticate without bearer secrets. Revocation takes effect at the next request.
- A copied key keeps working until it is revoked, or until an hour after the real holder's next renewal. If the copy renews first, the real runner is refused. The audit log shows it, but nothing is revoked automatically (ADR 0018).
- A machine cloned with its credentials (a VM snapshot, a golden image) splits at the next renewal: the first to renew keeps working, the other is refused. Enroll each machine at first boot, and never put credentials into an image.
- A personal identity enrolls again at least every 30 days.
- Production is protected only once it is marked: until an operator protects an environment, wildcard rules and personal identities reach it like any other.
- Global variables need an explicit rule; no other rule implies them.
- Runners on other hosts need `serafd serve --server-name`; a change takes effect at the next unseal.
- Enrollment and revocation happen from the container until the UI exists. `seraf enroll` does not install a renewal timer; the documentation ships systemd units.
- A sealed server and a stopped server look the same to a runner.
- A failed integrity check stops the runner API until an operator accepts or resets the access data. A rollback of the whole database can bring back a revoked identity; it shows as unknown certificates and a lower generation in the log.
- Every job that reads secured values adds an audit entry. Retention is decided together with the hash chain of ADR 0016.
- Master-key rotation (`serafd rekey`, M3) must re-wrap the CA key and recompute every access MAC, and it invalidates unused enrollment tokens.
- aws-lc-rs is built into serafd and `seraf`: the image builds it for x86_64 and arm64 musl, and every CLI release target (ADR 0011) must build it too.
- Only ECDSA P-384 and P-256 client keys work. RSA and Ed25519 keys cannot enroll.
- Error messages are fixed text with a next step. The reasons in `seraf-reason` are interface; the wording is not.
- The `.proto` files change incompatibly (a `Context` message and new methods). Nothing has been released.
- The CLI's exit codes, flags and file layout are public interface and follow SemVer.
- Port 8443, `EXPOSE 8443` and `-p 8443:8443` are unchanged.

## Amendments

- 2026-12-16: `access accept` also takes the fingerprint that `access verify` prints. While the check fails, the stored generation is not authenticated, so someone with write access to the volume could change rows after the review and keep the same generation. The fingerprint is a MAC over the rows as stored and cannot be computed without the master key, so `accept` now takes exactly the data that was reviewed. `accept` is refused unless the check has failed, and `reset` keeps only CA rows that passed their check.
- 2026-12-17: `Renew` is limited for each identity (a burst of 3, then 6 an hour), and `Enroll` also has a limit of 3 a minute for each source, checked before the total. Without the first, one enrolled identity could renew in a loop, each call signing a certificate and rewriting the access data, and slow the API for every runner. Without the second, one address could use up the total and block every enrollment. When a renewal is retried from the previous certificate, the unused successor is now deleted instead of kept as revoked, so retries do not add rows.
- 2026-12-17: `seraf` checks the owner and mode of `ca.pem`, `client.toml` and their directory, not only of `credentials.pem`. Each must belong to the user running `seraf` or to root and must not be writable by group or others; otherwise `seraf` refuses with a message that names the `chmod` or `chown` to run. Another local user who could change these files could make `seraf` trust their own CA and server and hand forged values to a job.
- 2026-12-17: `seraf run` and the shell format of `seraf export` refuse more names, and the guarantee is worded more carefully. The list cannot be complete, so the ADR no longer claims that setting a variable can never run code on a runner. It refuses names that change how the loader, shells and common language runtimes start. Anyone who can write a variable that a job reads can influence that job, so write access to variables must be granted accordingly. Added to the list: the shell prompts `PS0` to `PS3`, `PROMPT` to `PROMPT4`, `RPROMPT`, `RPROMPT2`; `NODE_OPTIONS`, `PERL5OPT`, `PERL5LIB`, `PERL5DB`, `PERLLIB`, `RUBYOPT`, `RUBYLIB`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONWARNINGS`, `PYTHONHOME`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`; `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_PROXY_COMMAND`, `GIT_EXTERNAL_DIFF` and every name starting with `GIT_CONFIG`; `EDITOR`, `VISUAL`, `PAGER`, `GIT_PAGER`, `LESSOPEN`, `LESSCLOSE`, `BROWSER`, `GCONV_PATH`, `HOSTALIASES`, `ZDOTDIR`. `--format json` only prints data and refuses nothing. The command that `seraf run` starts gets the umask `seraf` was started with, not the 077 that `seraf` uses for itself; core dumps stay off (limit 0, soft and hard).
- 2026-12-17: macOS. `seraf` builds and runs on macOS with no code change in the file checks. Memory: the umask and the core limit are as on Linux; `PR_SET_DUMPABLE` has no equivalent (`PT_DENY_ATTACH` needs `unsafe` code and is easy to bypass), so the release binary is signed with the hardened runtime (`--options runtime`). With System Integrity Protection on, that stops a debugger from a non-root process and dyld ignores `DYLD_*` injection. This is defence in depth, as `PR_SET_DUMPABLE` is: a process of the same user can still read `credentials.pem`, which this ADR accepts. Paths are the same as on Linux: `/etc/seraf` (the real path is `/private/etc/seraf`, and `/private/etc` belongs to root) and `~/.config/seraf`. Root refuses directories that a user owns, such as Homebrew's, and the error says to use `/etc/seraf`. Renewal with launchd is documentation only, as with systemd: a LaunchDaemon with `UserName` for a runner and a LaunchAgent for a laptop; `seraf enroll` installs nothing. ACLs are not checked: they do not show in the mode bits, only the owner or root can add one, and reading them needs FFI. macOS always encrypts swap, so the advice to run without swap is for Linux.
- 2026-12-17 (ADR 0022): rekey, backup and restore.
  - **Rekey.** `serafd rekey` verifies the access data under the old key, then in one transaction re-seals the CA key blobs, recomputes every row MAC and the set MAC under the new key, and writes generation + 1. It refuses unless the access data is verified. Unused enrollment tokens are deleted, because the token secret is not stored and its verifier cannot be recomputed; used rows are kept. Create new tokens afterwards with `serafd token create`. The runner API listener is not cycled: the server key and the CA key in memory stay valid, so no runner is disconnected, nobody enrolls again, and the pin is unchanged. Runner calls wait while the rekey runs, then succeed.
  - **Restore.** `serafd restore` sets the set MAC to 32 zero bytes. The next unseal fails the access check, so the runner API stays closed and enrollment is refused until the operator runs `serafd access verify` and then `serafd access accept --generation N --fingerprint F`. The integrity report says that the data was restored from a backup, and that `accept` is the way out after a review; if the operator did not run a restore, `access reset` is still the safer choice. This replaces "revoke again what was revoked" as a note only: the review is now forced.
  - **Status.** `serafd status` and the unseal log line show the time of the last access change next to the generation. This helps the rollback check under "Limits".
  - **Backups** contain the access data with its MACs. A backup from before a rekey fails the check under the new key.
- 2026-12-17: the TLS handshake timeout is 5 seconds, not the 10 seconds under "Limits". The code has always used 5 (`handshake_timeout` in `crates/serafd/src/api/mod.rs`), and a shorter time leaves less for a client that opens connections and does nothing. The 30 second request timeout is unchanged.

- 2026-12-18 ([ADR 0024](0024-variable-expiry-disable-and-notifications.md)): variable lifecycle. `variable_lifecycle` is table 7 of the row and set MACs. A disabled or expired definition hides its name at its own and every broader scope, and answers "not found" like a missing name. `access reset` keeps lifecycle rows that pass and disables the ones that fail. `VariableInfo.expires_at` and `reports_expiry` are added, and `seraf ls --expiring` uses them.

- 2026-12-18 (ADR 0023): the CA rollover.
  - **Trust.** The server accepts a client certificate from the active CA or from a retired CA, only together with a certificate record that names that CA, and the issuer must match the record. A next CA is not trusted for client certificates, because it has signed nothing. This narrows "active or next" to "active or retired".
  - **The bundle.** `Enroll` and `Renew` return the active and the next CA. A retired CA is never in the bundle, so runners drop it at their first renewal after activation. `seraf` keeps `ca.pem` only if the new bundle keeps at least one CA that it already trusts.
  - **Records.** A new certificate record names the active CA. A request in flight across activation fails its transaction, and the client renews again at its next run.
  - **`pending`** also covers identities that must enroll again after `serafd ca replace`.
  - **Listener.** Every change of the CAs restarts the runner API cycle: open connections end, and clients retry.

- 2026-12-19 (v0.5.0): limits on requests in progress, and a retry hint.
  - **Per identity.** At most 16 requests in progress from one identity (a quarter of the 64 in total), counted by the identity id in the verified client certificate. A request waits up to 10 seconds for a place, holding no shared permit, then is refused with `RESOURCE_EXHAUSTED`. A request that is cancelled or times out keeps its place until its store work has ended, because that work cannot be cancelled and would otherwise queue up without limit. `Enroll` is not affected.
  - **New reason `too-many-requests`**, exit code 4, instead of `rate-limited`. A client from before this change prints the enrollment text for every `rate-limited` answer, which would be wrong here. For a reason it does not know it prints the server's own message, which is right. The server sends no wait, because nobody knows when the identity's other requests end.
  - **`seraf-retry-after`.** Every `rate-limited` answer carries this trailer: the seconds to wait, whole, rounded up, at least 1. A client that does not know it ignores it. It is additive and does not change the proto files.
- 2026-12-19 (v0.5.0): the `Enroll` limits are configurable. `serafd serve --enroll-limit N` sets the total a minute (1 to 600) and `--enroll-limit-per-source N` the limit for one IPv4 address or IPv6 /56 (1 to 60); a value outside is refused at start. The defaults stay 10 and 3, the burst equals the limit, and the answers to clients do not change. Many machines that enroll from behind one NAT address would otherwise share the limit of 3; a limit per source above the total is allowed, and the total still applies. The limits survive a seal and unseal, and the warnings name the configured number and the option to raise.
- 2026-12-20 ([ADR 0029](0029-remember-a-refused-older-copy.md)): a refusal now survives a seal and a restart. The known limit that a seal or restart accepts an older signed copy is narrowed: when the running server refuses the data, it saves the finding in `seraf.db-access-refused` beside the database, and the next unseal refuses again until `access accept` or `access reset`. It still holds only if the server noticed the change and the file was not deleted while the server was stopped; an attacker who replaces the whole volume or swaps the data while the server is stopped is not stopped. `access reset` after a restart now disables older lifecycle rows and deletes CAs that are not in the file.
- 2026-12-20 ([ADR 0027](0027-oidc-job-tokens.md)): the wire additions for job tokens, all optional, so older clients and servers still read each other's messages and the API revision stays 1. Request metadata `seraf-id-token` carries the job token (at most 8 KiB, sensitive), instead of a client certificate. `Context.environment_from_token` (field 3) says that a caller with a job token named no environment and wants the one from the token; it is ignored for callers with a certificate. `IDENTITY_KIND_JOB = 3` and `GetStatusResponse.job_token` (field 8, message `JobTokenStatus`: issuer, valid until, repository, environment) describe such a caller; the certificate fields stay empty. The trailer `seraf-identity` names the job identity in a `too-many-requests` answer. The six reasons above are new. A server of this version does not send or accept any of it yet.
- 2026-12-20: the access data has a limit of 20,000 rows over all its tables (at most 16 CAs and 16 job-token issuers besides). A change that adds rows beyond it is refused with a text that says what to delete; a change that deletes or tidies always works. The log warns at 10,000 rows and at start. Above the limit nothing is read, the runner API refuses, and `access reset` or a restore is the way on. An identity keeps at most 10 replaced certificate records: a renewal deletes the oldest ones beyond that. A certificate of ours without a record, for an identity that has at least 10 replaced or revoked records that end no earlier, is refused as a replaced one and writes the same audit entry. `access verify` lists at most 200 rows of each list and prints no fingerprint then; `access verify --all` lists every row in pages and stops if the data changes meanwhile. A row that cannot be read is named in the list and counts as failed; a cell over its size limit is not read.
- 2026-12-22 (v0.6.0): with a job token, `seraf` retries a read call once after `issuer-unavailable`, after 1.5 to 2.5 seconds, so that a short gap in the issuer's keys does not fail a job. If the retry fails, the exit code and the text are the same as before, except when the secure connection to the server fails: then that error is shown.
- 2026-12-22: a connection that the server closes after the TLS handshake but before it sends anything counts as a failure to connect and is retried like one; `seraf` sends nothing until the server's first bytes, waiting up to 10 seconds for them. The server keeps a connection without a free place waiting for up to 5 seconds, then closes it.
- 2026-12-26 ([ADR 0027](0027-oidc-job-tokens.md)): connections without a client certificate. Jobs with a token use them too, so their limits change once a job-token issuer is set up.
  - **Small pool.** Without an issuer 16 connections, at most 4 from one source, as before. With one, 64 and at most 16 from one source (an IPv4 address or an IPv6 /56). Adding or removing an issuer counts for new connections at once.
  - **No free place.** The connection waits up to 5 seconds, keeping its place among the 256 handshakes, then is dropped with a log line. The server sends nothing on it before it has a place, so a client can tell a dropped connection from a served one. The same holds for a connection with a certificate that waits for one of the 128.
  - **Lifetime.** 10 seconds instead of 30, and 30 seconds once an `Enroll` on it has passed both enrollment limits.
  - **Accepted token.** The connection moves to the 128 connections and frees its small place. Job connections never take more than 64 of the 128. One that finds no free place there stays in the small pool and is still served. A moved connection ends when its token expires, counted with the issuer's clock skew as in the token check, and after one hour at the latest. A later token on it does not extend it, and every request is still checked on its own.
  - **Memory.** The HTTP/2 receive windows are fixed at 128 KiB for a stream and 256 KiB for a connection, instead of 1 MiB each. A request is at most 64 KiB.
  - **Not prevented:** anyone who can connect can use up these limits and so hold up jobs, enrollments and runners. A firewall in front of the port limits who can. Failed tokens never block an address.
- 2026-12-26: a limit for each source on handshakes in progress. One source (an IPv4 address or an IPv6 /56) can have at most 128 of the 256. A connection above that is closed at once, as when all 256 are taken, and `seraf` tries again. Many runners can share one address, so the limit is half of all and not lower. Two sources can still take all 256 together. The lines in the log about this limit, about a full pool and about a connection that found no free place, with or without a client certificate, each have a limit of their own, so that many lines of one kind do not hide another kind. The line about this limit comes once a minute for each source, for at most 64 sources a minute.
- 2026-12-26: two limits that keep memory use lower. A connection carries at most 4 requests at the same time (HTTP/2 concurrent streams), not 16; a further one waits until one of them ends, or is refused if the client does not know the limit yet. During a passphrase change, a rekey, a recovery key rotation or a recovery of an unsealed store no new connection is accepted: before the first key derivation the listener stops accepting and waits until no handshake is in progress and no connection without a client certificate is open, for at most 5 seconds, then goes on anyway. It accepts again after the last derivation, also after an error. New connections wait in the system's queue meanwhile; open connections go on. A stop of the server ends the wait. An unseal does not need this, because the port is closed while the store is sealed.
- 2026-12-26: lists are read one name after the other and written straight into the answer. Reading stops as soon as a list is larger than an answer may be. A list refused for that has no `variable.read` entry, because no value leaves the server; a list that is sent has its entry first, as before. A list fails with an error if the rows it reads do not match the table.
