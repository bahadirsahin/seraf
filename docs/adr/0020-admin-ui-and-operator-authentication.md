# 20. Admin UI and operator authentication

- Status: Accepted (amends ADR 0007); amended by [ADR 0022](0022-master-key-rotation-backup-and-restore.md) and [ADR 0025](0025-merge-editor-and-viewer-into-one-user-role.md) (role table superseded)
- Date: 2026-12-16

## Context

ADR 0007 serves the admin UI from `serafd` with axum, askama and htmx behind an SSH tunnel. ADR 0006 creates users only from inside the container, with a temporary password and TOTP set up at first sign-in. This ADR fixes how the UI is reached and how operators sign in: the listener, accounts, the first sign-in, the formats of passwords, TOTP keys and recovery codes, sessions, browser defenses, rate limits, roles and audit events. Most of these are expensive to change once accounts and authenticators exist.

Attackers considered, besides those of ADR 0015:
- **Anyone who can connect to the UI socket:** SSH tunnel accounts and other members of the socket's group on the host.
- **Other users and processes on the operator's computer.** Browsers cannot use Unix sockets, so the local end of the tunnel is a loopback TCP port that every local user and process can reach.
- **Other origins in the operator's browser**, above all other servers on `localhost`. Cookies ignore ports, and `http://localhost:3000` and `http://localhost:8090` are the same site. So `SameSite` does not separate them, and a cookie for `localhost` is sent to every local port.
- **Someone holding a session cookie** obtained in one of these ways.

Root on the host and the memory of the running server stay out of scope (SECURITY.md).

## Decision

### Listener

The UI listens only on a Unix socket, `/run/serafd-ui/ui.sock` in the container, in a directory bind-mounted from the host at the same path, so the host socket is `/run/serafd-ui/ui.sock` too. There is no TCP port; this replaces ADR 0007's `127.0.0.1:9443`. Operators run `ssh -N -L 127.0.0.1:<port>:/run/serafd-ui/ui.sock <tunnel account>@<host>`. They then open `http://seraf.localhost:<port>` where the browser resolves it (Chrome, Firefox, Safari on recent macOS), or `http://127.0.0.1:<port>`.

- serafd refuses to start unless the socket directory is a real directory owned by its user, with no access for others and no group write. The intended mode is `2710`: the setgid bit gives the socket the directory's group (the host group of tunnel accounts). serafd sets the socket to `0660` after binding. A stale socket is replaced; a live one or a non-socket is refused, as for the control socket.
- The peer's uid (`SO_PEERCRED`) is the tunnel account sshd forwards for. It is written to audit entries, used as a rate-limit key and bound to sessions. Under user-namespace remapping all peers show one uid, the session's peer-uid binding has no effect, and the rate-limit uses fall back to the global limits. serafd logs a warning at start when the peer uid is the overflow uid.
- sshd cannot restrict which Unix sockets an account may forward to. File permissions are the gate, and tunnel accounts must not be in the `docker` group.
- HTTP is plain between the browser and ssh and between sshd and serafd; SSH encrypts the hop between them. There is no TLS on the socket.

### Opening the UI: `seraf ui`

The `seraf` CLI gets a `ui` subcommand, so that opening the UI is one command: `seraf ui --host <ssh target>`. It needs no credentials and does not contact `serafd`.
- It binds the local TCP port itself (`127.0.0.1:0`, or `--port`), and the same port on `[::1]` because `seraf.localhost` resolves to both, and keeps both for its whole run, so no other local user can take either in a gap. If `[::1]` is taken it picks a new port. It relays at most 64 connections at a time, each ending after 5 minutes idle, and opens `http://seraf.localhost:<port>/` in the default browser (`open` on macOS, `xdg-open` elsewhere) only once serafd answers through the tunnel. It creates a fresh `0700` temporary directory and runs the system `ssh -N -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none -o LogLevel=ERROR -L <private dir>/ui.sock:<socket path> -- <ssh target>` (amended 2026-12-18: connection sharing off, because with `ControlMaster` in the operator's ssh config ssh would hand the forward to a master and exit; and `LogLevel=ERROR`, so the readiness probes do not print an informational "open failed" line each while the socket is missing, while login and host key errors still show). It stops if ssh exits, and an ssh exit with 0 is reported as an error, because the tunnel is gone. `--socket` overrides the remote socket path (default `/run/serafd-ui/ui.sock`), `--port` fixes the local port, and `--no-browser` only prints the address.
- It rejects `--host` values that start with `-`, and `--socket` values that are not an absolute path or contain `:`, `%`, `$`, whitespace or control characters. It is Unix only. The temporary directory is removed at exit.
- It uses the operator's own ssh, config, agent and host-key checks; it handles no credentials and passes none on the command line. Stopping it (Ctrl-C) closes the tunnel.
- If ssh fails or the forwarded socket never accepts a connection, it prints ssh's error and the next step (check the ssh target, or that the UI socket exists on the host).
- The local port is reachable by other users of the operator's machine, like any `ssh -L`; the sign-in, the session cookie and the checks under "Browser defenses" still apply. The command says so in its help.

### Crates and feature gate

- `seraf-auth` contains users, roles, password hashing, temporary passwords, TOTP, recovery codes, sessions, CSRF tokens, rate limits and audit records. It also defines the storage traits `UserStore`, `SessionStore`, `AuditSink` and `AuditReader`.
  - It is synchronous, with an injected clock, and depends on neither `seraf-store` nor axum.
  - In-memory implementations exist for tests. The in-memory session store is also the production one.
- `seraf-web` contains the axum router, askama templates, embedded assets and middleware.
  - It reaches variables through its own `VariableStore` trait, which has no method that returns a secured value.
  - It runs the synchronous traits on blocking threads.
- Later changes add the store side:
  - `seraf-store` implements the `seraf-auth` storage traits, because encrypting credentials needs the master key.
  - `serafd` adapts the store to `VariableStore` and gets a `ui` cargo feature, off by default, that adds the UI socket and the `user` and `sessions` commands.
  - Release images are built without the feature until the UI ships (v0.1.0). Migrations never depend on features.

### Credentials at rest

The store encrypts password hashes (temporary ones included) and TOTP secrets with ADR 0015's value format. A new context kind binds the user id, username, role and field. Someone with the volume learns neither. Someone who can write the volume cannot move them between users or raise a role by editing a column: decryption fails, and so does sign-in. Deleting users and rolling rows back stay possible, as ADR 0015 accepts.

Recovery codes are stored as keyed hashes (see Recovery codes). Sessions live only in memory.

The `disabled` flag is not covered by the credential encryption: someone who can write the volume can clear it. A compromised account therefore needs `serafd user reset` or `serafd user remove`, not only `disable`.

TOTP secrets need the master key, so nobody can sign in while the store is sealed (ADR 0005). The UI then serves only a "sealed" page. Sealing or restarting ends every session.

### Accounts

Usernames match `^[a-z][a-z0-9._-]{0,31}$`. A user has:
- a role;
- a state: `pending_setup`, `recovery_codes_pending` or `active`;
- a `disabled` flag;
- an `auth_epoch`, raised by every change of password, TOTP key, role, `disabled` or by a reset. A session whose epoch differs from its user's is invalid.

Container commands run over the control socket, with actor `container`, and need an unsealed store:
- `user add <name> --role admin|editor|viewer [--expires <duration>]`
- `user list`
- `user reset <name> [--expires]`
- `user role <name> <role>`
- `user disable|enable <name>`
- `user remove <name>`
- `sessions revoke --user <name>|--all`

User ids are never reused (`AUTOINCREMENT`). `user role` re-encrypts the password hash and TOTP key under the new context in the same transaction, because the role is part of it.

`user reset` issues a new temporary password and deletes the password, TOTP key and recovery codes. It covers both a lost password and a lost authenticator. So no account ever exists whose password alone could set up a new authenticator. The UI has no user management.

**Temporary password**
- 24 Crockford base32 characters (120 bits) from the OS random number generator.
- Printed once on the terminal in six groups of four, and read with ADR 0016's rules. Stored as an Argon2id hash.
- Valid for 24 hours, or for `--expires` between 5 minutes and 24 hours.
- Works once: step 1 of the first sign-in marks it used in the store (compare-and-set on a `used` flag). The hash stays, so a later sign-in with it can be checked and gets the "already used" message. If someone else used it first, the real user's sign-in fails and they report it.

### First sign-in

1. The username and temporary password open a **setup session** at the `password` step.
2. The user sets a new password, typed twice. Its hash and a new TOTP key are kept in the session only. The session gets a new token and moves to the `totp` step.
3. The page shows a QR code of the `otpauth://` URI, the key in base32 in groups of four, and the URI. The QR code is an SVG served at `GET /setup/totp/qr.svg` and shown with an `<img>` tag. It is made by the `qrcode` crate (default features off), is sent with `Cache-Control: no-store`, and needs no change to the CSP. A correct code from the app saves the password hash, the TOTP key, the accepted time step and ten recovery-code hashes in one transaction. The same transaction deletes the temporary password, sets the state to `recovery_codes_pending` and raises the epoch. The response shows the ten codes once. New token; step `recovery-codes`.
4. "I have saved them" sets the state to `active`. New token; full session.

Apart from the `used` flag set in step 1, nothing is saved before step 3, and an abandoned setup needs `user reset`. A user in `recovery_codes_pending` signs in with password and TOTP and gets step 4 with a new set. Codes are only ever generated by a POST, never by a page load.

When step 3 raises the epoch, the setup session takes on the new epoch in the same step. A setup session reaches only its current step's pages, sign-out and static files; everything else redirects to the current step. It lasts 10 minutes idle and 20 minutes in total, and never past the temporary password's expiry.

### Sign-in

One form holds the username, the password and a 6-digit code. There is one generic error. The checks run in this order:
1. the global limit;
2. the per-username and per-peer backoff (no hash is computed while waiting);
3. load the user, or use a dummy hash made at start with the same parameters;
4. Argon2id, which always runs;
5. the second factor the user's state requires.

A disabled, expired or already-used account gets a specific message only after every supplied factor is verified. Success resets the username's backoff, issues a session and records the sign-in time.

**Recovery-code sign-in** is a separate form (username, password, recovery code) and works only for `active` accounts. It consumes the code. It opens a setup session at the `totp` step, with the setup-session limits (10 minutes idle, 20 minutes in total). Before reaching the UI, the session must set up a new TOTP key and receives a new set of codes. This sign-in counts as the step-up for this one re-enrollment only; a full session always needs step-up for a new TOTP key. If the user abandons this, the old key and the remaining codes still work.

### Passwords

Passwords follow the same rules as unseal passphrases (ADR 0015): normalized to NFC, no control characters, at most 1024 bytes. They need at least 12 characters, because a TOTP code is always required as well. They must not equal the username, the temporary password or the current password. The temporary password is checked against its hash; its plaintext is never kept in the session. There are no composition rules and no password strength estimator (no zxcvbn).

Hashing is Argon2id v19 with m = 64 MiB, t = 3, p = 1, a 16-byte salt and a 32-byte hash. It is stored as a PHC string (`$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>`).
- This is RFC 9106's second recommended setting, with p = 1. It is separate from the store's KDF: a sign-in costs about 0.2 s, not the unseal's 128 MiB and one second.
- Stored parameters within sanity bounds are accepted. A hash made with older parameters is replaced at the next sign-in.
- Seraf allocates the working memory and zeroizes it.
- One hash runs at a time, with at most four waiting ("busy" otherwise). The UI therefore adds at most 64 MiB to the store's 128 MiB.

### TOTP

RFC 6238 with HMAC-SHA-1, 6 digits, a 30-second step and T0 = 0. These are the only settings every authenticator app supports, and SHA-1's collision weakness does not affect HMAC.
- The key is 160 bits from the OS random number generator.
- Codes for steps t−1, t and t+1 are accepted, compared in constant time.
- The store keeps each user's last accepted step. A code is accepted only if its step is greater, through a compare-and-set, so a code works once even with two concurrent requests.
- A key is saved only after a correct code, and that code's step is recorded. Ten wrong codes in a row during setup replace the pending key.
- The URI is `otpauth://totp/Seraf:<username>?secret=<base32>&issuer=Seraf&algorithm=SHA1&digits=6&period=30`.

It is built on the RustCrypto `hmac` and `sha1` crates and tested against the vectors of RFC 4226 and RFC 6238.

### Recovery codes

- **Format:** ten codes of 16 Crockford base32 characters (80 bits), shown as `XXXX-XXXX-XXXX-XXXX` and read with ADR 0016's rules.
- **Storage:** keyed `BLAKE2b-256` with a subkey of the master key (info `seraf/ui-recovery-code`, derived with the store's existing PRF; see the amendment below) over `0x01 | user id (8 bytes, big-endian) | the 16 characters`. The store computes the hash; `seraf-auth` only generates and formats codes. 80 random bits cannot be guessed offline, so a slow hash would add nothing (the reasoning of ADR 0016). A sign-in also costs one hash instead of ten Argon2 runs. The subkey is derived from the master key for each operation and is not kept, so a recovery-code sign-in needs an unsealed store like every other sign-in.
- **Use:** using a code deletes it. A new set replaces all old codes. New sets are made at setup, after a recovery-code sign-in, or from the account page with step-up.
- The account page shows how many codes are left and warns at three.

### Sessions

- **Token:** 32 bytes from the OS random number generator, base64url without padding. Only the cookie holds it. The server keys sessions by `BLAKE2b-256(lp8("seraf/ui-session") | 0x01 | token)`.
- **Cookie:** `seraf_session=<token>; Path=/; HttpOnly; SameSite=Strict`, without `Domain` or `Max-Age`. Sign-out is a POST and sends `Set-Cookie: seraf_session=; Max-Age=0`.
  - There is no `Secure` attribute and no `__Host-` prefix. Safari refuses `Secure` cookies on `http://localhost`, and on a loopback origin behind SSH the attribute protects nothing.
  - The checks under "Browser defenses" do that work instead.
- **Lifetimes:** 30 minutes idle and 8 hours in total, so a working day needs one sign-in; setup sessions as above. The TOTP code is asked once, at sign-in, not per action. Requests with `Sec-Fetch-Site: same-site` or `cross-site` do not refresh the idle timer.
- **New token and CSRF token** at sign-in, at each setup step, at a password change and at a new TOTP key. Sign-out deletes the session.
- **Ending sessions:** a password change, a new TOTP key, a reset, a role change, or disabling or removing a user raises the epoch and deletes that user's sessions. A change the user makes themselves keeps only the new session.
- **Cookies:** a token the server does not know is never adopted. Sign-in deletes any session the request presented. If several `seraf_session` cookies arrive, each is checked and only one valid session bound to this peer is used.
- **Limits:** at most 5 sessions per user (the oldest is dropped) and 1000 in total.
- Every request re-reads the user (disabled, epoch, state) and requires the peer uid that created the session.

**Step-up** asks for the password and a fresh TOTP code again. It applies only to changes of the operator's own credentials, so that a stolen session cannot take over the account:
- changing the password;
- setting up a new TOTP key;
- new recovery codes.

Everyday actions, including deleting a variable and, later, runner actions, need no step-up; deleting asks the operator to type the variable's key instead. A step-up stays valid for 5 minutes in that session. Five failed attempts end the session.

### Errors tell the next step

Every refusal, in the UI and in `seraf ui`, says what happened and what to do next, without revealing more than the attacker models above allow:
- sealed: "Seraf is sealed. Run `docker exec -it serafd /serafd unseal` on the host.";
- expired or ended session: "Your session expired after 30 minutes without activity. Sign in again." (or "after 8 hours"; or "You were signed out because your password or role changed.");
- failed sign-in: "Invalid username, password or code. Check them and try again." The message never says which part was wrong;
- backoff: "Too many attempts. Try again in `<n>` minutes.";
- missing permission: "Your role (viewer) cannot change variables. Ask an admin.";
- CSRF or origin failure: "This form expired or came from another page. Reload the page and submit again.";
- a POST without `HX-Request` (scripts off, or another client; amended 2026-12-18): "This form is sent by the page's script, and this request came without it. Turn on JavaScript for this page, reload it and submit again.";
- expired temporary password or abandoned setup: "Ask an admin to run `serafd user reset <name>`."

### Browser defenses

Checks on every request:
1. `Host` must be `localhost`, `127.0.0.1`, `[::1]` or end in `.localhost`, with any port. This defeats DNS rebinding. It is checked the same way in the Host header and in the absolute-form request line, and repeated Host headers are rejected.
2. Only GET, HEAD and POST are allowed. GET and HEAD never change state.
3. Every POST must:
   - carry `Origin` equal to `http://` plus the `Host` value;
   - carry `Sec-Fetch-Site: same-origin`, if that header is sent at all;
   - carry `HX-Request: true`. A cross-origin page can only send a custom header after a CORS preflight, which is never answered.
   - have a form body.
4. Every POST with a session must carry `X-CSRF-Token` equal to the session's token: 32 random bytes, compared in constant time.
   - This is a synchronizer token, not a double-submit cookie, because any other local port can set cookies for `localhost`.
   - The token sits in `hx-headers` on `<body>`, and every state-changing form is sent by htmx.
   - A response that rotates the token reloads the full page (`HX-Redirect` or `HX-Refresh`). Old tokens are never accepted.

Every response carries:

    Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
    X-Frame-Options: DENY
    X-Content-Type-Options: nosniff
    Referrer-Policy: same-origin
    Cross-Origin-Opener-Policy: same-origin
    Cross-Origin-Resource-Policy: same-origin
    Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
    Cache-Control: no-store            (static files: no-cache)

- `Referrer-Policy` is `same-origin`, not `no-referrer`: under `no-referrer`, browsers send `Origin: null` with form POSTs, which would fail check 3.
- Sign-out adds `Clear-Site-Data: "cache"`, but not `"cookies"`, which on `localhost` would clear every local app's cookies.
- No HSTS.

**Templates**
- askama escapes all output.
- A test enforces that templates contain no `|safe`, no inline scripts or styles, no `style` attributes, no event-handler attributes and no `hx-on`.
- User data never goes into `hx-*` attributes.

**htmx:** version 2.0.11 (0BSD) is vendored and served from the binary. It is configured through `<meta name="htmx-config">`:
- `allowEval`, `allowScriptTags` and `includeIndicatorStyles` are off;
- `historyCacheSize: 0`, so no copies of pages are kept in local storage;
- `selfRequestsOnly` is on.

**Values and limits**
- Value fields use `autocomplete="off"` and `spellcheck="false"`: enhanced spell-checkers send text to a remote service.
- Secured values are never sent to the browser.
- Limits: 256 KiB per request body, 64 concurrent requests, 30 s per request.

### Rate limits

A Unix socket gives no client address. Failed sign-ins are counted per submitted username (existing or not, in a table of 4096 entries), per peer uid, and globally.
- **Global:** a bucket of 30 attempts, refilled at one every 2 seconds.
- **Per username:** 5 consecutive failures are free; after that, each attempt must wait 2^(n−5) seconds, up to 15 minutes. An attempt during a wait is refused without counting or extending it. Success resets the count. Unknown names behave identically. When the table of 4096 names is full, the entry idle longest and not in backoff is evicted; if none qualifies, new names share one overflow key.
- **Per peer uid:** 10 free failures, then the same growth.
- **Backoff, not lockout:** a lockout would let anyone who reaches the socket lock every admin out. The cap allows about 110 guesses per username per day. Even with the right password, each guess at the code succeeds with probability 3 in a million.
- Recovery-code sign-ins and step-up count the same way. Counters live in memory.
- Attempts refused by a limit are not audited one by one: each limit key records one `ui.login` entry with `reason=rate_limited` per backoff window, with a count.

### Roles

> **Superseded by [ADR 0025](0025-merge-editor-and-viewer-into-one-user-role.md).** The roles are now `user` (the former viewer) and `admin`. The table below is kept for history.

| Permission | viewer | editor | admin |
|---|---|---|---|
| Variable names, metadata and plain values | yes | yes | yes |
| Set and delete variables; make a plain one secured | no | yes | yes |
| Read secured values | no | no | no |
| Audit log | no | no | yes |
| Runners (with the runner API) | no | no | yes |
| Manage users | no | no | no (container only) |
| Own password, TOTP key, recovery codes, sessions | yes | yes | yes |

Access is denied by default:
- every route declares one permission;
- a single function maps roles to permissions;
- a test checks every route for every role.

### Audit

Every POST, successful or denied, and every sign-in attempt is audited. Page loads are not.

- **Actor:** `container`, `user:<name>` or `anonymous`. Failed sign-ins use `anonymous` and name the account only if it exists: an unknown name is often a password typed into the wrong field.
- **Details:** fixed `key=value` texts with the peer uid and the first 8 hex characters of the session id. The session id is the first 8 hex characters of the BLAKE2 key, never the token. Sign-ins and setup also record the user agent, cut to 96 printable characters. Client-supplied values (the user agent) are percent-encoded (everything outside `[A-Za-z0-9._-]`) and written last as `ua=`; no other client-supplied text goes into details.
- **Never recorded:** passwords, temporary passwords, TOTP keys or codes, recovery codes, tokens or values.
- **Transactions:** as in ADR 0016, a change and its entry are written in one transaction, so storage methods that change state take the audit record. Denials are recorded best effort.

| Action | Recorded when |
|---|---|
| `ui.login` | every sign-in attempt (`method=password_totp`, `temporary_password` or `recovery_code`; a reason on denial) |
| `ui.logout` | sign-out |
| `ui.setup.complete` | the password, TOTP key and codes are saved |
| `ui.totp.confirm` | a wrong code during TOTP setup (denied only) |
| `ui.totp.reenroll` | a new TOTP key replaces the old one |
| `ui.recovery_codes.issue` | a new set is created |
| `ui.recovery_codes.confirm` | the user confirms having saved them |
| `ui.password.change` | a user changes their password |
| `ui.reauth` | a step-up attempt |
| `ui.sessions.revoke` | a user signs out their other sessions |
| `ui.request.denied` | a CSRF, origin or permission failure with a session |
| `variable.set`, `variable.delete`, `repository.create`, `environment.create` | as today, with the user as actor |
| `user.add`, `user.reset`, `user.role`, `user.disable`, `user.enable`, `user.remove`, `sessions.revoke` | the container commands |

### Dependencies

- New crates: axum 0.8, tokio, tower, askama 0.16, `qrcode` (default features off) and `hmac` 0.13 and `sha1` 0.11. The last two use the same `digest` 0.11 as the crates already in the tree.
- Base64 uses `base64ct`, already in the tree. RFC 4648 and Crockford base32 are a few lines each.
- No `totp-rs`, no `tower_governor` (it is keyed by IP address), and no cookie or asset-embedding crates.

### Alternatives considered

- **TCP on 127.0.0.1 (ADR 0007):** every process on the host's loopback could connect to it. A socket's file permissions are a real gate.
- **Saving each setup step as it is done:** this leaves accounts whose password alone can set up an authenticator.
- **Sessions in SQLite:** a restart needs the operator anyway, and stored tokens would be one more thing to protect.
- **Double-submit CSRF cookie:** other local ports can overwrite it.
- **Argon2id for recovery codes:** ten slow hashes per attempt, for no gain at 80 bits.
- **`totp-rs`:** more dependencies, for about 40 lines over `hmac`.
- **WebAuthn:** possible later, added next to TOTP.

## Consequences

- Reaching the UI takes an SSH account with access to the socket, a password and an authenticator. A lost password, or a lost authenticator with no recovery codes left, needs `user reset`.
- Nobody can sign in while the store is sealed. Sealing and restarting sign everyone out.
- **A stolen session cookie works until it expires.**
  - Its holder cannot change credentials without the password and a code, but can change and delete variables as the session's role allows: the price of asking for the code only at sign-in. The 8-hour limit bounds it, because the holder can keep the session alive.
  - A local server on another `localhost` port receives the cookie whenever the same browser visits it. `seraf.localhost` keeps the cookie away from unrelated dev servers, not from a hostile local listener; only a separate browser profile does. A local process on the operator's machine shares the operator's tunnel uid, so the uid binding does not stop it.
  - Another tunnel account cannot use a stolen cookie, except under user-namespace remapping, where the peer-uid binding has no effect.
- Anyone who can reach the socket can delay another user's sign-in by up to 15 minutes per attempt; under user-namespace remapping, can block sign-in entirely.
- The UI works in Safari, Chrome and Firefox, and needs JavaScript.
- Later changes:
  - `seraf-store` needs migrations for users and recovery codes, the credential context (amending ADR 0015) and an actor in audit entries.
  - `serafd` needs the `ui` feature and the user commands.
- The new crates are built and tested in CI from now on, but not shipped until the `ui` feature is enabled.

## Amendments

### Amendment 2026-12-16: keyed recovery-code hashes

- **Why:** the first design stored unkeyed hashes. Someone who can write the volume could compute the hash of a code they chose and insert it, and then sign in with it after learning the password.
- **What:** the hash is keyed `BLAKE2b-256`. The key is a subkey of the master key, derived with the store's PRF for sub-keys (`MasterKey::derive_key`, ADR 0016), with the info string `seraf/ui-recovery-code`. The input is `0x01 | user id (8 bytes, big-endian) | the 16 canonical characters`. The hash is still a 32-byte `BLOB`, so migration 0004 does not change. Comparison stays constant-time. The store derives the key for each operation and does not keep it; a sealed store returns `Sealed`.
- **Effect:** a row planted without the master key, whether with the old unkeyed hash or a hash under another key, never matches and is refused at sign-in. Hashes cannot be re-keyed, so a master-key rotation must regenerate recovery codes (see ADR 0015, amendment 2026-12-16).
- **Audit:** the sign-in that uses up a recovery code or a temporary password writes its audit entry in the same transaction that spends the credential.

### Amendment 2026-12-17: wiring into serafd

- **Why:** the "Later changes" above (the `ui` feature and its socket in `serafd`) are now built. They carry four decisions that the ADR left open, and some details that are expensive to change once hosts have set up the socket directory.
- **Decisions:**
  1. **Optional uid allowlist.** `serve --ui-allow-uid UID` (repeatable) names the peer uids that may connect, on top of the `0660` socket and the `SO_PEERCRED` read. Without it the file permissions are the only gate, as above. With it, a connection from any other uid is closed before a byte is read, and a warning is logged at most every 10 seconds. It catches a socket group that is too broad. serafd refuses the flag when `/proc/self/uid_map` is not the identity map (a remapped user namespace), because every peer would show the overflow uid and the list would mean nothing; it logs the overflow-uid warning of the Listener section instead.
  2. **Command names.** `serafd user add|reset|disable|enable|remove|set-role|list`, with `ls` and `rm` as aliases of `list` and `remove`, as for `var`, `identity`, `rule` and `env`. The role command is `user set-role NAME ROLE`, not `user role` as the Accounts section first named it; the audit action stays `user.role`. `sessions revoke` comes in a later change.
  3. **Builds without the feature.** The parser keeps the UI flags. `serve --ui` exits 2 and says that this build has no admin UI and that the `ui` feature (the release image, or `cargo build --features ui`) is the next step. `--ui-socket` and `--ui-allow-uid` without `--ui` are usage errors in every build. `serafd user` will be refused the same way.
  4. **One image.** Since v0.1.0 the release image has the `ui` feature compiled in, and the UI stays closed unless `serve --ui` is given. There is no second image. Before v0.1.0 the image is built without the feature.
- **Flags.** `--ui` turns it on, `--ui-socket PATH` sets the path (default `/run/serafd-ui/ui.sock`), `--ui-allow-uid UID` as above. They are flags of `serve` only; there are no environment variables.
- **The directory.** serafd never creates it: a directory it made would be inside the container's `/run` tmpfs, and the UI would be silently unreachable from the host. At start it checks, without following a symlink, that the directory is a real directory owned by serafd's user, has the setgid bit, and has no group write and nothing for others. `2710` is the intended mode; `2750` passes too. On failure serafd exits 1 and prints the command to run on the host, for example `install -d -m 2710 -o 65532 -g <tunnel group> /run/serafd-ui`. The host side uses `docker run --mount type=bind,source=/run/serafd-ui,target=/run/serafd-ui`, not `-v`, because `-v` creates a missing directory as `root:root 0755`, which serafd would refuse at every restart.
- **The socket.** A stale socket is replaced; a live one or a non-socket is refused. serafd binds and then runs `chmod 0660`; under its umask 077 the socket is owner-only until then. The group comes from the setgid directory, so no `chown` or capability is needed. serafd warns if the socket's group is its own group, because tunnel accounts could not connect.
- **Runtime.** The UI has its own thread (`ui`) and its own runtime with one worker and at most 8 blocking threads. A 64 MiB sign-in hash must not starve runner calls, the UI listens while the store is sealed and the runner API does not, and the runner API's code stays untouched. It shares the one `Arc<Store>`: `locking_mode=EXCLUSIVE` forbids a second connection. The peak memory is the unseal (128 MiB) plus one password hash (64 MiB), which fits `--memory 256m`. If the accept loop gives up after 300 failures in a row, the UI logs an error that says to restart the container, and the runner API keeps running.
- **Sealed and not set up.** The socket listens from the start. While the store is sealed or uninitialized every page except `/static/` is the "sealed" or "not set up" page (HTTP 503), and nobody can sign in, because the TOTP keys need the master key. The commands the pages name are `docker exec -it serafd /serafd unseal` and `docker exec -it serafd /serafd init`: the image has no `serafd` on its `PATH`, and the container is called `serafd`. The earlier text `docker exec -it seraf serafd unseal` was wrong.
- **Order: seal, then end the sessions.** After every request that leaves an unsealed store not open, the control server calls `on_sealed()`, whose `remove_all()` raises the global session generation, so a sign-in in flight cannot store its session. It always runs after the seal: in the opposite order a sign-in could land in between. The check is on the state before and after the request, not on the request type, so a future way to seal is covered. On SIGTERM or SIGINT serafd seals, ends the sessions, removes the UI socket, stops the UI (a 2 s grace for open requests, at most 3 s waiting for the thread, inside `docker stop`'s 10 s), removes the control socket and exits 0. The `sealed_guard` of `seraf-web` calls `on_sealed()` too, as a second line.
- **Audit.** Variable changes made in the UI carry the actor `user:<name>`: the store has write methods that take the actor, and a missing repository or environment is created and audited as the same actor in the same transaction. Commands in the container keep the actor `container`.
- **Not prevented, as accepted above:** root and `docker` group members on the host, the container's own user, hostile local processes on the operator's computer, a stolen cookie until it expires, and the uid binding under a remapped user namespace.
- **The `user` commands.** They go only through the running daemon's control socket (protocol version 5, opcodes 26 to 31; older versions are refused like earlier ones were), never to the database: `serve` holds its exclusive lock and the sessions live in its memory, which a reset, a role change, a disable or a remove must end. The daemon builds the accounts whenever the feature is compiled in, so `user add` works before `--ui` is given. The commands do not unseal: a sealed or uninitialized store gives exit 4 and the next step. Exit codes are those of `identity`: 1 not found, already exists, busy or a bad answer; 2 usage, including a build without the feature, which says so and names the `ui` feature; 3 the peer was refused; 4 the daemon is down, or the store is sealed or uninitialized. `add` and `reset` print the temporary password alone on standard output, written straight to file descriptor 1 from zeroizing memory like `token create`, and put the hand-over advice on standard error. The password travels only in the answer's body: it is not in the message, which the daemon logs, nor in the audit. Removing or disabling the last admin is not refused: an operator who locks everyone out runs `user add` again, because the commands need no sign-in.

### Amendment (2026-12-17, ADR 0022)

- **Rekey and accounts.** `serafd rekey` re-wraps `operator_users.password_blob` and `totp_blob` under the new master key with the same context, so passwords and TOTP keys keep working.
- **Recovery codes.** The keyed recovery-code hashes cannot be re-keyed without the plaintext codes. Rekey deletes all `operator_recovery_codes` rows. Users who were `active` become `recovery_codes_pending`. At their next sign-in, with password and TOTP, they get a new set of ten codes (step 4 of the first sign-in).
- **Epochs.** Rekey raises `auth_epoch` for every user who is not in `pending_setup`, so their sessions end. Users in `pending_setup` keep their temporary password, which is re-encrypted.
- **Sign-out text.** The text shown after such a sign-out should be general, for example "your account changed", not "your password or role changed".
- **Backups.** A restore brings back the accounts, epochs and recovery-code hashes of the backup. Sessions live only in memory, so every user signs in again. After a leak-driven rekey, run `serafd user reset NAME` for each user: old hashes and TOTP keys in a leaked copy stay compromised.

### Amendment (2026-12-17, Runners page)

- **Scope.** The admin-only Runners page lists identities (name, kind, certificate serial, expiry, scope, last seen, status; a row that failed its integrity check is marked "(unverified)"), makes enrollment tokens and revokes identities. Rules stay with `serafd rule`.
- **Routes.** `GET /runners`, `GET /runners/tokens/new`, `POST /runners/tokens`, `GET` and `POST /runners/revoke`; the last four need `RunnersWrite`. The token is in the response to the `POST` only (never in a URL, a redirect or a log), with `Cache-Control: no-store`; the page is not reachable by `GET`, so Back or a reload cannot show it again. A revoke asks for a plain confirmation and redirects to `/runners?done=revoked&name=NAME`, where the name is validated before it is shown.
- **Same logic as the commands.** "New identity" makes the identity and then its token, as `identity add` and `token create` do (same token, verifier, CA pin and lifetime range; the UI calls the same `token_create` as the command). The CA is checked first, so a missing CA leaves no identity behind. Lifetimes offered: 15 minutes (default), 30 minutes, 1 hour, 24 hours.
- **Rollback.** If the token step fails after this request made the identity, the identity is removed again, and only that one: the store deletes it by name and id in one transaction, and only while it has no rules and no certificates (`delete_identity_if`). If that is refused or fails, or the name no longer belongs to the identity this request made (it was removed and made again), no token is shown and the identity stays; the operator sees the generic error and finds it in the list.
- **Audit.** The store writes its usual entries (`identity.create`, `token.create`, `identity.revoke`) with the actor `container`, because the access operations take no actor. The UI adds `ui.runner.create`, `ui.runner.token` (the token id, never the token) and `ui.runner.revoke` with the actor `user:<name>`. A rollback adds `ui.runner.create.rollback` (identity and kind) with an error outcome; an identity left behind is recorded as `ui.runner.create` with an error outcome and no `ui.runner.token` row. The store's own `identity.delete` entry carries the actor `container`.

### Amendment (2026-12-17, actor on access changes)

- **Actor.** Access changes made from the UI carry the signed-in user as the actor, not `container`: the store has `_as(actor, ...)` variants of every access write (`create_identity_as`, `revoke_identity_as`, `delete_identity_as`, `delete_identity_if_as`, `add_rule_as`, `remove_rule_as`, `set_environment_protected_as`, `put_enrollment_token_as`, `put_enrollment_token_for_as`, `accept_access_as`, `reset_access_as`). The actor goes into the store's own audit entry, written in the same transaction, so one change is one row. The old names remain as the container's calls until the M6 API cleanup. The UI switches to the `_as` variants in a follow-up; until then the entries described in the Runners page amendment keep the actor `container`.

### Amendment (2026-12-18, one audit row per UI change)

- **Audit.** The UI now calls the `_as` variants for runner actions (as it already did for variables), so each change is one store entry with the actor `user:<name>`: `identity.create`, `token.create`, `identity.revoke`, and `identity.delete` for a rollback. The UI's own success entries `ui.runner.create`, `ui.runner.token` and `ui.runner.revoke` are no longer written; this replaces the Audit bullet of the Runners page amendment. The UI still writes entries the store cannot: `ui.runner.create.rollback` and `ui.runner.create` with an error outcome when a create fails, `ui.request.denied`, and the sign-in and session entries. The commands keep the actor `container`. The UI's store rows (these and the variable `variable.set` and `variable.delete`) end with `uid=<n> session=<id>`, the tunnel's peer uid and the short public session id, through the store's audit detail; the commands add neither.

### Amendment (2026-12-18, ADR 0025)

- **Roles.** `viewer` and `editor` are merged into the read-only `user`. `user add` and `user set-role` take `admin|user`.
- **Errors.** The missing-permission text changes to the texts of ADR 0025.
- **Upgrade.** Migration 0005 and the first unseal convert every editor and viewer, raise their epochs and write one `user.role.merge` entry each.
- **Consequences.** A stolen `user` cookie can no longer change variables.

### Amendment 2026-12-18: variable lifecycle and webhook settings

[ADR 0024](0024-variable-expiry-disable-and-notifications.md) adds routes for enabling, disabling, the variable page and Settings. `Permission` gains `Settings`, for Admin only. History on the variable page is shown to admins only.

### Amendment 2026-12-26: one turn for large memory

- **Limit.** A password check (64 MiB) and a key derivation of the store (128 MiB) never run at the same time: both take the same turn. The store goes first, so an unseal, a passphrase change or a rekey waits for at most the one check that is running, however many sign-ins wait; a passphrase change and a rekey keep the turn for both of their derivations. Sign-ins wait meanwhile. The limit of one running and four waiting checks, and the "busy" answer, do not change.
