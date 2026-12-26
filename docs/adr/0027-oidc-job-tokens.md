# 27. OIDC job tokens

- Status: Accepted (amends [ADR 0017](0017-ci-neutral-variables-scopes-and-platform-presets.md), [ADR 0018](0018-internal-ca-and-runner-enrollment.md) and [ADR 0019](0019-runner-api-and-identities.md))
- Date: 2026-12-19

## Context

Machines authenticate with client certificates (ADRs 0003, 0018 and 0019). A CI job on a fresh or hosted runner has no enrolled machine and no place to keep a key, but its platform gives it a signed, short-lived identity token (OpenID Connect, OIDC). From version 0.6.0 on, `serafd` accepts such tokens as a second credential next to certificates.

The core names no platform; a platform is a preset (ADR 0017). Version 0.6.0 ships one OIDC preset, for GitHub Actions. The tokens of Bitbucket Pipelines are not yet verified here (self-hosted runners, claims of pull requests and tags, lifetime), so its runners keep using certificates and a preset follows in a later release. Adding it needs no change to the core, the storage or the API.

## Decision

### One credential per request

- A request carries either a client certificate or a token in the `seraf-id-token` metadata key, never both.
- The job checks the server with the CA pin and the server name, as at enrollment, before it sends the token.
- `serafd` verifies the token on every request. There are no sessions.

### Token checks

- **Issuer:** one configured by the operator, matched by exact string. Nothing is fetched for any other issuer.
- **Audience:** exactly one value, equal to the one the operator set for this issuer. Presets give no default, because a platform's default audience can be shared with other services.
- **Algorithm:** from the issuer's allow-list, by default RS256. ES256 and PS256 can be selected. `none` and HMAC are never accepted.
- **Signature:** by one of the issuer's keys, named by the token's `kid`.
- **Time:** `exp` and `iat` are required, `nbf` is checked when present, with 60 seconds of skew. A token is refused 15 minutes after `iat`, even if the platform made it valid for longer. The operator can change the skew (at most 5 minutes) and the maximum age per issuer.

### From a token to access

- A verified token gives a principal with the method `oidc`, which may only read variables and its own status.
- A **trust policy** maps the token to one identity of the new kind `job`. If no policy matches, or several with different identities do, the request is refused.
- A policy names a repository by the platform's immutable id and its owner's id, never by name, through a mapping to the seraf repository. It must also name a ref or an environment, unless the operator explicitly allows any ref.
- The token's claims fix the context of the request. The identity's rules are those of ADR 0019.
- A **protected environment** is served only by a policy that names it and one exact branch or tag (`refs/heads/…` or `refs/tags/…`). This is checked on every request.
- Presets list the **triggers** they accept (GitHub Actions: `push`, `workflow_dispatch`, `schedule`, `release`). A policy can allow more, but never for a protected environment.

### Issuer keys

- `serafd` fetches keys only from the issuer's configured discovery and key URLs: HTTPS only, no redirects, with limits on size and time. The key URL in the discovery document must match what the preset expects, or have the same origin and lie under the issuer's path for a custom issuer.
- Private addresses are refused unless the operator allows them for that issuer. HTTPS is required there too.
- It uses the outbound client and the address checks of the webhook (ADR 0024), shared as one module.
- Keys are refreshed every hour. An unknown `kid` causes at most one refetch per issuer per minute. After failed refreshes the old keys are used for at most 24 hours.
- An issuer can instead have a pinned key set, for servers that must not connect out.
- The time an answer takes, and `issuer-unavailable`, can show that an issuer is set up: a token of an issuer that is not set up is refused at once, and one of an issuer that is set up may wait for its keys. This is accepted, because jobs need the refetch of keys after a rotation.
- One issuer can take at most half of the places for requests that wait for keys. Tokens that name two issuers can still take all of them while both issuers' keys are being fetched; jobs then get `issuer-unavailable` and try again. Jobs whose issuer's keys are loaded never need a place. This is accepted.

Issuers, mappings and policies are access data in the store, covered by the MACs of ADR 0019.

### Log and audit log

- **The token is never logged.** The container log and the audit log name a token by a fingerprint: the first 16 hexadecimal characters of the SHA-256 of the token without its signature.
- **Values from a token are data.** Subject, token id, run, repository id and names are cut after 64 characters and written as printable ASCII, with everything else, quotes and backslashes as codes.
- **Refusals** are recorded as `oidc.denied` (the token is not accepted) and `access.denied` (the context is refused), each with the exact reason. The job gets one text for every reason why its token is not accepted.
- **At most one a minute:** per issuer and reason, per job identity and reason, and per issuer for a changed repository name (`oidc.rename-seen`). This limit also applies to the log lines of refusals. What is left out is counted. The next entry of the same kind carries the count, or an entry of its own after the minute and at a seal or stop. If the process is killed, the counts of at most the last 70 seconds are lost.

### Rows that failed their check, and old copies

Issuers, repository mappings and policies are part of the access data of ADR 0019. An old copy of such a row would let a job in without any certificate, so they get stricter rules than the rest:

- `serafd access accept` refuses while one of these rows failed its check or is not proven current. The operator removes such rows with a command, or runs `serafd access reset`.
- **What proves a row:** the copy the server verified before. Without it, a set MAC that matches the whole stored state, or the state a restore started from. While a saved refusal exists (ADR 0029), the set MAC counts only if the refusal names exactly that state.
- **A removal signs nothing.** The server remembers the proven rows that are left, together with the generation and the state of all other access data at that moment. If anything differs later, every row is in doubt. Nothing older counts again, and the check stays failed until `access accept`.

**After a seal or restart:** the memory of the proven rows is lost, but the refusal is not. The removal command saves it beside the database (ADR 0029), so the server stays refused, and rows that someone put back are in doubt.

**Limit:** until `access accept`, the database still holds the last signed generation and set MAC. Someone who can write to the volume while the server is stopped can undo a removal and delete the saved refusal too. Then the removed rows count again. This is the rollback limit of ADR 0019 and ADR 0029. The removal command therefore tells the operator to run `access accept` soon, and not to seal or restart the server before that.

## Consequences

- Jobs need no key and no enrollment. They need the server's address, pin and name.
- A leaked token works for at most the maximum age, within the rules of one identity and one context. Replay within that time is not prevented; sessions are a later option.
- `serafd` makes outbound connections once an issuer is configured. Operators must allow them or pin the keys. Which certificate authorities it trusts for them is compiled in and changes only with a release.
- A key that a platform has revoked can stay trusted for up to 24 hours if refreshes fail.
- Access is bound to immutable platform ids, so the operator maps an id when adding a repository. That the platforms never reuse these ids is an assumption: their documentation, as far as checked, does not promise it.
- The admin UI has no OIDC pages at first; the command line covers everything.
- Job tokens come in 0.6.0, before 1.0.0, so that commands and formats can still change after real use. From version 1.0.0 on, the job-token commands and flags, their exit codes, and the protocol fields for job tokens don't break before 2.0. Log texts and admin pages may change. Only GitHub Actions is supported at first. Issuer presets, claim names and policies are data, not part of the protocol, so that another issuer can be added without breaking either.

## Amendments to other ADRs

- **ADR 0017:** both platforms are supported with certificates, but OIDC at first only for GitHub Actions.
- **ADR 0018:** the third identity kind, `job`, has no certificate. The CA never issues one for it. "Authorization looks only at the identity, never at the method" no longer holds in full: rules are still written once and work the same, but a token is also bound to its policy (context, protected environments) and may only read.
- **ADR 0019:** a second credential method, `oidc`. Without a certificate, a token opens the calls that read variables and the caller's own status.

## Amendments

- 2026-12-26: places for requests that wait for an issuer's keys. There are 64 for each issuer and 128 in all, once for the first keys and once for an unknown `kid`. While the token on a connection is not accepted yet, one source (an IPv4 address or an IPv6 /56) can take at most 16 of each. This keeps one source from using up an issuer's places. Jobs behind one address share the 16, but a job needs a place only while its issuer's keys are being fetched. The limits for the connections themselves are in ADR 0019 (2026-12-26).
