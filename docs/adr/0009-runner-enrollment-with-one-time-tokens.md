# 9. Runner enrollment with one-time tokens

- Status: Accepted (amended by [ADR 0018](0018-internal-ca-and-runner-enrollment.md) and [ADR 0019](0019-runner-api-and-identities.md))
- Date: 2026-12-15

## Context

Each runner needs a client certificate (ADR 0003) without anyone copying private keys around.

## Decision

An admin creates a **one-time, short-lived enrollment token** in the UI. On the runner, `seraf enroll` generates the private key locally, pins the server CA by fingerprint, and sends a CSR with the token (read from a prompt or stdin, never argv). The server returns a **30-day certificate**; a systemd timer runs `seraf renew` daily. Revoking a runner in the UI blocks it immediately.

## Consequences

- Private keys never leave the runner.
- Leaked tokens are useless after first use or expiry.
- Short certificate lifetimes limit the damage of an undetected key theft.
