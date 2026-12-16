# 3. gRPC over mutual TLS for the runner API

- Status: Accepted (amended by [ADR 0018](0018-internal-ca-and-runner-enrollment.md) and [ADR 0019](0019-runner-api-and-identities.md))
- Date: 2026-12-15

## Context

Runners need to authenticate strongly and read values. Bearer tokens on runners would be another secret on disk that can leak. Bash scripts cannot easily speak gRPC, but they don't need to: they use the CLI (ADR 0010).

## Decision

Runners talk to `serafd` with gRPC (`tonic`/`prost`) on port 8443 over **TLS 1.3 with mutual TLS** (`rustls`). Each runner has its own client certificate issued by Seraf's internal CA. The schema is versioned under `proto/seraf/v1`. The only call allowed without a client certificate is `Enroll`.

## Consequences

- Strong, per-runner identity; a leaked certificate is revoked by disabling that runner.
- A typed, versioned API contract shared by server and CLI.
- REST/JSON on the same server remains possible later if a non-CLI client needs it.
