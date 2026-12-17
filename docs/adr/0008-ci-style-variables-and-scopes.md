# 8. CI-style variables and scopes

- Status: Superseded by [ADR 0017](0017-ci-neutral-variables-scopes-and-platform-presets.md)
- Date: 2026-12-15

## Context

Plain configuration and secrets should be managed in one place.

## Decision

Variables have **flat names** (`CRED_1`; letters, digits and `_`, not starting with a digit) in three scopes: **workspace**, **repository** and **deployment** (environment). The most specific scope wins: deployment > repository > workspace. A variable is either plain configuration or **secured**; secured values are write-only in the UI and can't be made plain again. The CLI finds its context from flags, `SERAF_*` variables, CI variables (e.g. `BITBUCKET_REPO_SLUG`) and `client.toml`, in that order.

## Consequences

- Names are valid environment variable names, so `seraf run` can export them directly.
- Access is still decided by the runner's grants on the server, not by the context the runner claims.

## Amendments

- 2026-12-17: Title and context wording made platform-neutral; the decision is unchanged and superseded by ADR 0017.
