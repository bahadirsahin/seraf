# 10. A CLI for runners; secrets stay out of argv and files

- Status: Accepted (amended by [ADR 0019](0019-runner-api-and-identities.md))
- Date: 2026-12-15

## Context

Bash scripts need values from Seraf. Any approach that writes secrets to files or passes them as arguments leaks them (to `ps`, `/proc`, logs or disk).

## Decision

Runners use the `seraf` CLI: `get`, `run` (with `--only`/`--prefix`), `export`, `ls`, `status`, `enroll`, `renew`, `unenroll`. Exit codes are stable (0 ok, 2 not found, 3 denied, 4 sealed or unreachable). Documentation recommends `seraf run -- <command>`, pipes and process substitution, and never putting values in argv or files.

## Consequences

- One tool handles mTLS, retries and context detection for every script.
- The CLI's behavior is part of the public interface and follows SemVer.
