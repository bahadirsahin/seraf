# 7. Admin UI with askama and htmx, reachable only through an SSH tunnel

- Status: Accepted (amended by [ADR 0020](0020-admin-ui-and-operator-authentication.md))
- Date: 2026-12-15

## Context

The UI must create and update secrets and configs. A public admin UI is a constant target. A JavaScript-heavy frontend adds a build chain and a large dependency surface.

## Decision

Serve the UI from `serafd` itself with `axum`, server-side templates (`askama`) and `htmx`, with assets embedded in the binary. It listens on a separate port (9443) **bound to 127.0.0.1** and is reached only through an **SSH tunnel** (dedicated tunnel-only accounts). Secured values are write-only in the UI.

## Consequences

- No public admin endpoint; SSH handles network authentication.
- No Node.js toolchain; the UI ships inside the single binary.
- Strict CSP, secure cookies and CSRF protection are still required, as defense in depth.
