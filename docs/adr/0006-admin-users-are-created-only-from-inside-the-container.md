# 6. Admin users are created only from inside the container

- Status: Accepted
- Date: 2026-12-15

## Context

The admin UI is the most powerful interface. Self-registration or UI-based user creation would make a UI bug equal to a full compromise.

## Decision

Create admin users only with `docker exec -it serafd /serafd user add <name> --role admin|editor|viewer`, over a local Unix socket checked with `SO_PEERCRED`. The command prints a **one-time temporary password** valid for 24 hours (`--expires` to shorten). On first login the user must set a new strong password and **set up TOTP** on the first-login screen, then receives recovery codes.

## Consequences

- Creating users requires shell access to the host, not just UI access.
- Every account has a second factor from its first real session.
- The temporary password must be passed to the user over a secure channel.
