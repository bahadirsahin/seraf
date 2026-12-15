# 1. Record architecture decisions

- Status: Accepted
- Date: 2026-12-15

## Context

Seraf handles secrets, so the reasons behind its design matter as much as the design: a future change that looks harmless may undo a security property that was chosen on purpose.

## Decision

Record every significant decision as an ADR in `docs/adr/`, using the short format of this file (context, decision, consequences). ADRs are numbered and never deleted: a changed decision gets a new ADR that supersedes the old one, and the old one's status is updated.

## Consequences

- Pull requests that change a recorded decision must add or update an ADR.
- The initial ADRs (0002–0012) capture decisions made during the design phase.
