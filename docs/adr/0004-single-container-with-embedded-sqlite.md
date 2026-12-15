# 4. Single container with embedded SQLite

- Status: Accepted
- Date: 2026-12-15

## Context

The target is small teams running a few CI runners. Running a separate database server adds operations work and attack surface.

## Decision

Ship `serafd` as **one container** that contains the gRPC API, the admin UI and an **embedded SQLite** database stored on a volume (`/data`). The image is distroless and static, runs as non-root with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. It is started with a plain `docker run` script (no Compose).

## Consequences

- One thing to deploy, back up (the volume) and upgrade.
- No horizontal scaling; one instance per installation. Acceptable for the target size.
- Database migrations are embedded, versioned and forward-only.
