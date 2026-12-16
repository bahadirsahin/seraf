# 11. Distribution and signing

- Status: Accepted (amended by [ADR 0021](0021-release-and-supply-chain.md))
- Date: 2026-12-15

## Context

Users must be able to install Seraf easily and verify that what they run was built from this repository.

## Decision

- Images: `docker.io/bahadirsahin/serafd` (primary) and `ghcr.io/bahadirsahin/serafd` (mirror), from the same build and digest; tags `X.Y.Z` and `X.Y`, no `latest`.
- CLI: static musl binaries for x86_64 and aarch64 on GitHub Releases with `SHA256SUMS`, an SBOM and provenance. No `curl | sh` installer and no self-update.
- Everything is signed **keylessly with Sigstore** (cosign, GitHub OIDC) and has **GitHub build provenance attestations**. The deploy script verifies the image signature before starting it.

## Consequences

- No long-lived signing key to protect; trust is tied to the release workflow identity, recorded in a public transparency log.
- The release workflow, tags and `release` environment must be tightly protected (ADR 0012). Release tags are created locally and signed by the maintainer (ADR 0013).
