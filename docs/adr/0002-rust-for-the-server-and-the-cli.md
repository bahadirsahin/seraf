# 2. Rust for the server and the CLI

- Status: Accepted
- Date: 2026-12-15

## Context

Both the server and the runner CLI handle secrets in memory. The CLI runs on many CI runners and must be easy to install.

## Decision

Write both `serafd` and `seraf` in Rust, in one Cargo workspace (`crates/`). `unsafe` code is forbidden workspace-wide. Secrets in memory use `secrecy`/`zeroize` (and `mlock` where possible) so they are wiped when no longer needed and never appear in `Debug` output.

## Consequences

- Memory safety without a garbage collector, and control over when secret bytes are erased.
- The CLI ships as a single static (musl) binary with no runtime dependencies.
- The toolchain is pinned in `rust-toolchain.toml`; the MSRV is declared in `Cargo.toml` and checked in CI.
