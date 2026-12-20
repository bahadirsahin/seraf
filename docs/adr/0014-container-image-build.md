# 14. Container image build: native per-architecture builds on Alpine

- Status: Accepted
- Date: 2026-12-16

## Context

ADR 0004 fixes what the image is: distroless, static, non-root, read-only. ADR 0011 requires images for x86_64 and aarch64 that can be signed and, in time, rebuilt bit for bit.

Upcoming dependencies compile C code (`rusqlite` with bundled SQLite, `ring` or `aws-lc-rs`). This makes cross-compiling to musl fragile. Building the other architecture under QEMU emulation makes Rust builds many times slower. GitHub offers native ARM runners for public repositories, and CI already tests on them.

## Decision

- **Builder:** the official `rust:<version>-alpine` image, pinned by digest. It is natively musl, and its gcc builds C dependencies into the static binary. Its Rust version must equal the one in `rust-toolchain.toml`, or the build fails.
- **Architectures:** each one is built natively on its own runner (`ubuntu-24.04` and `ubuntu-24.04-arm`). The release joins the per-architecture digests into one multi-arch image. No QEMU and no cross-compilation.
- **Build:**
  - dependencies are downloaded in one step (`cargo fetch --locked`); compilation runs with no network;
  - the binary is built with `cargo auditable`, so scanners can see the crate versions.
- **Runtime:** `gcr.io/distroless/static-debian13:nonroot`, pinned by digest.
  - `/serafd` is root-owned and read-only; `/data` is owned by UID 65532 with mode 0700;
  - `USER 65532:65532`, an exec-form `HEALTHCHECK`, and only port 8443 exposed;
  - no `VOLUME` instruction;
  - `ENTRYPOINT ["/serafd"]` with `CMD ["serve"]`.
- **Reproducibility inputs:** all builds use one pinned BuildKit, `SOURCE_DATE_EPOCH` taken from the commit, and `rewrite-timestamp`. CI and release builders start with no build cache; local builds keep cargo cache mounts in the builder, so a reproduction check uses a fresh builder.
- **CI:** every pull request lints the Dockerfile (hadolint), builds both architectures, checks the image's files and configuration, and scans it (trivy). The check is a `verify` Dockerfile stage plus a smoke test that runs the image with the production hardening flags. These jobs are part of "CI OK".
- **Tools:** hadolint and trivy are official release binaries, verified by a pinned SHA-256. We do not use trivy's GitHub actions, because their tags were hijacked in March 2026.

## Consequences

- C dependencies build the same way on both architectures, locally and in CI. ARM problems show up in pull requests.
- A Rust upgrade changes `rust-toolchain.toml` and the Dockerfile builder in the same pull request. Dependabot proposes the builder bump.
- The release needs a step that joins the per-architecture digests.
- If the data volume is forgotten, `/data` stays read-only and the server fails to start. It does not write to an anonymous volume that is lost at the next upgrade. `docker run -P` cannot publish the admin UI.
- musl's allocator is slower under heavy concurrency. This is fine at the target scale.
- Bit-for-bit reproducibility is prepared but only partly verified: see the amendment below.
- Two native jobs per build use more runner minutes than one cross build.

## Amendments

### Amendment 2026-12-19: how reproduction is checked

- `scripts/image.sh` has a `reproduce` mode: the build part of `release` (a fresh builder, the same targets and outputs) without the smoke test, the scan and the image load, so a new advisory cannot fail a reproduction. `release` runs the same build part first.
- `just reproduce VERSION` rebuilds a published release from its signed tag and compares it (`docs/release.md`, section 16). `scheduled.yml` builds `main` twice for each architecture on separate runners every week and compares the platform manifest digests and binaries.
- v0.4.1 for `linux/amd64` and `linux/arm64` was rebuilt on GitHub's runners on 2026-12-20, and the platform manifests and both binaries matched. The macOS programs have not been compared yet, and no claim is made that every build is reproducible. This ADR claims that the inputs are fixed and that a check exists.
