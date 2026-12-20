# Seraf development tasks. Run `just` to list them.

set shell := ["bash", "-euo", "pipefail", "-c"]

# List available recipes
default:
    @just --list

# Install the git hooks (prek)
setup:
    prek install --install-hooks

# Run everything CI runs
check: fmt-check clippy clippy-linux test xtask-check msrv deny machete typos workflows shellcheck secrets image-lint image-check docs-check

# Format all code
fmt:
    cargo fmt --all

# Check formatting
fmt-check:
    cargo fmt --all -- --check

# Lint with clippy (warnings are errors)
clippy:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo clippy --workspace --all-targets --locked -- -D warnings

# Lint the Linux-only code on a Mac, in a container without a network. Skipped, with a message, if Docker is not running
clippy-linux:
    cargo xtask clippy-linux

# Run unit, integration and doc tests
test:
    cargo nextest run --workspace --all-features --locked --no-tests=pass
    cargo test --workspace --all-features --locked --doc
    cargo nextest run --workspace --locked --no-tests=pass
    cargo test --workspace --locked --doc

# Check that the minimum supported Rust version (rust-version in Cargo.toml) still builds
msrv:
    msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)"; \
    rustup toolchain install "$msrv" --profile minimal >/dev/null; \
    cargo "+$msrv" check --workspace --all-targets --all-features --locked

# Format, lint and test the maintainer tools (xtask/, their own workspace), as CI does (job "xtask")
xtask-check:
    cargo fmt --manifest-path xtask/Cargo.toml -- --check
    cargo clippy --manifest-path xtask/Cargo.toml --all-targets --locked -- -D warnings
    cargo test --manifest-path xtask/Cargo.toml --locked

# Check dependencies: advisories, licenses, bans, sources
deny: deny-fuzz deny-xtask
    cargo deny --all-features check

# Names the repository's toolchain, as CI does: `cargo-deny` called directly, or cargo run inside
# fuzz/, would follow fuzz/rust-toolchain.toml and download the nightly. RUSTUP_AUTO_INSTALL=0 makes
# a missing toolchain an error.
# Check the dependencies of the fuzz crates (their own workspace)
deny-fuzz:
    export RUSTUP_AUTO_INSTALL=0; \
    RUSTUP_TOOLCHAIN="$(rustup show active-toolchain | cut -d' ' -f1)"; \
    [ -n "$RUSTUP_TOOLCHAIN" ] || exit 1; \
    export RUSTUP_TOOLCHAIN; \
    cargo deny --locked --manifest-path fuzz/Cargo.toml --config deny.toml --all-features check

# Check the dependencies of the maintainer tools (xtask/, their own workspace)
deny-xtask:
    cargo deny --locked --manifest-path xtask/Cargo.toml --config deny.toml --all-features check

# Lint all bash scripts, as CI does (job "shellcheck")
shellcheck:
    shellcheck -s bash scripts/*.sh scripts/run.sh.in packaging/*.sh fuzz/run.sh crates/seraf-store/tests/fixtures/generators/run.sh

# Find unused dependencies
machete:
    cargo machete

# Check spelling
typos:
    typos

# Lint GitHub Actions workflows and Dependabot config, exactly as CI does
# (whole repo; online audits when a GitHub token is available via GH_TOKEN or gh)
workflows:
    GH_TOKEN="${GH_TOKEN:-$(gh auth token 2>/dev/null || true)}" zizmor --persona pedantic .
    actionlint

# Browser checks of the admin UI (axe, keyboard, screenshots), in the pinned Playwright image.
# Needs Docker. Not part of `just check`; CI runs the same command (job "ui").
ui:
    cargo xtask ui all

# Rewrite the screenshot baselines (review the images before committing them)
ui-update:
    cargo xtask ui build
    cargo xtask ui update

# Scan the git history for leaked secrets
secrets:
    gitleaks git --redact --no-banner

# Test coverage summary (needs: rustup component add llvm-tools; cargo install cargo-llvm-cov)
coverage:
    cargo llvm-cov nextest --workspace --all-features --locked --no-tests=pass --summary-only

# Build release binaries
build:
    cargo build --workspace --release --locked

# Lint the Dockerfiles exactly as CI does
image-lint:
    hadolint --config .hadolint.yaml docker/Dockerfile docker/clippy.Dockerfile crates/seraf-web/tests/ui/Dockerfile

# Build the serafd image for this machine's architecture (runs the Dockerfile "verify" stage first)
image:
    scripts/image.sh build

# Smoke-test the built image: config, hardening flags, no shell
image-smoke:
    scripts/image.sh smoke

# Scan the built image with trivy (HIGH/CRITICAL vulnerabilities with a fix fail)
image-scan:
    scripts/image.sh scan

# Build, smoke-test and scan the image, exactly as CI does
image-check:
    scripts/image.sh check

# Rebuild a release and compare it with the published one: just reproduce 0.3.0 [--arch amd64|arm64|both] [--with-macos]. Needs Docker and cosign 3; not part of `just check`
[positional-arguments]
reproduce version *args:
    scripts/reproduce.sh "$@"

# Prepare a release (ADR 0013): checks main and "CI OK", then release-plz on a release/vX.Y.Z branch. VERSION is optional (needed for X.Y.Z-rc.N)
release-prep version="":
    cargo xtask release-prep {{quote(version)}}

# Create and push the signed release tag (ADR 0013, ADR 0030): prints the commands, runs them after you type the version, or at once with --tag and --commit
[positional-arguments]
release-tag *args:
    cargo xtask release-tag "$@"

# Build the docs site (mdBook) and check its links; `cargo xtask docs-check --fetch` gets the pinned tools
docs-check:
    cargo xtask docs-check

# Read-only check that the published releases are still what was signed (ADR 0021): tags, signatures, files, signing runs, registry tags. Needs gh, cosign 3, curl, jq. Run it from main. Optional: --version X.Y.Z
release-watch *args:
    scripts/release-watch.sh {{args}}
