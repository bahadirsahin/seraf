# Seraf development tasks. Run `just` to list them.

set shell := ["bash", "-euo", "pipefail", "-c"]

# List available recipes
default:
    @just --list

# Install the git hooks (prek)
setup:
    prek install --install-hooks

# Run everything CI runs
check: fmt-check clippy test msrv deny machete typos workflows secrets infra-lint image-lint image-check

# Format all code
fmt:
    cargo fmt --all

# Check formatting
fmt-check:
    cargo fmt --all -- --check

# Lint with clippy (warnings are errors)
clippy:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Run unit, integration and doc tests
test:
    cargo nextest run --workspace --all-features --locked --no-tests=pass
    cargo test --workspace --all-features --locked --doc

# Check that the minimum supported Rust version (rust-version in Cargo.toml) still builds
msrv:
    msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)"; \
    rustup toolchain install "$msrv" --profile minimal >/dev/null; \
    cargo "+$msrv" check --workspace --all-targets --all-features --locked

# Check dependencies: advisories, licenses, bans, sources
deny:
    cargo deny --all-features check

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

# Scan the git history for leaked secrets
secrets:
    gitleaks git --redact --no-banner

# Test coverage summary (needs: rustup component add llvm-tools; cargo install cargo-llvm-cov)
coverage:
    cargo llvm-cov nextest --workspace --all-features --locked --no-tests=pass --summary-only

# Build release binaries
build:
    cargo build --workspace --release --locked

# Lint the OpenTofu code in deploy/ exactly as CI does (formatting and validation; no credentials needed)
infra-lint:
    tofu fmt -check -recursive deploy
    tofu -chdir=deploy/vultr-lab init -backend=false -input=false >/dev/null && tofu -chdir=deploy/vultr-lab validate

# Lint docker/Dockerfile exactly as CI does
image-lint:
    hadolint --config .hadolint.yaml docker/Dockerfile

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

# Vultr test lab (deploy/vultr-lab). The API key is read from the macOS keychain service named
# by SERAF_VULTR_KEYCHAIN_SERVICE (required, no default) and exported only for the tofu
# command; it is never echoed. SERAF_LAB_SSH_KEY is the private key for SSH (default ~/.ssh/id_ed25519).

# Initialise the lab (download the provider)
lab-init:
    tofu -chdir=deploy/vultr-lab init

# Plan the lab; the firewall admits only this machine's public IP
lab-plan:
    svc="${SERAF_VULTR_KEYCHAIN_SERVICE:?set SERAF_VULTR_KEYCHAIN_SERVICE to the keychain service holding the Vultr API key}"; \
    VULTR_API_KEY="$(security find-generic-password -s "$svc" -w)" \
    TF_VAR_admin_cidr="$(curl -fsS https://api.ipify.org)/32" \
    tofu -chdir=deploy/vultr-lab plan -out=lab.tfplan

# Apply the reviewed plan file only (run lab-plan first)
lab-apply:
    svc="${SERAF_VULTR_KEYCHAIN_SERVICE:?set SERAF_VULTR_KEYCHAIN_SERVICE to the keychain service holding the Vultr API key}"; \
    VULTR_API_KEY="$(security find-generic-password -s "$svc" -w)" \
    tofu -chdir=deploy/vultr-lab apply lab.tfplan

# Destroy the lab (asks for confirmation)
lab-down:
    svc="${SERAF_VULTR_KEYCHAIN_SERVICE:?set SERAF_VULTR_KEYCHAIN_SERVICE to the keychain service holding the Vultr API key}"; \
    VULTR_API_KEY="$(security find-generic-password -s "$svc" -w)" \
    TF_VAR_admin_cidr="$(curl -fsS https://api.ipify.org)/32" \
    tofu -chdir=deploy/vultr-lab destroy

# SSH into the lab VM
lab-ssh:
    ssh -i "${SERAF_LAB_SSH_KEY:-$HOME/.ssh/id_ed25519}" seraf@$(tofu -chdir=deploy/vultr-lab output -raw ipv4)
