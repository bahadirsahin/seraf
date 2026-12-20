# serafd container image: a static musl binary on distroless, running as UID 65532.
# Build with `just image` (scripts/image.sh), not a bare `docker build`: the script pins BuildKit,
# sets SOURCE_DATE_EPOCH and the labels, and runs the "verify" stage first.
# Design: docs/adr/0014-container-image-build.md. Usage and hardening flags: docs/container.md.
# No "# syntax=" line on purpose: the frontend built into the pinned BuildKit is used,
# so no extra frontend image is pulled.

# ---- build: official Rust image on Alpine (native musl; gcc and musl-dev included).
# Pinned by multi-arch index digest, pulled from mirror.gcr.io; bump it by hand (docs/container.md). The Rust version must equal
# rust-toolchain.toml: bump both in the same pull request.
FROM mirror.gcr.io/library/rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS build
SHELL ["/bin/ash", "-eu", "-o", "pipefail", "-c"]

# Use the image's toolchain as is; rust-toolchain.toml is only compared with it. Without this,
# rustup would try to add rustfmt/clippy, which would fail in the offline compile step.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} \
    CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=never

# Always build AWS-LC from the vendored source in aws-lc-sys; never link a system copy.
ENV AWS_LC_SYS_USE_SYSTEM=0

RUN --mount=type=bind,source=rust-toolchain.toml,target=/tmp/rust-toolchain.toml \
    channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' /tmp/rust-toolchain.toml)"; \
    if [ "$channel" != "$RUST_VERSION" ]; then \
        echo "rust-toolchain.toml pins $channel but the builder has $RUST_VERSION: update FROM in docker/Dockerfile" >&2; \
        exit 1; \
    fi

# cargo-auditable embeds the dependency list in the binary so image scanners see crate versions.
ARG CARGO_AUDITABLE_VERSION=0.7.8
RUN --mount=type=cache,id=serafd-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    cargo install --locked --version "${CARGO_AUDITABLE_VERSION}" cargo-auditable

WORKDIR /src
COPY . .

# The only step with network: download exactly the crates in Cargo.lock (checksums verified).
RUN --mount=type=cache,id=serafd-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=serafd-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    cargo fetch --locked

# Compile with no network. serafd gets the `ui` feature (ADR 0020): the admin UI's assets are
# embedded in the binary, so nothing else is copied; the UI stays closed unless `serve --ui`.
# target/ is a per-arch cache mount (empty on CI and release builders),
# so the results are copied out into /out/rootfs: the files the image gets, with final owners/modes.
# The cache is shared by every local checkout and worktree, and cargo trusts a crate when its
# outputs are newer than its sources. COPY keeps the host's mtimes, so an older checkout would
# reuse crates compiled from another tree. Each compile step therefore first sets every context
# file's mtime (target/ excluded) to now, in the same RUN (a cached touch layer would be stale).
# Binaries don't carry source mtimes, so the image and release bytes are unchanged. The cost: each
# compile step rebuilds all workspace crates. It relies on the builder's clock moving forward.
# scripts/image.sh checks this rule.
ARG SOURCE_DATE_EPOCH
ARG TARGETARCH
RUN --network=none \
    --mount=type=cache,id=serafd-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=serafd-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=serafd-target-${TARGETARCH},target=/src/target,sharing=locked \
    find . -path ./target -prune -o -type f -exec touch -c {} +; \
    CARGO_NET_OFFLINE=true cargo auditable build --release --frozen --package serafd --features ui; \
    install -d -m 0755 /out/rootfs; \
    install -m 0555 target/release/serafd /out/rootfs/serafd; \
    install -d -m 0700 -o 65532 -g 65532 /out/rootfs/data

# ---- runtime: distroless static (no shell, no package manager). Pinned by index digest; Dependabot updates it.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS runtime
# /serafd (root:root 0555, not writable by the server) and /data (65532:65532 0700).
# A new named volume mounted on /data copies this ownership. There's deliberately no VOLUME:
# without -v, /data stays read-only under --read-only and serafd fails to start (fails closed).
COPY --from=build /out/rootfs/ /
COPY --chmod=0444 LICENSE /usr/share/doc/serafd/LICENSE
USER 65532:65532
# gRPC for runners only. 9443 (admin UI) is deliberately not exposed, so `docker run -P` can
# never publish it. How the UI is reached is decided before it lands: loopback publishing alone
# would leave it reachable from other containers (see docs/container.md, ADR 0007).
EXPOSE 8443
# Exec form (no shell). `serafd health` exits 0 whenever the daemon answers, in any seal state, so a
# sealed container stays up to be unsealed. `serafd status` checks for unsealed (exit 4 when sealed or
# uninitialized). See docs/operations.md.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["/serafd", "health"]
ENTRYPOINT ["/serafd"]
CMD ["serve"]
ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="serafd" \
      org.opencontainers.image.description="Seraf server: secrets and configuration for CI runners over mutual TLS" \
      org.opencontainers.image.source="https://github.com/bahadirsahin/seraf" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

# ---- verify: checks on the finished image's files. scripts/image.sh builds this target before
# every image build (local, CI and, later, release). Reuses the build stage for busybox and readelf.
# Outputs are captured, never piped into `grep -q`: with pipefail, SIGPIPE could hide a match.
FROM build AS verify
RUN --network=none --mount=type=bind,from=runtime,target=/image \
    fail() { echo "verify: $*" >&2; exit 1; }; \
    meta() { stat -c '%u:%g %a' "/image$1"; }; \
    [ "$(meta /)" = "0:0 755" ] || fail "/ is $(meta /)"; \
    [ "$(meta /serafd)" = "0:0 555" ] || fail "/serafd is $(meta /serafd)"; \
    [ "$(meta /data)" = "65532:65532 700" ] || fail "/data is $(meta /data)"; \
    [ "$(meta /usr/share/doc/serafd/LICENSE)" = "0:0 444" ] || fail "LICENSE is $(meta /usr/share/doc/serafd/LICENSE)"; \
    for f in /bin/sh /bin/ash /bin/bash /bin/busybox /busybox; do \
        if [ -e "/image$f" ] || [ -L "/image$f" ]; then fail "$f exists"; fi; \
    done; \
    suid="$(find /image \( -perm -4000 -o -perm -2000 \) -type f)"; \
    [ -z "$suid" ] || fail "setuid/setgid files: $suid"; \
    headers="$(readelf -lW /image/serafd)"; dynamic="$(readelf -dW /image/serafd)"; sections="$(readelf -SW /image/serafd)"; \
    case "$headers" in *"program interpreter"*) fail "/serafd is dynamically linked";; esac; \
    case "$dynamic" in *"(NEEDED)"*) fail "/serafd needs shared libraries";; esac; \
    case "$sections" in *".dep-v0"*) ;; *) fail "/serafd has no cargo-auditable data";; esac; \
    case "$(/image/serafd --version)" in "serafd "*) ;; *) fail "/serafd --version failed";; esac

# ---- build-cli: the seraf CLI for Linux, built like serafd but in its own cargo run, so feature
# unification can never change the serafd bytes. Used by `scripts/image.sh release` (ADR 0021).
FROM build AS build-cli
ARG SOURCE_DATE_EPOCH
ARG TARGETARCH
RUN --network=none \
    --mount=type=cache,id=serafd-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=serafd-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=serafd-target-${TARGETARCH},target=/src/target,sharing=locked \
    find . -path ./target -prune -o -type f -exec touch -c {} +; \
    CARGO_NET_OFFLINE=true cargo auditable build --release --frozen --package seraf; \
    install -d -m 0755 /out/cli; \
    install -m 0555 target/release/seraf /out/cli/seraf

# ---- verify-cli: the CLI must be static, carry the auditable data and start.
FROM build-cli AS verify-cli
RUN --network=none \
    fail() { echo "verify-cli: $*" >&2; exit 1; }; \
    headers="$(readelf -lW /out/cli/seraf)"; dynamic="$(readelf -dW /out/cli/seraf)"; sections="$(readelf -SW /out/cli/seraf)"; \
    case "$headers" in *"program interpreter"*) fail "seraf is dynamically linked";; esac; \
    case "$dynamic" in *"(NEEDED)"*) fail "seraf needs shared libraries";; esac; \
    case "$sections" in *".dep-v0"*) ;; *) fail "seraf has no cargo-auditable data";; esac; \
    case "$(/out/cli/seraf --version)" in "seraf "*) ;; *) fail "seraf --version failed";; esac

# ---- binaries: only the two executables, exported with `--output type=local` for the release
# archives. Copying from the checked stages makes the checks part of this target.
FROM scratch AS binaries
COPY --from=verify /out/rootfs/serafd /serafd
COPY --from=verify-cli /out/cli/seraf /seraf

# ---- serafd: the image (default target). Identical to "runtime"; it comes last so a plain
# build never produces the verify stage.
FROM runtime AS serafd
