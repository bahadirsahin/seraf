# Clippy for Linux, for checks on a Mac: code behind cfg(target_os = "linux") is not compiled
# there, so plain Clippy never sees it. Built and run by scripts/clippy-linux.sh (`just
# clippy-linux`), never published. The source is mounted at run time; the image holds only the
# toolchain and the crates of Cargo.lock, so Clippy needs no network.

# Debian (glibc) like CI's runners, pinned by multi-arch index digest. Bump it by hand together
# with rust-toolchain.toml and docker/Dockerfile; the script refuses a different version.
FROM mirror.gcr.io/library/rust:1.100.1-trixie@sha256:197e079cca950a0a98a9f397bc58ba4a2f5880904437a92cd43c02bf42245401 AS toolchain
# The image's own toolchain, so rust-toolchain.toml in a mounted checkout never starts a download.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} \
    CARGO_TERM_COLOR=never
RUN rustup component add clippy rustfmt

# The build context holds the manifests and crates/ (see the script). Only the registry is kept.
FROM toolchain AS crates
COPY . /context
WORKDIR /context
RUN cargo fetch --locked

FROM toolchain
COPY --from=crates /usr/local/cargo/registry /usr/local/cargo/registry
ENV CARGO_NET_OFFLINE=true \
    CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR=/tmp/target
WORKDIR /src
