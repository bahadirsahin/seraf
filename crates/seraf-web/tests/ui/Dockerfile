# The image the UI checks run in (crates/seraf-web/tests/ui/README.md). CI and `just ui` build it
# with the repository root as the context:
#   docker build --platform linux/amd64 -f crates/seraf-web/tests/ui/Dockerfile -t seraf-ui .
# amd64 on purpose: the baselines are made and compared on one architecture and one image.
# Not part of the release image: nothing here is built by `just image`.

# ---- fixture: the ui_fixture example, a static musl binary, built with the same pinned Rust
# image as docker/Dockerfile, pulled from mirror.gcr.io. Bump both together, by hand
# (docs/container.md); `cargo xtask ui` checks that they match.
FROM mirror.gcr.io/library/rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS fixture
SHELL ["/bin/ash", "-eu", "-o", "pipefail", "-c"]
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} \
    CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=never
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates crates
COPY proto proto
# The only step with network: exactly the crates in Cargo.lock (checksums verified).
# The registry and git checkouts live in BuildKit cache mounts (empty on CI), so a local rebuild
# after a code change downloads only crates it doesn't have yet instead of all of them. The
# build step mounts the same caches; nothing from them ends up in the image.
RUN --mount=type=cache,id=seraf-ui-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=seraf-ui-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    cargo fetch --locked
RUN --network=none \
    --mount=type=cache,id=seraf-ui-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=seraf-ui-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    CARGO_NET_OFFLINE=true \
    cargo build --frozen --package seraf-web --features test-util --example ui_fixture

# ---- runner: Playwright with its browsers, from Microsoft's registry, pinned by index digest.
# The tag must equal the playwright version in package.json (the CI job checks it).
# Microsoft publishes the official Playwright image only on mcr.microsoft.com (CI-only image).
# hadolint ignore=DL3026
FROM mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    NPM_CONFIG_IGNORE_SCRIPTS=true \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false \
    UI_OUT=/out
COPY crates/seraf-web/tests/ui/fonts.conf /etc/fonts/local.conf
COPY --from=fixture /src/target/debug/examples/ui_fixture /usr/local/bin/ui_fixture
WORKDIR /ui
COPY crates/seraf-web/tests/ui/package.json crates/seraf-web/tests/ui/package-lock.json ./
# Exactly the lockfile (sha512 integrity of every tarball); no install scripts.
RUN npm ci --ignore-scripts && fc-cache -f
# The specs, config and baselines are mounted at /ui/work at run time (read-only unless updating).
WORKDIR /ui/work
ENTRYPOINT ["/ui/node_modules/.bin/playwright", "test"]
