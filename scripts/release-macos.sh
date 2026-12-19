#!/usr/bin/env bash
# Release workflow, job "cli-macos": build the seraf CLI for macOS (ADR 0021). Runs on one
# GitHub-hosted arm64 runner: aarch64 natively, x86_64 as a cross target. Ad-hoc signed with the hardened
# runtime (no Developer ID, no notarization). Must work with macOS's bash 3.2.
#   release-macos.sh OUT_DIR   -> OUT_DIR/seraf-aarch64-macos, OUT_DIR/seraf-x86_64-macos
# Env: SOURCE_DATE_EPOCH (required), MACOSX_DEPLOYMENT_TARGET (default 13.0). An existing CFLAGS is kept.
# The Xcode that builds is the one `xcode-select` or DEVELOPER_DIR points at; the workflow selects it.
# The build and the cargo home must be in paths without white space (cc splits CFLAGS on it).
set -euo pipefail

fail() { echo "release-macos: $*" >&2; exit 1; }
[ $# -eq 1 ] || fail "usage: OUT_DIR"
out="$1"
: "${SOURCE_DATE_EPOCH:?}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"
cd "$(git rev-parse --show-toplevel)"
mkdir -p "$out"

# Same tool version as docker/Dockerfile (CARGO_AUDITABLE_VERSION).
auditable="$(sed -n 's/^ARG CARGO_AUDITABLE_VERSION=\(.*\)$/\1/p' docker/Dockerfile)"
[ -n "$auditable" ] || fail "no CARGO_AUDITABLE_VERSION in docker/Dockerfile"

# rust-toolchain.toml selects the toolchain; add both targets to it.
rustup show active-toolchain
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo install --locked --version "$auditable" cargo-auditable
cargo fetch --locked

cargo_home="${CARGO_HOME:-$HOME/.cargo}"
case "$PWD$cargo_home" in *[[:space:]]*) fail "the checkout ($PWD) and the cargo home ($cargo_home) must not contain white space" ;; esac
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$cargo_home=/cargo"
# Rust's flag does not reach C code (aws-lc-sys records __FILE__ paths), so map the same prefixes for the C compiler.
export CFLAGS="${CFLAGS:+$CFLAGS }-ffile-prefix-map=$PWD=/src -ffile-prefix-map=$cargo_home=/cargo"
for pair in aarch64-apple-darwin:aarch64-macos x86_64-apple-darwin:x86_64-macos; do
    triple="${pair%%:*}"
    name="seraf-${pair##*:}"
    cargo auditable build --release --frozen --package seraf --target "$triple"
    install -m 0755 "target/$triple/release/seraf" "$out/$name"
    # Ad-hoc signature with the hardened runtime (ADR 0021); no timestamp server, as there is no identity.
    # The identifier is fixed: it would default to the file name, which differs per target.
    codesign --force --sign - --identifier seraf --options runtime --timestamp=none "$out/$name"
    codesign --verify --strict "$out/$name"
    # codesign -d writes to stderr. The CodeDirectory line has "flags=0x10002(adhoc,runtime)".
    sig_info="$(codesign -d --verbose=2 "$out/$name" 2>&1)"
    grep -Eq 'flags=[^ ]*\([^ )]*runtime' <<<"$sig_info" \
        || fail "$name is not signed with the hardened runtime; codesign reported: $sig_info"
    grep -Fxq 'Identifier=seraf' <<<"$sig_info" \
        || fail "$name does not have the signature identifier 'seraf'; codesign reported: $sig_info"
    archs="$(lipo -archs "$out/$name")"
    case "$triple" in
        aarch64-*) [ "$archs" = arm64 ] || fail "$name has architectures '$archs'" ;;
        x86_64-*) [ "$archs" = x86_64 ] || fail "$name has architectures '$archs'" ;;
    esac
    # Only the CPU-matching binary can run here.
    if [ "$triple" = aarch64-apple-darwin ]; then
        version_out="$("$out/$name" --version)"
        case "$version_out" in "seraf "*) ;; *) fail "$name --version printed '$version_out'" ;; esac
    fi
done
