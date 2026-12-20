#!/usr/bin/env bash
# Runs Clippy for Linux in a container, with the same commands as CI (ci.yml, job "clippy").
# Part of `just check` on a Mac. On Linux, plain `just clippy` already covers this code.
#   - The image (docker/clippy.Dockerfile) is built only when the Dockerfile, rust-toolchain.toml
#     or Cargo.lock changed. Only that step uses the network: the pinned Rust image, Clippy,
#     rustfmt and the crates of Cargo.lock.
#   - Clippy runs without a network, and the checkout is mounted read-only.
#   - Without a running Docker the step is skipped, and says so. Everything else that goes wrong
#     fails the check.
# Must work with macOS's bash 3.2.
set -euo pipefail

fail() { echo "clippy-linux.sh: $*" >&2; exit 1; }
skip() { echo "SKIPPED: Clippy for Linux did not run: $*" >&2; exit 0; }
cd "$(git rev-parse --show-toplevel)"

[ "$(uname -s)" != Linux ] || { echo "Clippy for Linux: covered by \`just clippy\` on this machine"; exit 0; }
command -v docker >/dev/null 2>&1 || skip "Docker is not installed. CI runs this check."
docker info >/dev/null 2>&1 || skip "Docker is not running. Start it and run \`just clippy-linux\`, or let CI run this check."

dockerfile=docker/clippy.Dockerfile
name=seraf-clippy-linux
label=dev.seraf.image=clippy-linux

pinned="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
image_rust="$(sed -n 's#^FROM [^ ]*/library/rust:\([0-9.]*\)-.*#\1#p' "$dockerfile")"
[ -n "$pinned" ] && [ "$pinned" = "$image_rust" ] \
    || fail "rust-toolchain.toml pins Rust '$pinned' but $dockerfile has '$image_rust': update the FROM line of $dockerfile"

inputs="$(cat "$dockerfile" rust-toolchain.toml Cargo.lock | shasum -a 256 | cut -c1-16)"
image="$name:$inputs"

if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "Building $image (only when the Rust version, the crates or the Dockerfile changed)"
    context="$(mktemp -d)"
    trap 'rm -rf "$context"' EXIT
    # What cargo needs to resolve the workspace, untracked new files included, ignored ones not.
    git ls-files -z --cached --others --exclude-standard --deduplicate -- Cargo.toml Cargo.lock crates \
        | while IFS= read -r -d '' file; do [ ! -f "$file" ] || printf '%s\0' "$file"; done \
        | tar --null -T - -cf - | tar -xf - -C "$context"
    docker build --builder "$(docker context show)" --file "$dockerfile" --label "$label" \
        --tag "$image" "$context" \
        || fail "the image could not be built: see the error above"
    # Keeps this image and the three newest others, which other worktrees may still use.
    docker image ls --filter "label=$label" --format '{{.Repository}}:{{.Tag}}' \
        | { grep -vxF "$image" || true; } | tail -n +4 | while IFS= read -r old; do
            docker image rm "$old" >/dev/null 2>&1 || true
        done
fi

# Both feature sets, as in ci.yml. Docker ignores the tag of an image pinned by digest, so the
# version is checked again on the Rust that really runs.
docker run --rm --network none --pull never --cap-drop ALL --security-opt no-new-privileges \
    --env "WANT_RUST=$pinned" --volume "$PWD:/src:ro" "$image" bash -euc '
        have="$(rustc --version | cut -d" " -f2)"
        [ "$have" = "$WANT_RUST" ] || {
            echo "the image has Rust $have, but rust-toolchain.toml pins $WANT_RUST: fix the digest in docker/clippy.Dockerfile" >&2
            exit 1
        }
        cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
        cargo clippy --workspace --all-targets --locked -- -D warnings'
