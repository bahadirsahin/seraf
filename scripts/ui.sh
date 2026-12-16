#!/usr/bin/env bash
# The browser checks of the admin UI (crates/seraf-web/tests/ui): axe, keyboard, screenshots.
# Called by the `just ui*` recipes and by CI (ci.yml, job "ui"), so both run the same commands.
#   build   the image: the ui_fixture binary plus the pinned Playwright image and the npm
#           packages from package-lock.json (the only steps with network)
#   run     the checks (extra arguments go to `playwright test`, e.g. --project=desktop-light -g login), with no network but loopback, the repo mounted read-only
#   update  like run, and rewrites the screenshot baselines in tests/ui/baselines
# The baselines are made and compared only in this image, always for linux/amd64.
# Env: SERAF_UI_IMAGE (default seraf-ui:local), SERAF_UI_OUT (default target/ui-out).
# Must work with macOS's bash 3.2.
set -euo pipefail

fail() { echo "ui.sh: $*" >&2; exit 1; }
cd "$(git rev-parse --show-toplevel)"

image="${SERAF_UI_IMAGE:-seraf-ui:local}"
out="${SERAF_UI_OUT:-target/ui-out}"
dir="crates/seraf-web/tests/ui"
platform="linux/amd64"

build() {
    # The image tag and the npm version must match, or Playwright cannot find its browsers.
    local want have
    want="$(sed -n 's/.*"@playwright\/test": "\(.*\)".*/\1/p' "$dir/package.json")"
    have="$(sed -n 's#^FROM mcr.microsoft.com/playwright:v\([0-9.]*\)-noble@sha256:.*#\1#p' "$dir/Dockerfile")"
    [ -n "$want" ] && [ "$want" = "$have" ] || fail "package.json pins playwright '$want' but the Dockerfile image is '$have'"
    # The fixture builder must stay on the same pinned image as docker/Dockerfile (which Dependabot updates).
    local rust_ui rust_main
    rust_ui="$(sed -n 's#^FROM [^ ]*/\(library/rust:[^ ]*\) AS .*#\1#p' "$dir/Dockerfile")"
    rust_main="$(sed -n 's#^FROM [^ ]*/\(library/rust:[^ ]*\) AS .*#\1#p' docker/Dockerfile)"
    [ -n "$rust_ui" ] && [ "$rust_ui" = "$rust_main" ] || fail "the rust builder in $dir/Dockerfile ('$rust_ui') differs from docker/Dockerfile ('$rust_main')"
    docker build --platform "$platform" --file "$dir/Dockerfile" --tag "$image" .
}

run() {
    local baselines_mode=ro
    [ "${1:-}" = "update" ] && baselines_mode=rw
    shift
    rm -rf "$out"
    mkdir -p "$out"
    local args=()
    [ "$baselines_mode" = rw ] && args+=(--update-snapshots)
    # Runs as the calling user with no capabilities; Chromium gets its own 1 GiB of shared
    # memory. The root file system is read-only; /tmp is in memory and is HOME (the fixture's
    # credentials file lives there and goes with the container).
    docker run --rm --init --platform "$platform" --network none \
        --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
        --shm-size 1g --read-only --tmpfs /tmp --env HOME=/tmp \
        --volume "$PWD/$dir:/ui/work:ro" \
        --volume "$PWD/$dir/baselines:/ui/work/baselines:$baselines_mode" \
        --volume "$PWD/$out:/out:rw" \
        "$image" ${args[@]+"${args[@]}"} "$@"
}

case "${1:-}" in
    build) build ;;
    run) run run "${@:2}" ;;
    update) run update "${@:2}" ;;
    all) build; run run ;;
    *) fail "usage: ui.sh build|run|update|all" ;;
esac
