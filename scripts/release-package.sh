#!/usr/bin/env bash
# Release workflow, job "assemble": turn the build outputs into the release archives (ADR 0021).
# Deterministic: sorted names, fixed time and owners, `gzip -n`. Needs GNU tar (Linux runners).
#   release-package.sh VERSION SOURCE_DATE_EPOCH IN_DIR OUT_DIR
# IN_DIR holds image-amd64/bin/{seraf,serafd}, image-arm64/bin/{seraf,serafd} (from scripts/image.sh release)
# and cli-macos/{seraf-aarch64-macos,seraf-x86_64-macos}. The repository root (cwd) supplies LICENSE
# and README.md. Writes OUT_DIR/<program>-VERSION-<arch>-<os>.tar.gz.
set -euo pipefail

fail() { echo "release-package: $*" >&2; exit 1; }
[ $# -eq 4 ] || fail "usage: VERSION SOURCE_DATE_EPOCH IN_DIR OUT_DIR"
version="$1" sde="$2" in="$3" out="$4"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "bad version '$version'"
[[ "$sde" =~ ^[0-9]+$ ]] || fail "bad SOURCE_DATE_EPOCH '$sde'"
tar_version="$(tar --version)"
case "$tar_version" in *"GNU tar"*) ;; *) fail "GNU tar is required" ;; esac
mkdir -p "$out"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

# pack PROGRAM ARCH-OS BINARY_PATH WITH_README
pack() {
    local program="$1" target="$2" binary="$3" readme="$4"
    local name="$program-$version-$target" dir
    [ -f "$binary" ] || fail "missing $binary"
    dir="$stage/$name"
    mkdir -p "$dir"
    install -m 0755 "$binary" "$dir/$program"
    install -m 0644 LICENSE "$dir/LICENSE"
    if [ "$readme" = yes ]; then install -m 0644 README.md "$dir/README.md"; fi
    tar --sort=name --mtime="@$sde" --owner=0 --group=0 --numeric-owner --format=posix \
        --pax-option='exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime' \
        -cf - -C "$stage" "$name" | gzip -n -9 >"$out/$name.tar.gz"
    echo "packed $name.tar.gz"
}

pack seraf  x86_64-linux  "$in/image-amd64/bin/seraf"  yes
pack seraf  aarch64-linux "$in/image-arm64/bin/seraf"  yes
pack seraf  aarch64-macos "$in/cli-macos/seraf-aarch64-macos" yes
pack seraf  x86_64-macos  "$in/cli-macos/seraf-x86_64-macos"  yes
pack serafd x86_64-linux  "$in/image-amd64/bin/serafd" no
pack serafd aarch64-linux "$in/image-arm64/bin/serafd" no
