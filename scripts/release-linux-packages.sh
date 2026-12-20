#!/usr/bin/env bash
# Make the .deb and .rpm packages of the runner CLI from the finished release archives (ADR 0032).
#   release-linux-packages.sh VERSION SOURCE_DATE_EPOCH FILES_DIR OUT_DIR
# FILES_DIR holds seraf-VERSION-{x86_64,aarch64}-linux.tar.gz (from release-package.sh). The program and
# the texts are taken out of them, so a package never holds another program than the archive. Every
# package is built twice and must come out the same. Writes into OUT_DIR:
#   seraf_VERSION_{amd64,arm64}.deb  seraf-VERSION-1.{x86_64,aarch64}.rpm
# Needs nfpm of the version below: in PATH, or named by NFPM.
set -euo pipefail

NFPM_VERSION=2.49.2

fail() { echo "release-linux-packages: $*" >&2; exit 1; }
[ $# -eq 4 ] || fail "usage: VERSION SOURCE_DATE_EPOCH FILES_DIR OUT_DIR"
version="$1" sde="$2" files="$3" out="$4"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "bad version '$version'"
[[ "$sde" =~ ^[0-9]+$ ]] || fail "bad SOURCE_DATE_EPOCH '$sde'"
nfpm="${NFPM:-nfpm}"
found="$("$nfpm" --version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*v\{0,1\}//p')" || true
[ "$found" = "$NFPM_VERSION" ] || fail "expected nfpm $NFPM_VERSION, found '$found'"
config="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/nfpm.yaml"
[ -f "$config" ] || fail "no $config"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

# build ARCHIVE_ARCH PACKAGE_ARCH FORMAT FILE_NAME
build() {
    local name="seraf-$version-$1-linux" target="$4" f
    [ -f "$files/$name.tar.gz" ] || fail "missing $files/$name.tar.gz"
    if [ ! -d "$stage/$name" ]; then tar -xzf "$files/$name.tar.gz" -C "$stage"; fi
    for f in seraf README.md LICENSE; do
        if [ ! -f "$stage/$name/$f" ] || [ -L "$stage/$name/$f" ]; then fail "$name.tar.gz has no file $f"; fi
    done
    for f in "$stage/first" "$stage/second"; do
        mkdir -p "$f"
        (cd "$stage/$name" && SOURCE_DATE_EPOCH="$sde" SERAF_VERSION="$version" SERAF_ARCH="$2" \
            "$nfpm" package --config "$config" --packager "$3" --target "$f/$target" >/dev/null) || fail "nfpm could not make $target"
    done
    cmp "$stage/first/$target" "$stage/second/$target" || fail "two builds of $target differ"
    install -m 0644 "$stage/first/$target" "$out/$target"
    echo "packed $target"
}

build x86_64  amd64 deb "seraf_${version}_amd64.deb"
build aarch64 arm64 deb "seraf_${version}_arm64.deb"
build x86_64  amd64 rpm "seraf-${version}-1.x86_64.rpm"
build aarch64 arm64 rpm "seraf-${version}-1.aarch64.rpm"
