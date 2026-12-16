#!/usr/bin/env bash
# Render scripts/run.sh.in into the release asset run.sh (ADR 0021). Only five kinds of value are
# substituted, each checked against a strict pattern first; there is no other templating.
#   release-render.sh VERSION COMMIT IMAGE_DIGEST FILES_DIR OUT_FILE
# FILES_DIR must hold the four seraf-VERSION-<arch>-<os>.tar.gz archives; their SHA-256 are baked in.
# Local dry run with dummy values (not a release):
#   d=$(mktemp -d); for t in x86_64-linux aarch64-linux aarch64-macos x86_64-macos; do
#     echo "$t" >"$d/seraf-0.0.0-$t.tar.gz"; done
#   scripts/release-render.sh 0.0.0 "$(git rev-parse HEAD)" "sha256:$(printf 0%.0s {1..64})" "$d" "$d/run.sh"
set -euo pipefail

fail() { echo "release-render: $*" >&2; exit 1; }
[ $# -eq 5 ] || fail "usage: VERSION COMMIT IMAGE_DIGEST FILES_DIR OUT_FILE"
version="$1" commit="$2" digest="$3" files="$4" out="$5"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "bad version '$version'"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "bad commit '$commit'"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "bad image digest '$digest'"
template="$(dirname "$0")/run.sh.in"
[ -f "$template" ] || fail "no $template"

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
hash_of() {
    local f="$files/seraf-$version-$1.tar.gz" h
    [ -f "$f" ] || fail "missing $f"
    h="$(sha256_of "$f")"
    [[ "$h" =~ ^[0-9a-f]{64}$ ]] || fail "bad hash for $f"
    echo "$h"
}

h_x86_64_linux="$(hash_of x86_64-linux)"
h_aarch64_linux="$(hash_of aarch64-linux)"
h_aarch64_macos="$(hash_of aarch64-macos)"
h_x86_64_macos="$(hash_of x86_64-macos)"
for h in "$h_x86_64_linux" "$h_aarch64_linux" "$h_aarch64_macos" "$h_x86_64_macos"; do
    [[ "$h" =~ ^[0-9a-f]{64}$ ]] || fail "empty or bad archive hash"
done
sed -e "s|@@VERSION@@|$version|g" \
    -e "s|@@COMMIT@@|$commit|g" \
    -e "s|@@IMAGE_DIGEST@@|$digest|g" \
    -e "s|@@SHA256_X86_64_LINUX@@|$h_x86_64_linux|g" \
    -e "s|@@SHA256_AARCH64_LINUX@@|$h_aarch64_linux|g" \
    -e "s|@@SHA256_AARCH64_MACOS@@|$h_aarch64_macos|g" \
    -e "s|@@SHA256_X86_64_MACOS@@|$h_x86_64_macos|g" \
    "$template" >"$out"
if grep -q '@@' "$out"; then fail "unreplaced placeholder left in $out"; fi
chmod 0755 "$out"
bash -n "$out"
echo "rendered $out"
