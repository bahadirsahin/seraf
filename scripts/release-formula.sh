#!/usr/bin/env bash
# Render packaging/seraf.rb.in into the Homebrew formula (ADR 0032). Final versions only.
#   release-formula.sh VERSION FILES_DIR OUT_FILE
# FILES_DIR holds the four seraf-VERSION-<arch>-<os>.tar.gz archives; their SHA-256 go into the formula.
set -euo pipefail

fail() { echo "release-formula: $*" >&2; exit 1; }
[ $# -eq 3 ] || fail "usage: VERSION FILES_DIR OUT_FILE"
version="$1" files="$2" out="$3"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "bad version '$version' (a release candidate gets no formula)"
template="$(dirname "${BASH_SOURCE[0]}")/../packaging/seraf.rb.in"
[ -f "$template" ] || fail "no $template"

text="$(<"$template")"
text="${text//@VERSION@/$version}"
for target in aarch64-macos x86_64-macos aarch64-linux x86_64-linux; do
    f="$files/seraf-$version-$target.tar.gz"
    [ -f "$f" ] || fail "missing $f"
    if command -v sha256sum >/dev/null 2>&1; then h="$(sha256sum "$f")"; else h="$(shasum -a 256 "$f")"; fi
    h="${h%% *}"
    [[ "$h" =~ ^[0-9a-f]{64}$ ]] || fail "could not hash $f"
    key="@SHA256_$(tr 'a-z-' 'A-Z_' <<<"$target")@"
    case "$text" in *"$key"*) ;; *) fail "the template has no $key" ;; esac
    text="${text//"$key"/$h}"
done
case "$text" in *@[A-Z]*) fail "the template has an unknown placeholder" ;; esac
printf '%s\n' "$text" >"$out"
echo "rendered $out"
