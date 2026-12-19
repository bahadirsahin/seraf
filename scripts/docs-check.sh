#!/usr/bin/env bash
# docs-check.sh: build the docs site and check it. Run it from anywhere; `just docs-check` calls it.
#
#   1. mdbook build (book.toml, docs/SUMMARY.md) into target/book;
#   2. the built site loads nothing from another origin (script, stylesheet, font, image, frame,
#      CSS url()): the site has no tracking and works offline;
#   3. lychee --offline over the built HTML: broken internal links, anchors and images fail.
#      A link from a page to a repository file that the site does not contain also fails there:
#      write those as full https://github.com/bahadirsahin/seraf/... URLs.
#
# Tools: the official mdBook and lychee release binaries, pinned below. `scripts/docs-check.sh
# --fetch` downloads them into .tools/bin (git-ignored) after checking their SHA-256; without it
# the script uses .tools/bin, then PATH, and fails with a hint when a tool is missing or has a
# different version. Nothing is installed system-wide.
set -euo pipefail

MDBOOK_VERSION="0.5.4"
LYCHEE_VERSION="0.24.2"
# SHA-256 of the release archives for aarch64-apple-darwin and x86_64-unknown-linux-gnu.
MDBOOK_SHA_DARWIN_ARM64="03e8a6d8b13a2971e0b3280affd03b388373c1485e26f73407c3a76b0b1838df"
LYCHEE_SHA_DARWIN_ARM64="c9d3740ea2d891854d37116c9fba840f37b6e7c89d330e7db84ac333631c4977"
MDBOOK_SHA_LINUX_X64="3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7"
LYCHEE_SHA_LINUX_X64="1f4e0ef7f6554a6ed33dd7ac144fb2e1bbed98598e7af973042fc5cd43951c9a"

fail() { echo "docs-check: $*" >&2; exit 1; }

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
tools="$root/.tools"

fetch() {
  local os arch mdbook_asset mdbook_sha lychee_asset lychee_sha dl
  os="$(uname -s)"; arch="$(uname -m)"
  case "$os-$arch" in
    Darwin-arm64)
      mdbook_asset="mdbook-v${MDBOOK_VERSION}-aarch64-apple-darwin.tar.gz"; mdbook_sha="$MDBOOK_SHA_DARWIN_ARM64"
      lychee_asset="lychee-aarch64-apple-darwin.tar.gz"; lychee_sha="$LYCHEE_SHA_DARWIN_ARM64" ;;
    Linux-x86_64)
      mdbook_asset="mdbook-v${MDBOOK_VERSION}-x86_64-unknown-linux-gnu.tar.gz"; mdbook_sha="$MDBOOK_SHA_LINUX_X64"
      lychee_asset="lychee-x86_64-unknown-linux-gnu.tar.gz"; lychee_sha="$LYCHEE_SHA_LINUX_X64" ;;
    *) fail "no pinned download for $os-$arch: install mdbook $MDBOOK_VERSION and lychee $LYCHEE_VERSION yourself" ;;
  esac
  [ "$mdbook_sha" != "__FILL__" ] && [ "$lychee_sha" != "__FILL__" ] || fail "the SHA-256 for $os-$arch is not pinned yet"
  dl="$(mktemp -d)"
  trap 'rm -rf "${dl:-}"' EXIT
  mkdir -p "$tools/bin"
  curl --proto '=https' --tlsv1.2 -fsSL -o "$dl/mdbook.tgz" \
    "https://github.com/rust-lang/mdBook/releases/download/v${MDBOOK_VERSION}/${mdbook_asset}"
  curl --proto '=https' --tlsv1.2 -fsSL -o "$dl/lychee.tgz" \
    "https://github.com/lycheeverse/lychee/releases/download/lychee-v${LYCHEE_VERSION}/${lychee_asset}"
  printf '%s  %s\n%s  %s\n' "$mdbook_sha" "$dl/mdbook.tgz" "$lychee_sha" "$dl/lychee.tgz" | shasum -a 256 -c - >/dev/null \
    || fail "checksum mismatch: nothing was extracted"
  mkdir "$dl/m" "$dl/l"
  tar -xzf "$dl/mdbook.tgz" -C "$dl/m"
  tar -xzf "$dl/lychee.tgz" -C "$dl/l"
  cp "$dl/m/mdbook" "$tools/bin/mdbook"
  cp "$(find "$dl/l" -type f -name lychee -perm -u+x | head -n1)" "$tools/bin/lychee"
  echo "docs-check: mdbook $MDBOOK_VERSION and lychee $LYCHEE_VERSION are in $tools/bin"
}

[ "${1:-}" = "--fetch" ] && { fetch; shift; [ $# -eq 0 ] || fail "usage: docs-check.sh [--fetch]"; }

find_tool() { # name -> path
  if [ -x "$tools/bin/$1" ]; then echo "$tools/bin/$1"; elif command -v "$1" >/dev/null 2>&1; then command -v "$1"; else
    fail "$1 is missing: run scripts/docs-check.sh --fetch"; fi
}
mdbook="$(find_tool mdbook)"; lychee="$(find_tool lychee)"
found="$("$mdbook" --version)"; [ "$found" = "mdbook v$MDBOOK_VERSION" ] || fail "expected mdbook $MDBOOK_VERSION, found $found"
found="$("$lychee" --version)"; [ "$found" = "lychee $LYCHEE_VERSION" ] || fail "expected lychee $LYCHEE_VERSION, found $found"

out="$root/target/book"
rm -rf "$out"
"$mdbook" build

# 2. Nothing is loaded from another origin. Links the reader clicks (<a href>) are fine.
bad=0
while IFS= read -r f; do
  if grep -nE '<(script|img|iframe|source|video|audio|embed)[^>]*[[:space:]](src|srcset)="(https?:)?//' "$f" \
     || grep -nE '<link[^>]*[[:space:]]href="(https?:)?//' "$f" \
     || grep -nE '(url\(|@import)[[:space:]]*["'\'']?(https?:)?//' "$f"; then
    echo "docs-check: $f loads something from another origin" >&2; bad=1
  fi
done < <(find "$out" -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' \))
[ "$bad" -eq 0 ] || exit 1

# 3. Links inside the built site.
"$lychee" --offline --include-fragments --no-progress --root-dir "$out" "$out"
echo "docs-check: ok"
