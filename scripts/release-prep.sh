#!/usr/bin/env bash
# `just release-prep [VERSION]` (ADR 0013, ADR 0021). Runs on the maintainer's machine.
# Checks: clean tree, on main, main equals origin/main, "CI OK" is green on that commit (from the
# ci.yml push run). Then runs release-plz on a new release/vX.Y.Z branch: `release-plz update` picks the
# version from the Conventional Commits; with VERSION (needed for X.Y.Z-rc.N) it runs `release-plz
# update` for the changelog and then `release-plz set-version VERSION`. scripts/release-changelog.sh
# merges the per-crate changelog sections. It also refreshes fuzz/Cargo.lock (own workspace) when
# fuzz/ exists. Config: release-plz.toml.
# Commits the result and prints the push and PR commands.
# Needs: git, gh (logged in), cargo, release-plz. Must work with macOS's bash 3.2.
set -euo pipefail

fail() { echo "release-prep: $*" >&2; exit 1; }

# Registry packages of a lock file (stdin): name, version, source and checksum, sorted. Our own path
# crates have no source and are left out.
registry_packages() {
    awk '
        /^\[\[package\]\]/ { if (name != "" && source != "") print name, version, source, sum; name = version = source = sum = "" }
        /^name = /     { name = $3 }
        /^version = /  { version = $3 }
        /^source = /   { source = $3 }
        /^checksum = / { sum = $3 }
        END { if (name != "" && source != "") print name, version, source, sum }
    ' | sort
}
# True when the lock file differs from HEAD only in packages without a source (our own path crates).
only_path_crates_changed() {
    [ "$(git show "HEAD:$1" | registry_packages)" = "$(registry_packages <"$1")" ]
}

cd "$(git rev-parse --show-toplevel)"
# shellcheck source=/dev/null
. scripts/release-lib.sh

wanted="${1:-}"
[ $# -le 1 ] || fail "usage: release-prep.sh [X.Y.Z|X.Y.Z-rc.N]"
if [ -n "$wanted" ]; then is_release_version "$wanted" || fail "'$wanted' is not X.Y.Z or X.Y.Z-rc.N"; fi
for tool in git gh cargo release-plz; do
    command -v "$tool" >/dev/null 2>&1 || fail "'$tool' is not installed"
done
# release-plz.toml is written for this exact version; a newer one may change its defaults.
release_plz_version="0.5.0"
[ "$(release-plz --version)" = "release-plz $release_plz_version" ] ||
    fail "need release-plz $release_plz_version: cargo install --locked release-plz@$release_plz_version"

[ -z "$(git status --porcelain)" ] || fail "the working tree is not clean; commit or stash your changes"
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || fail "switch to main first"
git fetch --quiet origin main
head="$(git rev-parse HEAD)"
[ "$head" = "$(git rev-parse origin/main)" ] || fail "main is not up to date with origin/main; run 'git pull --ff-only'"
repo="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
ci_ok "$repo" "$head" || fail "'CI OK' is not green on $head yet; wait for the CI run on main"

# release-plz 0.5.0 (git_only) sees only vX.Y.Z tags: after a pre-release tag it would miss the
# commits since that tag and set-version would rename an old section. Such releases are prepared
# by hand (docs/release.md, "Release candidates and the first final release").
# The tags on origin, not local ones (a stale local tag could hide the newest pre-release).
newest_tag="$(git -c versionsort.suffix=- ls-remote --tags --refs --sort=-v:refname origin 'v*' | sed -n '1s#.*refs/tags/##p')"
case "$newest_tag" in
    *-*) fail "the newest tag is the pre-release $newest_tag, which release-plz cannot see; prepare this release by hand (docs/release.md)" ;;
esac
sections_before="$(grep -c '^## \[[0-9]' CHANGELOG.md || true)"

if [ -n "$wanted" ]; then git switch -c "release/v$wanted"; else git switch -c release/next; fi
# update writes one CHANGELOG.md section per crate; release-changelog.sh merges them into one.
# With VERSION, set-version then sets the exact version and renames that section.
release-plz update
scripts/release-changelog.sh "$(workspace_version)"
# Fail closed if release-plz wrote no new section: set-version would otherwise rename an old one.
[ "$(grep -c '^## \[[0-9]' CHANGELOG.md || true)" -gt "$sections_before" ] ||
    fail "release-plz wrote no new CHANGELOG.md section (no changes it can see since the last vX.Y.Z tag); prepare this release by hand (docs/release.md)"
if [ -n "$wanted" ]; then release-plz set-version "$wanted"; fi
cargo update --workspace
# The fuzz harness is its own workspace with its own Cargo.lock, which lists our crates with their
# version: refresh it, and let only those path crates change (never a registry dependency).
if [ -f fuzz/Cargo.toml ]; then
    cargo update --workspace --manifest-path fuzz/Cargo.toml
    only_path_crates_changed fuzz/Cargo.lock || fail "fuzz/Cargo.lock changed more than the versions of our crates; run 'git checkout fuzz/Cargo.lock' and look at 'cargo update --workspace --manifest-path fuzz/Cargo.toml'"
fi
git diff --quiet HEAD -- Cargo.toml && fail "release-plz left the workspace version unchanged; pass the version, e.g. just release-prep 0.1.0"
version="$(workspace_version)"
is_release_version "$version" || fail "release-plz left version '$version' in Cargo.toml"
if [ -n "$wanted" ] && [ "$version" != "$wanted" ]; then fail "Cargo.toml says $version, expected $wanted"; fi
changelog_has "$version" || fail "CHANGELOG.md has no '## [$version]' section after release-plz; fix it by hand"
if [ -z "$wanted" ]; then git branch -m "release/v$version"; fi
cargo check --workspace --locked
if [ -f fuzz/Cargo.toml ]; then cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml >/dev/null; fi

git add Cargo.toml Cargo.lock CHANGELOG.md
if [ -f fuzz/Cargo.toml ]; then git add fuzz/Cargo.lock; fi
git commit --message "chore(release): v$version"
cat <<NEXT

Prepared release v$version on branch release/v$version. Next:
  git push -u origin release/v$version
  gh pr create --title "chore(release): v$version" --body "Release v$version (ADR 0013)."
After the pull request is squash-merged and CI is green on main: just release-tag
NEXT
