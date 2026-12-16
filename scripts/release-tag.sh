#!/usr/bin/env bash
# `just release-tag [--print-only]` (ADR 0013, ADR 0021). Runs on the maintainer's machine.
# Checks: on main equal to origin/main, clean tree, HEAD is the merged release commit
# ("chore(release): vX.Y.Z"), Cargo.toml and CHANGELOG.md agree, the tag exists neither locally nor on
# origin, "CI OK" is green on HEAD (ci.yml push run), SSH signing is set up and the signing key is
# listed in .github/allowed_signers. Then PRINTS the exact tag and push commands and runs them only
# after you type the version. Pushing the tag starts the release workflow.
set -euo pipefail

fail() { echo "release-tag: $*" >&2; exit 1; }
cd "$(git rev-parse --show-toplevel)"
# shellcheck source=/dev/null
. scripts/release-lib.sh

print_only=false
case "${1:-}" in
    --print-only) print_only=true ;;
    "") ;;
    *) fail "usage: release-tag.sh [--print-only]" ;;
esac
for tool in git gh ssh-keygen; do
    command -v "$tool" >/dev/null 2>&1 || fail "'$tool' is not installed"
done

[ -z "$(git status --porcelain)" ] || fail "the working tree is not clean"
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || fail "switch to main first"
git fetch --quiet origin main
sha="$(git rev-parse HEAD)"
[ "$sha" = "$(git rev-parse origin/main)" ] || fail "main is not equal to origin/main; run 'git pull --ff-only'"

version="$(workspace_version)"
is_release_version "$version" || fail "Cargo.toml version '$version' is not X.Y.Z or X.Y.Z-rc.N"
tag="v$version"
subject="$(git log -1 --format=%s)"
case "$subject" in
    "chore(release): $tag" | "chore(release): $tag ("*) ;;
    *) fail "HEAD is '$subject', not the merged release commit 'chore(release): $tag'" ;;
esac
changelog_has "$version" || fail "CHANGELOG.md has no '## [$version]' section"
if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null; then fail "tag $tag already exists locally"; fi
remote_tags="$(git ls-remote --tags origin "refs/tags/$tag")"
[ -z "$remote_tags" ] || fail "tag $tag already exists on origin; a release is never re-tagged, use the next version"

repo="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
ci_ok "$repo" "$sha" || fail "'CI OK' is not green on $sha"

[ "$(git config --get gpg.format || true)" = ssh ] || fail "set 'git config gpg.format ssh' (tags are SSH-signed)"
key="$(git config --get user.signingkey || true)"
[ -n "$key" ] || fail "set 'git config user.signingkey' to your SSH public key"
case "$key" in
    key::*) pub="${key#key::}" ;;
    ssh-* | ecdsa-* | sk-*) pub="$key" ;;
    *)
        keyfile="${key/#\~/$HOME}"
        if [ -f "$keyfile.pub" ]; then keyfile="$keyfile.pub"; fi
        [ -f "$keyfile" ] || fail "user.signingkey '$key' is not a file"
        pub="$(cat "$keyfile")"
        ;;
esac
keybody="$(printf '%s\n' "$pub" | awk '{print $2}')"
[ -n "$keybody" ] || fail "cannot read the public key from user.signingkey"
[ -s .github/allowed_signers ] || fail ".github/allowed_signers is missing: the release workflow would reject the tag"
grep -qF -- "$keybody" .github/allowed_signers || fail "your signing key is not in .github/allowed_signers: the release workflow would reject the tag"

cmd_tag="git tag -s -a $tag -m \"seraf $tag\" $sha"
cmd_push="git push origin $tag"
echo "About to create and push the signed tag for release $version at $sha:"
echo "  $cmd_tag"
echo "  $cmd_push"
if [ "$print_only" = true ]; then exit 0; fi
printf 'Type the tag (%s) to run these commands: ' "$tag"
read -r answer
[ "$answer" = "$tag" ] || fail "not confirmed; nothing was done"
git tag -s -a "$tag" -m "seraf $tag" "$sha"
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers tag -v "$tag"
git push origin "$tag"
echo "Pushed $tag. Open the Actions tab, read the 'assemble' summary (image digest, SHA256SUMS), then approve the 'release' environment."
echo "Check that the Docker Hub token has not expired before approving."
