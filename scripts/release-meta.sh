#!/usr/bin/env bash
# Release workflow, job "meta": decide what kind of run this is and, for a tag run, refuse to go on
# unless every release rule holds (ADR 0021). Writes step outputs to $GITHUB_OUTPUT.
#   tag run  (push of refs/tags/v*): the tag is annotated, SSH-signed by a key in
#            .github/allowed_signers (the file must exist: fail closed) and points at $GITHUB_SHA;
#            that commit is on main; the workspace version equals the tag; CHANGELOG.md has a section
#            for it; the "CI OK" check of the ci.yml push run on that commit succeeded
#            (accepted only from the GitHub Actions app).
#   dry run  (pull_request, workflow_dispatch): version from Cargo.toml, no tag checks, publish=false.
# Env: GITHUB_EVENT_NAME, GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY, GITHUB_OUTPUT, GH_TOKEN (tag runs).
set -euo pipefail

fail() { echo "release-meta: $*" >&2; exit 1; }
cd "$(git rev-parse --show-toplevel)"
# shellcheck source=/dev/null
. scripts/release-lib.sh

event="${GITHUB_EVENT_NAME:?}"
ref="${GITHUB_REF:?}"
sha="${GITHUB_SHA:?}"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail "GITHUB_SHA is not a full commit id"
[ "$(git rev-parse HEAD)" = "$sha" ] || fail "the checkout is not $sha; check out with ref: github.sha"

cargo_version="$(workspace_version)"
is_release_version "$cargo_version" || fail "Cargo.toml version '$cargo_version' is not X.Y.Z or X.Y.Z-rc.N"

publish=false
tag=""
version="$cargo_version"

if [ "$event" = push ] && [[ "$ref" == refs/tags/v* ]]; then
    publish=true
    tag="${ref#refs/tags/}"
    version="${tag#v}"
    is_release_version "$version" || fail "tag '$tag' is not vX.Y.Z or vX.Y.Z-rc.N"

    git fetch --no-tags --quiet origin "+refs/tags/$tag:refs/tags/$tag" "+refs/heads/main:refs/remotes/origin/main"
    [ "$(git cat-file -t "refs/tags/$tag")" = tag ] || fail "$tag is a lightweight tag; create it with 'git tag -s'"
    [ "$(git cat-file tag "refs/tags/$tag" | sed -n 's/^tag //p;/^$/q')" = "$tag" ] \
        || fail "the signed tag object is named differently from $tag"
    [ "$(git rev-parse "refs/tags/$tag^{commit}")" = "$sha" ] || fail "$tag does not point at $sha"

    signers=.github/allowed_signers
    [ -s "$signers" ] || fail "$signers is missing or empty; add the maintainer's SSH signing key (fail closed)"
    git -c "gpg.ssh.allowedSignersFile=$signers" tag -v "$tag" \
        || fail "$tag is not signed by a key in $signers"

    git merge-base --is-ancestor "$sha" refs/remotes/origin/main || fail "$sha is not on main"
    [ "$cargo_version" = "$version" ] || fail "Cargo.toml version is $cargo_version but the tag is $tag"
    changelog_has "$version" || fail "CHANGELOG.md has no '## [$version]' section"

    # "CI OK" counts only from the GitHub Actions app, for the push run of ci.yml on this commit.
    ci_ok "${GITHUB_REPOSITORY:?}" "$sha" || fail "no successful 'CI OK' from ci.yml (push) on $sha"
fi

prerelease=false
[[ "$version" == *-rc.* ]] && prerelease=true
sde="$(git log -1 --format=%ct "$sha")"

{
    echo "version=$version"
    echo "tag=$tag"
    echo "commit=$sha"
    echo "source_date_epoch=$sde"
    echo "publish=$publish"
    echo "prerelease=$prerelease"
} >>"${GITHUB_OUTPUT:?}"
echo "release-meta: version=$version publish=$publish prerelease=$prerelease commit=$sha"
