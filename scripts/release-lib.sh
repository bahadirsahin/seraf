#!/usr/bin/env bash
# Shared helpers for the release scripts (sourced, not run). Work with macOS's bash 3.2.
# Callers set `set -euo pipefail` and run from the repository root.

# is_release_version V: V is X.Y.Z or X.Y.Z-rc.N (no leading zeros).
is_release_version() {
    local re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$'
    [[ "$1" =~ $re ]]
}

# has_ssh_signature TEXT: the text of a tag object (git cat-file tag) carries an SSH signature block.
# git picks the verifier from the block it finds, so a tag with a PGP or X.509 block must not pass.
has_ssh_signature() {
    case "$1" in *"-----BEGIN SSH SIGNATURE-----"*) return 0 ;; *) return 1 ;; esac
}

# verify_ssh_tag REF SIGNERS_FILE: REF is an annotated tag whose object holds an SSH signature by a key
# in SIGNERS_FILE. Only the SSH verifier can run: the gpg programs are replaced by `false`.
verify_ssh_tag() {
    local obj
    obj="$(git cat-file tag "$1")" || return 1
    has_ssh_signature "$obj" || { echo "$1 has no SSH signature" >&2; return 1; }
    git -c gpg.format=ssh -c gpg.program=false -c gpg.openpgp.program=false -c gpg.x509.program=false \
        -c "gpg.ssh.allowedSignersFile=$2" verify-tag "$1"
}

# The [workspace.package] version of Cargo.toml (or of the Cargo.toml-style file given as $1).
workspace_version() {
    sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "${1:-Cargo.toml}"
}

# changelog_has VERSION: CHANGELOG.md has a "## [VERSION]" heading.
changelog_has() {
    grep -Eq "^## \\[$(printf '%s' "$1" | sed 's/[.]/\\./g')\\]" CHANGELOG.md
}

# ci_ok REPO SHA: true only if a "CI OK" check run, reported by the GitHub Actions app, succeeded and
# belongs to the push run of .github/workflows/ci.yml on exactly SHA. Needs `gh` with read access to
# checks and actions.
ci_ok() {
    local repo="$1" sha="$2" urls url run_id run run_path run_event run_sha run_conclusion
    urls="$(gh api "repos/$repo/commits/$sha/check-runs?check_name=CI%20OK&per_page=100" \
        --jq '.check_runs[] | select(.app.slug == "github-actions" and .status == "completed" and .conclusion == "success") | .details_url')"
    for url in $urls; do
        run_id="$(printf '%s\n' "$url" | sed -n 's#^https://github\.com/[^/]*/[^/]*/actions/runs/\([0-9][0-9]*\)/job/.*#\1#p')"
        [ -n "$run_id" ] || continue
        run="$(gh api "repos/$repo/actions/runs/$run_id" --jq '[.path, .event, .head_sha, .conclusion] | @tsv')"
        IFS=$'\t' read -r run_path run_event run_sha run_conclusion <<<"$run"
        if [[ "$run_path" =~ ^\.github/workflows/ci\.yml(@.*)?$ ]] && [ "$run_event" = push ] \
            && [ "$run_sha" = "$sha" ] && [ "$run_conclusion" = success ]; then
            return 0
        fi
    done
    return 1
}
