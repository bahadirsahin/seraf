#!/usr/bin/env bash
# Release notes (ADR 0021): the version's CHANGELOG.md section plus the image references.
#   release-notes.sh VERSION IMAGE_DIGEST [--allow-missing-changelog]   (dry runs pass the flag)
set -euo pipefail

fail() { echo "release-notes: $*" >&2; exit 1; }
[ $# -ge 2 ] || fail "usage: VERSION IMAGE_DIGEST [--allow-missing-changelog]"
version="$1" digest="$2" allow="${3:-}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "bad version '$version'"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "bad image digest '$digest'"
section=""
if [ -f CHANGELOG.md ]; then
    section="$(awk -v h="## [$version]" 'index($0, h) == 1 {on = 1; next} on && /^## \[/ {exit} on {print}' CHANGELOG.md)"
fi
if [ -z "$section" ]; then
    [ "$allow" = --allow-missing-changelog ] || fail "CHANGELOG.md has no section for $version"
    section="(dry run: no CHANGELOG.md section for $version)"
fi
printf '%s\n\n' "$section"
cat <<NOTES
## Container image

- \`docker.io/bahadirsahin/serafd:$version@$digest\`
- \`ghcr.io/bahadirsahin/serafd:$version@$digest\`

Verify before you run anything: download \`SHA256SUMS\`, \`SHA256SUMS.sigstore.json\` and \`run.sh\`,
check them with \`cosign verify-blob\` (exact identity
\`https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/v$version\`), then read and run \`run.sh\`.
NOTES
