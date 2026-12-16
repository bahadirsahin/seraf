#!/usr/bin/env bash
# Release workflow, job "assemble": CycloneDX SBOMs from the cargo-auditable data (ADR 0021).
#   release-sbom.sh VERSION FILES_DIR AMD64.oci.tar ARM64.oci.tar
# One SBOM per archive in FILES_DIR (<archive name without .tar.gz>.cdx.json) and one per image
# platform (serafd-VERSION-image-<arch>.cdx.json). Needs trivy on PATH.
set -euo pipefail

fail() { echo "release-sbom: $*" >&2; exit 1; }
[ $# -eq 4 ] || fail "usage: VERSION FILES_DIR AMD64.oci.tar ARM64.oci.tar"
version="$1" files="$2" amd64="$3" arm64="$4"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "bad version '$version'"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
common=(--format cyclonedx --disable-telemetry --skip-version-check --no-progress --timeout 10m)

for archive in "$files"/seraf-*.tar.gz "$files"/serafd-*.tar.gz; do
    [ -f "$archive" ] || fail "no archives in $files"
    base="$(basename "$archive" .tar.gz)"
    mkdir "$tmp/$base"
    tar -xzf "$archive" -C "$tmp/$base" --no-same-owner
    trivy rootfs "${common[@]}" --output "$files/$base.cdx.json" "$tmp/$base"
done
trivy image "${common[@]}" --input "$amd64" --output "$files/serafd-$version-image-amd64.cdx.json"
trivy image "${common[@]}" --input "$arm64" --output "$files/serafd-$version-image-arm64.cdx.json"
for f in "$files"/*.cdx.json; do jq -e '.bomFormat == "CycloneDX"' "$f" >/dev/null || fail "$f is not a CycloneDX SBOM"; done
