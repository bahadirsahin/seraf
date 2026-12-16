#!/usr/bin/env bash
# Build and read the multi-arch image index of a release (ADR 0021), so its digest is known
# before anybody approves the publish.
#   build LAYOUT VERSION AMD64.oci.tar ARM64.oci.tar
#       merge the two per-architecture OCI archives (from `scripts/image.sh release`) into the OCI
#       layout LAYOUT, write the image index (canonical JSON, so the digest is a pure function of the
#       inputs), reference it as tag "release" and print the index digest.
#   digest LAYOUT
#       recompute the index digest from the blobs (not from index.json alone) and print it.
#   platform LAYOUT amd64|arm64
#       print the manifest digest of that platform.
# Needs: bash, tar, jq, sha256sum or shasum.
set -euo pipefail

fail() { echo "release-index: $*" >&2; exit 1; }

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
size_of() { wc -c <"$1" | tr -d '[:space:]'; }
valid_digest() { [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "bad digest '$1'"; }
blob() { echo "$1/blobs/sha256/${2#sha256:}"; }

tmp=""   # global: the EXIT trap runs after build() returns
index_media='application/vnd.oci.image.index.v1+json'

# digest LAYOUT: the one manifest in index.json must be an image index whose blob hashes to its name.
digest() {
    local layout="$1" d
    [ -f "$layout/oci-layout" ] && [ -f "$layout/index.json" ] || fail "$layout is not an OCI layout"
    [ "$(jq '.manifests | length' "$layout/index.json")" = 1 ] || fail "index.json must list exactly one entry"
    d="$(jq -r '.manifests[0].digest' "$layout/index.json")"
    valid_digest "$d"
    [ "$(jq -r '.manifests[0].mediaType' "$layout/index.json")" = "$index_media" ] || fail "entry is not an image index"
    [ -f "$(blob "$layout" "$d")" ] || fail "index blob $d is missing"
    [ "sha256:$(sha256_of "$(blob "$layout" "$d")")" = "$d" ] || fail "index blob does not match $d"
    echo "$d"
}

# platform LAYOUT ARCH
platform() {
    local layout="$1" arch="$2" idx d
    idx="$(digest "$layout")"
    d="$(jq -r --arg a "$arch" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a) | .digest' "$(blob "$layout" "$idx")")"
    valid_digest "$d"
    echo "$d"
}

build() {
    local layout="$1" version="$2" arch
    shift 2
    [ $# -eq 2 ] || fail "usage: build LAYOUT VERSION AMD64.tar ARM64.tar"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "bad version '$version'"
    [ ! -e "$layout" ] || fail "$layout exists"
    tmp="$(mktemp -d)"
    trap 'if [ -n "$tmp" ]; then rm -rf "$tmp"; fi' EXIT
    mkdir -p "$layout/blobs/sha256"
    local entries=()
    for arch in amd64 arm64; do
        local tar="$1"
        shift
        mkdir "$tmp/$arch"
        tar -xf "$tar" -C "$tmp/$arch" --no-same-owner
        [ "$(jq '.manifests | length' "$tmp/$arch/index.json")" = 1 ] || fail "$arch archive must hold exactly one manifest"
        local m
        m="$(jq -r '.manifests[0].digest' "$tmp/$arch/index.json")"
        valid_digest "$m"
        # Blobs are content-addressed and the archives share some (base layers), and tar may
        # extract them read-only: copy blobs the layout lacks, and require shared ones to be identical.
        local f
        for f in "$tmp/$arch/blobs/sha256/"*; do
            if [ -e "$layout/blobs/sha256/${f##*/}" ]; then
                cmp -s "$f" "$layout/blobs/sha256/${f##*/}" || fail "blob ${f##*/} differs between arches"
            else
                cp "$f" "$layout/blobs/sha256/"
            fi
        done
        local mb
        mb="$(blob "$layout" "$m")"
        [ "sha256:$(sha256_of "$mb")" = "$m" ] || fail "$arch manifest does not match its digest"
        [ "$(jq -r '.mediaType' "$mb")" = 'application/vnd.oci.image.manifest.v1+json' ] || fail "$arch entry is not an OCI image manifest"
        local cfg
        cfg="$(jq -r '.config.digest' "$mb")"
        valid_digest "$cfg"
        [ "$(jq -r '.os + "/" + .architecture' "$(blob "$layout" "$cfg")")" = "linux/$arch" ] || fail "$arch archive holds the wrong platform"
        entries+=("$(jq -cn --arg d "$m" --argjson s "$(size_of "$mb")" --arg a "$arch" \
            '{mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $d, size: $s, platform: {architecture: $a, os: "linux"}}')")
    done
    local index
    index="$(printf '%s\n' "${entries[@]}" | jq -cSs --arg v "$version" '{
        schemaVersion: 2,
        mediaType: "application/vnd.oci.image.index.v1+json",
        manifests: (sort_by(.platform.architecture)),
        annotations: {
            "org.opencontainers.image.source": "https://github.com/bahadirsahin/seraf",
            "org.opencontainers.image.description": "Seraf server: secrets and configuration for CI runners over mutual TLS",
            "org.opencontainers.image.licenses": "Apache-2.0",
            "org.opencontainers.image.version": $v
        }}')"
    printf '%s' "$index" >"$tmp/index.blob"
    local idx
    idx="sha256:$(sha256_of "$tmp/index.blob")"
    cp "$tmp/index.blob" "$(blob "$layout" "$idx")"
    printf '%s' '{"imageLayoutVersion":"1.0.0"}' >"$layout/oci-layout"
    jq -cn --arg d "$idx" --argjson s "$(size_of "$tmp/index.blob")" \
        '{schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json", manifests: [{mediaType: "application/vnd.oci.image.index.v1+json", digest: $d, size: $s, annotations: {"org.opencontainers.image.ref.name": "release"}}]}' \
        >"$layout/index.json"
    [ "$(digest "$layout")" = "$idx" ] || fail "internal error: digest mismatch"
    echo "$idx"
}

case "${1:-}" in
    build) shift; build "$@" ;;
    digest) [ $# -eq 2 ] || fail "usage: digest LAYOUT"; digest "$2" ;;
    platform) [ $# -eq 3 ] || fail "usage: platform LAYOUT amd64|arm64"; platform "$2" "$3" ;;
    *) echo "usage: $0 build|digest|platform ..." >&2; exit 2 ;;
esac
