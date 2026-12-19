#!/usr/bin/env bash
# Rebuild a published release and compare the result with what was published (ADR 0014, ADR 0021;
# docs/release.md, "Reproduce a release"). Called by `just reproduce` and by the workflow
# reproduce.yml. Must work with macOS's bash 3.2.
#
#   reproduce.sh VERSION [--arch amd64|arm64|both] [--with-macos]
#
# VERSION is X.Y.Z or X.Y.Z-rc.N. The default architecture is the Docker host's. Exit status:
#   0  every compared item matches
#   1  at least one compared item differs (a release that does not rebuild can mean a compromised
#      build: report it privately, see SECURITY.md)
#   2  something could not be checked (tool missing, download failed, build failed, bad usage ...).
#      Nothing that could not be compared is ever shown as a match.
#
# Order of trust. Nothing from the tag runs before its signature is verified:
#   1. fetch the tag and verify its SSH signature with .github/allowed_signers of THIS checkout;
#   2. only then check out a clean copy of the tag's commit (target/reproduce/vVERSION/src);
#   3. verify SHA256SUMS with cosign (exact identity of the tag's release workflow), then run.sh;
#   4. read the image index digest from run.sh by parsing it (never by running it), fetch the index
#      from the registry by that digest and check its hash.
# Which scripts do what: the build is driven by THIS checkout's scripts/image.sh ("reproduce" mode)
# with the tag's source tree as the build context and the tag's docker/Dockerfile, because older
# tags have no "reproduce" mode. Packaging, the image index, rendering run.sh and the macOS build use
# the tag's own scripts, which made the published files. Those scripts and the build itself run
# code from the tag, after its signature was verified.
#
# Everything from the network is untrusted: values are checked with strict patterns before use, a
# downloaded file is used only after its hash was checked, and nothing is evaluated.
# Needs: git, curl, jq, tar, cosign 3 or newer, Docker with buildx (bash, sha256sum or shasum).
# Env: SERAF_REGISTRY (docker.io | ghcr.io, default docker.io), SERAF_REPRODUCE_DIR (absolute path
# for the work files, default target/reproduce; use it when the checkout path has white space and
# you pass --with-macos).
set -euo pipefail

REPO='bahadirsahin/seraf'
IMAGE_NAME='bahadirsahin/serafd'
REPO_URL="https://github.com/$REPO.git"
DOWNLOAD_BASE="https://github.com/$REPO/releases/download"
CERT_ISSUER='https://token.actions.githubusercontent.com'

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$script_dir/release-lib.sh"

usage() {
    echo "usage: $0 VERSION [--arch amd64|arm64|both] [--with-macos]" >&2
}

# ---- pure parts (no network, no files except where a function says so; tested offline)

# parse_args ARGS...: sets want_version (X.Y.Z), want_arch ("" = the host's, amd64, arm64 or both)
# and want_macos (0 or 1). On bad input it sets ARGS_ERROR and returns 1 (ARGS_ERROR=help for -h).
parse_args() {
    want_version="" want_arch="" want_macos=0 ARGS_ERROR=""
    local a
    while [ $# -gt 0 ]; do
        a="$1"
        shift
        case "$a" in
            --arch)
                [ $# -gt 0 ] || { ARGS_ERROR="--arch needs a value"; return 1; }
                set_arch "$1" || return 1
                shift
                ;;
            --arch=*) set_arch "${a#--arch=}" || return 1 ;;
            --with-macos) want_macos=1 ;;
            -h | --help) ARGS_ERROR=help; return 1 ;;
            -*) ARGS_ERROR="unknown option '$a'"; return 1 ;;
            *)
                [ -z "$want_version" ] || { ARGS_ERROR="more than one version given"; return 1; }
                want_version="${a#v}"
                ;;
        esac
    done
    [ -n "$want_version" ] || { ARGS_ERROR="no version given"; return 1; }
    if [ "${#want_version}" -gt 40 ] || ! is_release_version "$want_version"; then
        ARGS_ERROR="'$want_version' is not X.Y.Z or X.Y.Z-rc.N"
        return 1
    fi
}

set_arch() {
    [ -z "$want_arch" ] || { ARGS_ERROR="--arch given twice"; return 1; }
    case "$1" in
        amd64 | arm64 | both) want_arch="$1" ;;
        *) ARGS_ERROR="--arch must be amd64, arm64 or both, got '$1'"; return 1 ;;
    esac
}

# resolve_archs HOST_ARCH: sets archs to the architectures to build, e.g. "amd64 arm64".
resolve_archs() {
    case "$1" in amd64 | arm64) ;; *) ARGS_ERROR="unsupported Docker host architecture '$1'"; return 1 ;; esac
    case "${want_arch:-$1}" in
        both) archs="amd64 arm64" ;;
        amd64) archs=amd64 ;;
        arm64) archs=arm64 ;;
    esac
}

# arch_triple ARCH: the name part of the release files.
arch_triple() {
    case "$1" in amd64) echo x86_64-linux ;; arm64) echo aarch64-linux ;; *) return 1 ;; esac
}

# Results. EXPECTED holds one item name per line: every one of them needs a result, or the run
# cannot end in 0. RESULTS holds "item<TAB>status<TAB>detail" lines. Status: MATCH, MISMATCH, ERROR
# (could not be compared) or SKIP (not compared on purpose; never counts as a match).
EXPECTED=""
RESULTS=""
expect_item() { EXPECTED="$EXPECTED$1"$'\n'; }
record() { RESULTS="$RESULTS$1"$'\t'"$2"$'\t'"$3"$'\n'; }

# compare_value ITEM PUBLISHED REBUILT: a missing or malformed side is an ERROR, never a match.
compare_value() {
    local item="$1" pub="$2" built="$3" re='^(sha256:)?[0-9a-f]{64}$'
    if ! [[ "$pub" =~ $re ]]; then
        record "$item" ERROR "the published value is missing or malformed"
    elif ! [[ "$built" =~ $re ]]; then
        record "$item" ERROR "the rebuilt value is missing or malformed"
    elif [ "$pub" = "$built" ]; then
        record "$item" MATCH "$built"
    else
        record "$item" MISMATCH "published $pub, rebuilt $built"
    fi
}

# verdict: builds TABLE from EXPECTED and RESULTS and returns the exit status: 1 if any item
# differs, else 2 if any expected item has no match (error or no result) or nothing matched at all,
# else 0.
verdict() {
    local item worst r_item r_status r_detail line n_match=0 n_mismatch=0 n_error=0
    TABLE=""
    while IFS= read -r item; do
        [ -n "$item" ] || continue
        worst=""
        while IFS=$'\t' read -r r_item r_status r_detail; do
            [ "$r_item" = "$item" ] || continue
            case "$r_status" in
                MISMATCH) worst=MISMATCH ;;
                ERROR) [ "$worst" = MISMATCH ] || worst=ERROR ;;
                MATCH) [ -n "$worst" ] || worst=MATCH ;;
            esac
        done <<<"$RESULTS"
        if [ -z "$worst" ]; then
            RESULTS="$RESULTS$item"$'\t'"ERROR"$'\t'"no result: this item was never compared"$'\n'
        fi
    done <<<"$EXPECTED"
    while IFS=$'\t' read -r r_item r_status r_detail; do
        [ -n "$r_item" ] || continue
        case "$r_status" in
            MATCH) n_match=$((n_match + 1)) ;;
            MISMATCH) n_mismatch=$((n_mismatch + 1)) ;;
            ERROR) n_error=$((n_error + 1)) ;;
        esac
        printf -v line '%-44s %-9s %s' "$r_item" "$r_status" "$r_detail"
        TABLE="$TABLE$line"$'\n'
    done <<<"$RESULTS"
    VERDICT_COUNTS="$n_match matched, $n_mismatch differ, $n_error could not be compared"
    if [ "$n_mismatch" -gt 0 ]; then return 1; fi
    if [ "$n_error" -gt 0 ] || [ "$n_match" -eq 0 ]; then return 2; fi
    return 0
}

# run_sh_value FILE NAME PATTERN: the value of the line  readonly NAME='VALUE'  in a rendered run.sh,
# if exactly one line has that name and VALUE fully matches the extended regex PATTERN. Parsing only.
run_sh_value() {
    local lines n
    lines="$(grep -E "^readonly $2='$3'\$" "$1" || true)"
    n="$(printf '%s\n' "$lines" | grep -c . || true)"
    [ "$n" = 1 ] || return 1
    printf '%s\n' "$lines" | sed "s/^readonly $2='\\(.*\\)'\$/\\1/"
}

# sums_hash SUMS NAME: the SHA-256 listed for exactly NAME ("hash  name" lines), if there is one line.
sums_hash() {
    local found n
    found="$(awk -v n="$2" '$2 == n { print $1 }' "$1")"
    n="$(printf '%s\n' "$found" | grep -c . || true)"
    [ "$n" = 1 ] && [[ "$found" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$found"
}

# index_manifest_digest FILE ARCH: the digest of the linux/ARCH manifest in an image index.
index_manifest_digest() {
    local d
    jq -e '.schemaVersion == 2 and .mediaType == "application/vnd.oci.image.index.v1+json"' "$1" >/dev/null || return 1
    d="$(jq -r --arg a "$2" '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a) | .digest] | if length == 1 then .[0] else "" end' "$1")"
    [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$d"
}

# member_names_ok ARCHIVE DIR PROGRAM WITH_README: the archive holds only the directory DIR and the
# regular files DIR/PROGRAM, DIR/LICENSE (and DIR/README.md when WITH_README is yes), each once. Names
# and types are checked: no link, device or other special member passes.
member_names_ok() {
    local archive="$1" dir="$2" program="$3" readme="$4" names kinds kind name want got ndir=0
    names="$(tar -tzf "$archive")" || return 1
    kinds="$(tar -tvzf "$archive" | cut -c1)" || return 1
    [ "$(printf '%s\n' "$names" | wc -l | tr -d '[:space:]')" = "$(printf '%s\n' "$kinds" | wc -l | tr -d '[:space:]')" ] || return 1
    want="$program LICENSE"
    if [ "$readme" = yes ]; then want="$want README.md"; fi
    got=""
    while IFS=$'\t' read -r kind name; do
        case "$name" in
            "$dir" | "$dir/") [ "$kind" = d ] || return 1; ndir=$((ndir + 1)) ;;
            "$dir/$program" | "$dir/LICENSE") [ "$kind" = - ] || return 1; got="$got ${name#"$dir"/}" ;;
            "$dir/README.md") [ "$readme" = yes ] && [ "$kind" = - ] || return 1; got="$got README.md" ;;
            *) return 1 ;;
        esac
    done < <(paste -d '\t' <(printf '%s\n' "$kinds") <(printf '%s\n' "$names"))
    [ "$ndir" -le 1 ] || return 1
    # got and want are space-separated lists of plain names: split them on purpose.
    # shellcheck disable=SC2086
    [ "$(printf '%s\n' $got | LC_ALL=C sort | tr '\n' ' ')" = "$(printf '%s\n' $want | LC_ALL=C sort | tr '\n' ' ')" ]
}

# tree_is_plain DIR: after unpacking, DIR holds only regular files that have no other hard link, and
# directories. A symlink, device, fifo or hard link anywhere makes it fail.
tree_is_plain() {
    local bad
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    bad="$(find "$1" \( \( ! -type f ! -type d \) -o \( -type f -links +1 \) \) -print)" || return 1
    [ -z "$bad" ]
}

# file_mode FILE: all four octal digits of the mode, so setuid, setgid and sticky show (GNU and BSD stat).
file_mode() {
    local m
    if m="$(stat -c '%a' "$1" 2>/dev/null)"; then
        printf '%04d\n' "$((10#$m))"
    else
        m="$(stat -f '%p' "$1")"
        printf '%s\n' "${m: -4}"
    fi
}

# canonical_index VERSION INDEX_FILE OUT: write the canonical image index (the same JSON that
# scripts/release-index.sh builds) for the two linux manifests listed in INDEX_FILE, using their
# digests and sizes. If the published index is not this exact JSON, the bytes differ.
canonical_index() {
    local version="$1" idx="$2" out="$3" a d s entries="" index
    for a in amd64 arm64; do
        d="$(index_manifest_digest "$idx" "$a")" || return 1
        s="$(jq -r --arg a "$a" '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a) | .size] | .[0] | tostring' "$idx")" || return 1
        [[ "$s" =~ ^[0-9]{1,12}$ ]] || return 1
        entries="$entries$(jq -cn --arg d "$d" --argjson s "$s" --arg a "$a" \
            '{mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $d, size: $s, platform: {architecture: $a, os: "linux"}}')"$'\n'
    done
    index="$(printf '%s' "$entries" | jq -cSs --arg v "$version" '{
        schemaVersion: 2,
        mediaType: "application/vnd.oci.image.index.v1+json",
        manifests: (sort_by(.platform.architecture)),
        annotations: {
            "org.opencontainers.image.source": "https://github.com/bahadirsahin/seraf",
            "org.opencontainers.image.description": "Seraf server: secrets and configuration for CI runners over mutual TLS",
            "org.opencontainers.image.licenses": "Apache-2.0",
            "org.opencontainers.image.version": $v
        }}')" || return 1
    printf '%s' "$index" >"$out"
}

# commit_on_branch COMMIT REF: COMMIT is REF or one of its ancestors.
commit_on_branch() {
    git merge-base --is-ancestor "$1" "$2"
}

# The marker that a work directory was made by this script. Nothing else is ever deleted.
WORK_MARKER=".seraf-reproduce-workdir"

# safe_remove_workdir DIR: delete DIR only if it is an absolute path named vX..., not a symlink, and
# holds the marker file. Otherwise return 1 and delete nothing.
safe_remove_workdir() {
    local d="$1"
    case "$d" in /?*) ;; *) return 1 ;; esac
    [ -d "$d" ] && [ ! -L "$d" ] && [ -f "$d/$WORK_MARKER" ] && [ ! -L "$d/$WORK_MARKER" ] || return 1
    [[ "$(basename "$d")" =~ ^v[0-9] ]] || return 1
    rm -rf "$d"
}

# cleanup_run: remove what this run added to the repository at ROOT: the worktree SRC (if worktree_added
# is 1) and the refs listed in private_refs (only refs/reproduce/*). Nothing else is touched.
cleanup_run() {
    local r
    [ -n "${root:-}" ] || return 0
    if [ "${worktree_added:-0}" = 1 ]; then
        git -C "$root" worktree remove --force "$src" >/dev/null 2>&1 || true
        worktree_added=0
    fi
    for r in ${private_refs:-}; do
        case "$r" in refs/reproduce/*) git -C "$root" update-ref -d "$r" >/dev/null 2>&1 || true ;; esac
    done
    private_refs=""
}

# on_exit: the EXIT trap. A run that did not reach its verdict ends in 2, whatever status the shell
# reports (bash 3.2 reports 0 for an unbound variable). Cleans up in every case.
on_exit() {
    local rc=$?
    trap - EXIT
    cleanup_run
    if [ "${finished:-0}" != 1 ] && [ "$rc" -ne 2 ]; then
        echo "reproduce: stopped unexpectedly (status $rc); nothing was fully compared" >&2
        exit 2
    fi
    exit "$rc"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# ---- everything below needs the network, Docker or a checkout

fail() { echo "reproduce: $*" >&2; exit 2; }
say() { echo "reproduce: $*"; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required: $2"; }

# fetch URL OUT MAX_BYTES: https only (also across redirects), TLS 1.2 or newer, size and time limits.
fetch() {
    local url="$1" out="$2" max="$3" size
    curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location \
        --max-redirs 5 --connect-timeout 20 --max-time 600 --max-filesize "$max" -o "$out" "$url" \
        || fail "download failed: $url"
    size="$(wc -c <"$out" | tr -d '[:space:]')"
    [ "$size" -le "$max" ] || { rm -f "$out"; fail "$url is larger than $max bytes"; }
}

# registry_fetch_by_digest REGISTRY DIGEST OUT: an anonymous pull token, then the manifest by digest,
# whose hash must equal DIGEST (so the registry is not trusted).
registry_fetch_by_digest() {
    local registry="$1" digest="$2" out="$3" host token_url token tfile
    case "$registry" in
        docker.io) host="registry-1.docker.io"; token_url="https://auth.docker.io/token?service=registry.docker.io&scope=repository:$IMAGE_NAME:pull" ;;
        ghcr.io) host=ghcr.io; token_url="https://ghcr.io/token?service=ghcr.io&scope=repository:$IMAGE_NAME:pull" ;;
        *) fail "SERAF_REGISTRY must be docker.io or ghcr.io, got '$registry'" ;;
    esac
    tfile="$out.token.json"
    fetch "$token_url" "$tfile" 65536
    token="$(jq -r '.token // .access_token // empty' "$tfile")"
    rm -f "$tfile"
    [ "${#token}" -le 8192 ] && [[ "$token" =~ ^[A-Za-z0-9._~+/=-]+$ ]] || fail "the registry gave no usable pull token"
    curl -q --proto '=https' --tlsv1.2 --fail --silent --show-error --max-filesize 1048576 \
        --connect-timeout 20 --max-time 120 \
        -H "Authorization: Bearer $token" \
        -H 'Accept: application/vnd.oci.image.index.v1+json' \
        -o "$out" "https://$host/v2/$IMAGE_NAME/manifests/$digest" \
        || fail "could not fetch the image index $digest from $registry"
    [ "sha256:$(sha256_of "$out")" = "$digest" ] || fail "the index the registry returned does not hash to $digest"
}

check_cosign() {
    local major
    major="$(cosign version 2>&1 | sed -n 's/^GitVersion:[[:space:]]*v\{0,1\}\([0-9][0-9]*\)\..*/\1/p' | head -n 1)"
    [ -n "$major" ] && [ "$major" -ge 3 ] || fail "cosign 3 or newer is required (found major version '${major:-unknown}')"
}

# oci_manifest_digest TAR DIR: unpack an OCI archive into DIR and print its one manifest's digest,
# after checking that the manifest blob hashes to it.
oci_manifest_digest() {
    local tarfile="$1" dir="$2" d
    rm -rf "$dir"
    mkdir -p "$dir"
    tar -xf "$tarfile" -C "$dir" --no-same-owner || return 1
    [ "$(jq '.manifests | length' "$dir/index.json")" = 1 ] || return 1
    d="$(jq -r '.manifests[0].digest' "$dir/index.json")"
    [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    [ "sha256:$(sha256_of "$dir/blobs/sha256/${d#sha256:}")" = "$d" ] || return 1
    printf '%s\n' "$d"
}

# check_published NAME: the downloaded file $dl/NAME hashes to its SHA256SUMS line ($sums_file).
check_published() {
    local want
    want="$(sums_hash "$sums_file" "$1")" || return 1
    [ -f "$dl/$1" ] && [ "$(sha256_of "$dl/$1")" = "$want" ]
}

# record_published NAME: record whether the downloaded $dl/NAME matches SHA256SUMS. A file that does not
# is deleted (so nothing uses it) and recorded as a MISMATCH, never only as a note.
record_published() {
    if ! sums_hash "$sums_file" "$1" >/dev/null; then
        rm -f "${dl:?}/$1"
        record "published $1" ERROR "not listed (exactly once) in SHA256SUMS; not used"
    elif check_published "$1"; then
        record "published $1" MATCH "matches SHA256SUMS"
    else
        rm -f "${dl:?}/$1"
        record "published $1" MISMATCH "does not match SHA256SUMS; not used"
    fi
}

# unpack_published NAME PROGRAM WITH_README: unpack $dl/NAME.tar.gz (NAME is also the directory inside)
# into $work/pub/NAME, but only after its members were checked by name and type, and refuse the result
# if it holds a link or a special file. Nothing is hashed before this passes.
unpack_published() {
    local archive="$dl/$1.tar.gz" d="$1"
    [ -f "$archive" ] || return 1
    member_names_ok "$archive" "$d" "$2" "$3" || return 1
    rm -rf "${work:?}/pub/${d:?}"
    mkdir -p "$work/pub"
    tar -xzpf "$archive" -C "$work/pub" --no-same-owner || return 1
    tree_is_plain "$work/pub/$d" || { rm -rf "${work:?}/pub/${d:?}"; return 1; }
}

# members_compare ITEM NAME PROGRAM WITH_README BUILT_BINARY: used where the archive bytes cannot be
# expected to match (not Linux with GNU tar). Names, types, contents and full modes are compared;
# owners and times are not.
members_compare() {
    local item="$1" dir="$2" program="$3" readme="$4" built="$5" x problems=""
    if ! unpack_published "$dir" "$program" "$readme"; then
        record "$item" MISMATCH "the published archive holds other members than expected, or a link or special file"
        return 0
    fi
    x="$work/pub/$dir"
    [ "$(sha256_of "$x/$program")" = "$(sha256_of "$built")" ] || problems="$problems $program"
    [ "$(sha256_of "$x/LICENSE")" = "$(sha256_of "$src/LICENSE")" ] || problems="$problems LICENSE"
    if [ "$readme" = yes ]; then
        [ "$(sha256_of "$x/README.md")" = "$(sha256_of "$src/README.md")" ] || problems="$problems README.md"
        [ "$(file_mode "$x/README.md")" = 0644 ] || problems="$problems mode-of-README.md"
    fi
    [ "$(file_mode "$x/$program")" = 0755 ] || problems="$problems mode-of-$program"
    [ "$(file_mode "$x/LICENSE")" = 0644 ] || problems="$problems mode-of-LICENSE"
    if [ -n "$problems" ]; then
        record "$item" MISMATCH "members differ:$problems"
    else
        record "$item" MATCH "members only (names, types, contents, full modes; not owners, times or archive bytes)"
    fi
}

# Print where the two copies are, and how to look at the difference.
print_mismatch_help() {
    cat <<EOF

At least one item differs. The published and the rebuilt files are kept:
  published: $work/dl and $work/pub
  rebuilt:   $work/build (binaries and OCI archives), $work/pkg-out (archives)
To see the difference, run diffoscope on a pair (install it, or run it in a container you trust):
  diffoscope PUBLISHED_FILE REBUILT_FILE
A release that does not rebuild from its source can mean a compromised build. Report it privately,
as SECURITY.md describes ("Report a vulnerability" on GitHub), before you say anything in public.
Known causes that are not an attack are listed in docs/release.md, "Reproduce a release".
EOF
}

main() {
    local rc a triple host_arch registry tag commit sde sums_file pub_idx_digest nm
    if ! parse_args "$@"; then
        if [ "$ARGS_ERROR" = help ]; then usage; exit 0; fi
        echo "reproduce: $ARGS_ERROR" >&2
        usage
        exit 2
    fi
    finished=0
    private_refs=""
    worktree_added=0
    # Any stop before the verdict ends in 2 (never "1 = a mismatch" or 0), and cleans up the repository.
    trap on_exit EXIT

    need git "https://git-scm.com"
    need curl "needed for the downloads"
    need jq "needed to read the image index"
    need tar "needed to read the archives"
    need cosign "install cosign 3 or newer from https://github.com/sigstore/cosign/releases and check its SHA-256"
    need docker "needed to build the image"
    command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || fail "sha256sum or shasum is required"
    check_cosign
    docker buildx version >/dev/null 2>&1 || fail "docker buildx is required"
    host_arch="$(docker version --format '{{.Server.Arch}}' 2>/dev/null)" || fail "cannot reach the Docker daemon"
    resolve_archs "$host_arch" || fail "$ARGS_ERROR"
    if [ "$want_macos" = 1 ] && [ "$(uname -s)" != Darwin ]; then fail "--with-macos needs a Mac (the macOS binaries are built with Xcode)"; fi
    registry="${SERAF_REGISTRY:-docker.io}"
    case "$registry" in docker.io | ghcr.io) ;; *) fail "SERAF_REGISTRY must be docker.io or ghcr.io, got '$registry'" ;; esac

    root="$(cd "$script_dir/.." && git rev-parse --show-toplevel)"
    cd "$root"
    local signers="$root/.github/allowed_signers"
    [ -s "$signers" ] || fail "$signers is missing or empty (fail closed)"
    version="$want_version"
    tag="v$version"

    local base="${SERAF_REPRODUCE_DIR:-$root/target/reproduce}"
    case "$base" in /?*) ;; *) fail "SERAF_REPRODUCE_DIR must be an absolute path" ;; esac
    work="$base/$tag"
    src="$work/src"
    if [ -e "$work" ] || [ -L "$work" ]; then
        [ -f "$work/$WORK_MARKER" ] && [ ! -L "$work" ] \
            || fail "refusing to delete $work: it has no $WORK_MARKER file, so this script did not make it. Move or delete it yourself and run again."
        git worktree remove --force "$src" >/dev/null 2>&1 || true
        safe_remove_workdir "$work" || fail "refusing to delete $work"
    fi
    mkdir -p "$work/dl" "$work/pub" "$work/build" "$work/pkg-in" "$work/pkg-out"
    : >"$work/$WORK_MARKER"

    echo "== Reproduce $tag for: $archs$([ "$want_macos" = 1 ] && echo ' and macOS')"
    for a in $archs; do
        if [ "$a" != "$host_arch" ]; then
            say "note: linux/$a is not this host's architecture ($host_arch); the build runs emulated and is slow"
        fi
    done

    # ---- 1. the tag, verified with the allowed signers of THIS checkout, before anything of it runs
    local tagref="refs/reproduce/tags/$tag" mainref="refs/reproduce/heads/main"
    private_refs="$tagref $mainref"
    [ "$(git rev-parse --is-shallow-repository)" = false ] || fail "this checkout is shallow; the check that the tag is on main needs the full history (git fetch --unshallow)"
    git fetch --no-tags --quiet "$REPO_URL" "+refs/tags/$tag:$tagref" || fail "could not fetch $tag from $REPO_URL"
    [ "$(git cat-file -t "$tagref")" = tag ] || fail "$tag is not an annotated tag"
    [ "$(git cat-file tag "$tagref" | sed -n 's/^tag //p;/^$/q')" = "$tag" ] || fail "the signed tag object is named differently from $tag"
    verify_ssh_tag "$tagref" "$signers" || fail "$tag does not carry an SSH signature by a key in .github/allowed_signers"
    commit="$(git rev-parse "$tagref^{commit}")"
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "bad commit id for $tag"
    git fetch --no-tags --quiet "$REPO_URL" "+refs/heads/main:$mainref" || fail "could not fetch main from $REPO_URL"
    commit_on_branch "$commit" "$mainref" || fail "the commit of $tag is not on main"

    # ---- 2. a clean source tree of that commit
    worktree_added=1
    git worktree add --force --detach --quiet "$src" "$commit" || fail "could not check out $commit"
    [ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || fail "the checkout is not $commit"
    [ -z "$(git -C "$src" status --porcelain --untracked-files=all)" ] || fail "the checkout of $commit is not clean"
    [ "$(cd "$src" && workspace_version)" = "$version" ] || fail "Cargo.toml of $tag does not say $version"
    sde="$(git -C "$src" log -1 --format=%ct)"
    [[ "$sde" =~ ^[0-9]+$ ]] || fail "bad commit time"

    # ---- 3. SHA256SUMS (exact identity), then run.sh
    dl="$work/dl"
    local url="$DOWNLOAD_BASE/$tag"
    fetch "$url/SHA256SUMS" "$dl/SHA256SUMS" 1048576
    fetch "$url/SHA256SUMS.sigstore.json" "$dl/SHA256SUMS.sigstore.json" 1048576
    fetch "$url/run.sh" "$dl/run.sh" 1048576
    cosign verify-blob "$dl/SHA256SUMS" \
        --bundle "$dl/SHA256SUMS.sigstore.json" \
        --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$tag" \
        --certificate-oidc-issuer "$CERT_ISSUER" \
        --certificate-github-workflow-trigger push \
        || fail "SHA256SUMS of $tag does not verify; do not use this release"
    sums_file="$dl/SHA256SUMS"
    check_published run.sh || fail "run.sh does not match SHA256SUMS"
    [ "$(run_sh_value "$dl/run.sh" RELEASE_VERSION '[0-9.rc-]+' || true)" = "$version" ] || fail "run.sh is for another version"
    [ "$(run_sh_value "$dl/run.sh" RELEASE_COMMIT '[0-9a-f]{40}' || true)" = "$commit" ] || fail "run.sh names another commit than $tag"
    pub_idx_digest="$(run_sh_value "$dl/run.sh" IMAGE_DIGEST 'sha256:[0-9a-f]{64}')" || fail "no image digest in run.sh"

    # ---- 4. the published index, by digest, and the published platform manifests in it
    registry_fetch_by_digest "$registry" "$pub_idx_digest" "$dl/index.json"
    local pub_manifest_amd64="" pub_manifest_arm64=""
    for a in $archs; do
        nm="$(index_manifest_digest "$dl/index.json" "$a")" || fail "the published index has no single linux/$a manifest"
        case "$a" in amd64) pub_manifest_amd64="$nm" ;; arm64) pub_manifest_arm64="$nm" ;; esac
    done

    # ---- what will be compared
    local both=0 bytes_mode=0
    case "$archs" in "amd64 arm64") both=1 ;; esac
    if [ "$(uname -s)" = Linux ]; then
        case "$(tar --version 2>&1)" in *"GNU tar"*) bytes_mode=1 ;; esac
    fi
    for a in $archs; do
        expect_item "$a manifest"
        expect_item "$a serafd binary"
        expect_item "$a seraf binary"
        expect_item "$a serafd archive"
        expect_item "$a seraf archive"
    done
    expect_item "published index form"
    expect_item "published run.sh render"
    if [ "$both" = 1 ]; then
        expect_item "index digest (rebuilt)"
        if [ "$bytes_mode" = 1 ]; then expect_item "run.sh (rebuilt)"; fi
    fi
    if [ "$want_macos" = 1 ]; then expect_item "macos aarch64 binary"; expect_item "macos x86_64 binary"; fi

    # ---- download the published archives (checked against SHA256SUMS) and unpack them
    # The four seraf archives are always needed (run.sh bakes their hashes); serafd only for the built ones.
    local names="" n prog dir
    for a in $archs; do names="$names serafd-$version-$(arch_triple "$a").tar.gz"; done
    for n in x86_64-linux aarch64-linux x86_64-macos aarch64-macos; do names="$names seraf-$version-$n.tar.gz"; done
    for n in $names; do
        expect_item "published $n"
        fetch "$url/$n" "$dl/$n" 209715200
        record_published "$n"
    done

    # ---- build (this checkout's image.sh, the tag's tree), then compare per architecture
    local tag_bk
    tag_bk="$(sed -n 's/^BUILDKIT_IMAGE="\(.*\)"$/\1/p' "$src/scripts/image.sh")"
    if [ "$tag_bk" != "$(sed -n 's/^BUILDKIT_IMAGE="\(.*\)"$/\1/p' "$root/scripts/image.sh")" ]; then
        say "note: $tag pinned another BuildKit than this checkout; a build difference may come from that"
    fi
    local built_ok
    for a in $archs; do
        triple="$(arch_triple "$a")"
        built_ok=0
        say "building linux/$a (a fresh builder, no cache; this takes a while)"
        if env SERAF_SOURCE_DIR="$src" SERAF_RELEASE_OUT="$work/build" SERAF_IMAGE_PLATFORM="linux/$a" \
            SOURCE_DATE_EPOCH="$sde" "$root/scripts/image.sh" reproduce; then
            built_ok=1
        fi
        if [ "$built_ok" != 1 ]; then
            for prog in manifest "serafd binary" "seraf binary" "serafd archive" "seraf archive"; do
                record "$a $prog" ERROR "the build failed"
            done
            continue
        fi
        local built_manifest pub_manifest
        built_manifest="$(oci_manifest_digest "$work/build/$a/serafd-image.oci.tar" "$work/oci/$a" || true)"
        case "$a" in amd64) pub_manifest="$pub_manifest_amd64" ;; arm64) pub_manifest="$pub_manifest_arm64" ;; esac
        compare_value "$a manifest" "$pub_manifest" "$built_manifest"
        for prog in serafd seraf; do
            dir="$prog-$version-$triple"
            if unpack_published "$dir" "$prog" "$([ "$prog" = seraf ] && echo yes || echo no)"; then
                compare_value "$a $prog binary" "$(sha256_of "$work/pub/$dir/$prog")" "$(sha256_of "$work/build/$a/bin/$prog")"
            else
                record "$a $prog binary" ERROR "the published archive is missing, does not match SHA256SUMS or holds unexpected members"
            fi
        done
    done

    # ---- archives: bytes on Linux with GNU tar (the release is packed there), members elsewhere
    # The packaging script wants all six inputs; the ones of architectures not built here are
    # placeholders and their archives are never compared.
    local stub="$work/stub"
    printf 'placeholder\n' >"$stub"
    for a in amd64 arm64; do
        mkdir -p "$work/pkg-in/image-$a/bin"
        if [ -f "$work/build/$a/bin/seraf" ] && [ -f "$work/build/$a/bin/serafd" ]; then
            cp "$work/build/$a/bin/seraf" "$work/build/$a/bin/serafd" "$work/pkg-in/image-$a/bin/"
        else
            cp "$stub" "$work/pkg-in/image-$a/bin/seraf"
            cp "$stub" "$work/pkg-in/image-$a/bin/serafd"
        fi
    done
    mkdir -p "$work/pkg-in/cli-macos"
    cp "$stub" "$work/pkg-in/cli-macos/seraf-aarch64-macos"
    cp "$stub" "$work/pkg-in/cli-macos/seraf-x86_64-macos"
    local packed=0
    if [ "$bytes_mode" = 1 ]; then
        if (cd "$src" && "$src/scripts/release-package.sh" "$version" "$sde" "$work/pkg-in" "$work/pkg-out" >/dev/null); then packed=1; fi
    fi
    for a in $archs; do
        triple="$(arch_triple "$a")"
        [ -f "$work/build/$a/bin/serafd" ] || continue
        for prog in serafd seraf; do
            n="$prog-$version-$triple.tar.gz"
            dir="$prog-$version-$triple"
            if [ ! -f "$dl/$n" ]; then
                record "$a $prog archive" ERROR "the published archive is missing or does not match SHA256SUMS"
            elif [ "$bytes_mode" = 1 ]; then
                if [ "$packed" = 1 ]; then
                    compare_value "$a $prog archive" "$(sha256_of "$dl/$n")" "$(sha256_of "$work/pkg-out/$n")"
                else
                    record "$a $prog archive" ERROR "repacking failed"
                fi
            else
                members_compare "$a $prog archive" "$dir" "$prog" "$([ "$prog" = seraf ] && echo yes || echo no)" "$work/build/$a/bin/$prog"
            fi
        done
    done

    # ---- always: the published index and run.sh, checked against what they must be
    # (a) the canonical index JSON built from the two published manifests (digest and size) must be the
    # published index, byte for byte; (b) run.sh rendered with the tag's script from the published index
    # digest and the four published seraf archives (each checked above) must be the published run.sh.
    if canonical_index "$version" "$dl/index.json" "$work/index.canonical"; then
        compare_value "published index form" "$pub_idx_digest" "sha256:$(sha256_of "$work/index.canonical")"
    else
        record "published index form" ERROR "could not build the canonical index from the published one"
    fi
    local have_all=1
    mkdir -p "$work/render-pub"
    for n in x86_64-linux aarch64-linux x86_64-macos aarch64-macos; do
        if check_published "seraf-$version-$n.tar.gz"; then
            cp "$dl/seraf-$version-$n.tar.gz" "$work/render-pub/"
        else
            have_all=0
        fi
    done
    if [ "$have_all" = 1 ] && "$src/scripts/release-render.sh" "$version" "$commit" "$pub_idx_digest" "$work/render-pub" "$work/run.sh.published-inputs" >/dev/null; then
        compare_value "published run.sh render" "$(sha256_of "$dl/run.sh")" "$(sha256_of "$work/run.sh.published-inputs")"
    else
        record "published run.sh render" ERROR "run.sh could not be rendered again from the published files"
    fi

    # ---- both architectures: the index digest, and run.sh rendered again from the rebuilt files
    if [ "$both" = 1 ]; then
        if [ -f "$work/build/amd64/serafd-image.oci.tar" ] && [ -f "$work/build/arm64/serafd-image.oci.tar" ]; then
            local idx
            if idx="$("$src/scripts/release-index.sh" build "$work/layout" "$version" \
                "$work/build/amd64/serafd-image.oci.tar" "$work/build/arm64/serafd-image.oci.tar")"; then
                compare_value "index digest (rebuilt)" "$pub_idx_digest" "$idx"
                if [ "$bytes_mode" = 1 ] && [ "$packed" = 1 ] && [ "$have_all" = 1 ]; then
                    mkdir -p "$work/render-in"
                    cp "$work/pkg-out/seraf-$version-x86_64-linux.tar.gz" "$work/pkg-out/seraf-$version-aarch64-linux.tar.gz" "$work/render-in/"
                    cp "$dl/seraf-$version-aarch64-macos.tar.gz" "$dl/seraf-$version-x86_64-macos.tar.gz" "$work/render-in/"
                    if "$src/scripts/release-render.sh" "$version" "$commit" "$idx" "$work/render-in" "$work/run.sh.rebuilt" >/dev/null; then
                        compare_value "run.sh (rebuilt)" "$(sha256_of "$dl/run.sh")" "$(sha256_of "$work/run.sh.rebuilt")"
                    else
                        record "run.sh (rebuilt)" ERROR "rendering run.sh again failed"
                    fi
                elif [ "$bytes_mode" = 1 ]; then
                    record "run.sh (rebuilt)" ERROR "the archives it needs could not be compared"
                else
                    record "run.sh (rebuilt)" SKIP "needs the Linux archives to match byte for byte (run this on Linux)"
                fi
            else
                record "index digest (rebuilt)" ERROR "building the image index failed"
                if [ "$bytes_mode" = 1 ]; then record "run.sh (rebuilt)" ERROR "needs the rebuilt index digest"; fi
            fi
        else
            record "index digest (rebuilt)" ERROR "one of the builds is missing"
            if [ "$bytes_mode" = 1 ]; then record "run.sh (rebuilt)" ERROR "one of the builds is missing"; fi
        fi
    else
        record "index digest (rebuilt)" SKIP "needs both architectures (--arch both)"
        record "run.sh (rebuilt)" SKIP "needs both architectures (--arch both)"
    fi

    # ---- macOS (best effort): the tag's own build script, the Xcode of this Mac
    if [ "$want_macos" = 1 ]; then
        macos_compare "$url"
    else
        record "macos binaries" SKIP "not requested (--with-macos on a Mac)"
    fi
    record "SBOMs" SKIP "carry a timestamp and a random serial number; not byte-comparable"
    record "SHA256SUMS signature" SKIP "verified with cosign above; not rebuilt"
    record "attestations" SKIP "not checked here (docs/release.md, section 6)"
    record "macOS archives" SKIP "not rebuilt; checked against SHA256SUMS and used to render run.sh again"

    # ---- result
    echo
    echo "== Result for $tag (commit $commit, SOURCE_DATE_EPOCH $sde)"
    rc=0
    verdict || rc=$?
    printf '%-30s %-9s %s\n' ITEM STATUS DETAIL
    printf '%s' "$TABLE"
    echo
    echo "$VERDICT_COUNTS"
    case "$rc" in
        0) echo "OK: every compared item matches." ;;
        1) echo "MISMATCH: at least one compared item differs."; print_mismatch_help ;;
        *) echo "INCOMPLETE: something could not be checked; this is not a match. Files are kept in $work." ;;
    esac
    finished=1
    exit "$rc"
}

# macos_compare URL: build the macOS binaries with the tag's scripts/release-macos.sh and compare them
# with the published archives. The result depends on the Xcode: record which one this Mac used.
macos_compare() {
    local url="$1" out="$work/macos-out" xcode name member dir
    case "$src${CARGO_HOME:-$HOME/.cargo}" in
        *[[:space:]]*)
            record "macos aarch64 binary" ERROR "the checkout or the cargo home has white space in its path; set SERAF_REPRODUCE_DIR to another place"
            record "macos x86_64 binary" ERROR "same reason"
            return 0
            ;;
    esac
    xcode="$(xcodebuild -version 2>/dev/null | tr '\n' ' ' || true)"
    say "macOS: Xcode here is: ${xcode:-unknown} (DEVELOPER_DIR=${DEVELOPER_DIR:-unset}). The release job summary names the one the release used."
    say "macOS: building with the tag's scripts/release-macos.sh (it installs cargo-auditable and two rustup targets)"
    if ! (cd "$src" && SOURCE_DATE_EPOCH="$sde" "$src/scripts/release-macos.sh" "$out"); then
        record "macos aarch64 binary" ERROR "the macOS build failed"
        record "macos x86_64 binary" ERROR "the macOS build failed"
        return 0
    fi
    for pair in aarch64:aarch64-macos x86_64:x86_64-macos; do
        name="${pair%%:*}"
        member="${pair##*:}"
        dir="seraf-$version-$member"
        if unpack_published "$dir" seraf yes; then
            compare_value "macos $name binary" "$(sha256_of "$work/pub/$dir/seraf")" "$(sha256_of "$out/seraf-$member")"
        else
            record "macos $name binary" ERROR "the published macOS archive is missing or does not match SHA256SUMS"
        fi
    done
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
